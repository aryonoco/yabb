# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2023-2026 Aryan Ameri
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#

## Tests for the send/receive pipeline: a failure of any stage must be seen
## Uses fake btrfs and pv commands, so no btrfs filesystem is needed

import unittest
import std/[os, osproc, strutils]

import ../src/types
import ../src/utils/process

proc runWithFakes(send, pv, receive: int): int =
  ## Run the real pipeline command with fake tools which exit as asked
  let dir = getTempDir() / "yabb_test_process"
  createDir(dir)
  defer:
    removeDir(dir)
  writeFile(
    dir / "btrfs",
    "#!/bin/sh\ncase $1 in send) echo data; exit " & $send &
      ";; receive) cat >/dev/null; exit " & $receive & ";; esac\n",
  )
  writeFile(dir / "pv", "#!/bin/sh\ncat; exit " & $pv & "\n")
  for tool in ["btrfs", "pv"]:
    setFilePermissions(dir / tool, {fpUserRead, fpUserWrite, fpUserExec})
  execCmd(
    "PATH=" & quoteShell(dir) & ":$PATH; " &
      buildSendReceiveCommand(["-p", "/a b", "/it's"], "/dst")
  )

suite "Send/receive pipeline":
  test "succeeds only if all stages succeed":
    check runWithFakes(0, 0, 0) == 0

  test "sees a failure of each stage":
    check runWithFakes(1, 0, 0) == PipelineFailureBase + 1
    check runWithFakes(0, 1, 0) == PipelineFailureBase + 2
    check runWithFakes(0, 0, 1) == PipelineFailureBase + 4
    check runWithFakes(10, 0, 100) == PipelineFailureBase + 5

  test "names the failed stages":
    check describePipelineFailure(PipelineFailureBase + 1).endsWith("in: btrfs send")
    check describePipelineFailure(PipelineFailureBase + 6).endsWith(
      "in: pv, btrfs receive"
    )
    check "exit code 127" in describePipelineFailure(127)

suite "Change detection":
  test "send cut off by head means changes":
    check parseStreamCheck("n512\ns141\n", 512, 300) == YabbResult[bool].ok(true)

  test "complete short stream decides by size":
    check parseStreamCheck("s0\nn188\n", 512, 300) == YabbResult[bool].ok(false)
    check parseStreamCheck("s0\nn400\n", 512, 300) == YabbResult[bool].ok(true)

  test "failed send is an error, not 'no changes'":
    check parseStreamCheck("s1\nn0\n", 512, 300).isErr
    check parseStreamCheck("s1\nn400\n", 512, 300).isErr

  test "unreadable output is an error":
    check parseStreamCheck("", 512, 300).isErr
    check parseStreamCheck("n10\n", 512, 300).isErr
