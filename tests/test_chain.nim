# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2023-2026 Aryan Ameri
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#

## Tests for snapshot metadata and chain health once retention has deleted parents
## Uses fake btrfs, getfattr and setfattr commands, so no btrfs filesystem is needed

import unittest
import std/[algorithm, os, sequtils]

import ../src/types
import ../src/btrfs/[operations, properties, snapshot]
import ../src/chain/[manager, recovery]
import ../src/utils/shutdown

const
  # Like the real one, warns on stderr about absolute paths unless told not to
  FakeGetfattr =
    """#!/bin/sh
abs=0
while [ $# -gt 1 ]; do
  case $1 in
    --absolute-names) abs=1 ;;
    -n) name=$2; shift ;;
  esac
  shift
done
[ -f "$1/$name" ] || exit 1
[ $abs = 1 ] || echo "getfattr: Removing leading '/' from absolute path names" >&2
cat "$1/$name"
"""
  # setfattr -n <name> -v <value> <path>
  FakeSetfattr =
    """#!/bin/sh
printf %s "$4" > "$5/$2"
"""
  FakeBtrfs =
    """#!/bin/sh
case "$1 $2" in
  "subvolume show") [ -d "$3" ] ;;
  "subvolume delete") rm -r "$3" ;;
  "property get") echo "ro=true" ;;
  *) exit 1 ;;
esac
"""
  Oldest = "backup.2026-01-01T000000Z"
  Middle = "backup.2026-01-02T000000Z"
  Newest = "backup.2026-01-03T000000Z"
  Pruned = "backup.2025-12-31T000000Z"

proc addSnapshot(dir, name, snapshotType, parent: string, position: int) =
  ## Create a snapshot directory with its metadata, without using yabb's own code
  let path = dir / name
  createDir(path)
  let t = name["backup.".len ..^ 1]
  for (property, value) in {
    PropUuid: "00000000-0000-0000-0000-000000000000",
    PropTimestamp: t[0 .. 12] & ":" & t[13 .. 14] & ":" & t[15 ..^ 1],
    PropType: snapshotType,
    PropParent: parent,
    PropCompression: "zstd:15",
    PropChainPosition: $position,
    PropChainLength: "1",
  }:
    writeFile(path / property, value)

proc names(dir: string): seq[string] =
  toSeq(walkDir(dir, relative = true)).mapIt(it.path).sorted()

suite "Snapshot chains":
  setup:
    let
      root = getTempDir() / "yabb_test_chain"
      tools = root / "bin"
      snapshots = root / "snapshots"
      config = YabbConfig(
        compression: CompressionLevel(algo: caZstd, level: 3),
        maxParallelJobs: 1,
        retryCount: 1,
      )
      originalPath = getEnv("PATH")
    resetShutdown() # test_shutdown leaves it set
    removeDir(root)
    createDir(tools)
    createDir(snapshots)
    for (tool, script) in {
      "getfattr": FakeGetfattr, "setfattr": FakeSetfattr, "btrfs": FakeBtrfs
    }:
      writeFile(tools / tool, script)
      setFilePermissions(tools / tool, {fpUserRead, fpUserWrite, fpUserExec})
    putEnv("PATH", tools & ":" & originalPath)

  teardown:
    putEnv("PATH", originalPath)
    removeDir(root)

  test "metadata holds only the value, without getfattr's warning":
    addSnapshot(snapshots, Oldest, "incremental", snapshots / Pruned, 7)
    check getProperty(snapshots / Oldest, PropType) ==
      YabbResult[string].ok("incremental")
    check getChainPosition(snapshots / Oldest) == 7
    check getSnapshotMetadata(snapshots / Oldest).isOk

  test "a snapshot whose parent was pruned verifies":
    addSnapshot(snapshots, Oldest, "incremental", snapshots / Pruned, 7)
    check verifySnapshot(snapshots / Oldest, config).isOk

  test "a chain whose full snapshot was pruned is healthy":
    addSnapshot(snapshots, Oldest, "incremental", snapshots / Pruned, 7)
    addSnapshot(snapshots, Middle, "incremental", snapshots / Oldest, 8)

    let info = getChainInfo(snapshots)
    check info.isOk
    check info.value.incrementalCount == 2
    check info.value.isValid

    let issues = diagnoseChain(snapshots)
    check issues.isOk
    check issues.value.len == 0
    check verifyChain(snapshots, config).isOk

  test "an incremental without a parent reference is still an issue":
    addSnapshot(snapshots, Oldest, "incremental", "none", 1)
    check diagnoseChain(snapshots).value.mapIt(it.issue) == @[ciMissingParent]
    check verifyChain(snapshots, config).isErr

  test "unreadable metadata still makes a chain invalid":
    addSnapshot(snapshots, Oldest, "incremental", snapshots / Pruned, 7)
    removeFile(snapshots / Oldest / PropType)
    check not getChainInfo(snapshots).value.isValid
    check diagnoseChain(snapshots).value.mapIt(it.issue) == @[ciMissingMetadata]

  test "depth is unknown once an ancestor was pruned":
    addSnapshot(snapshots, Oldest, "incremental", snapshots / Pruned, 7)
    addSnapshot(snapshots, Middle, "full", "none", 0)
    addSnapshot(snapshots, Newest, "incremental", snapshots / Middle, 1)
    check getChainDepth(snapshots / Oldest).isNone
    check getChainDepth(snapshots / Newest) == Opt.some(1)

  test "repair keeps good snapshots older than the newest full one":
    addSnapshot(snapshots, Oldest, "incremental", snapshots / Pruned, 7)
    addSnapshot(snapshots, Middle, "full", "none", 0)
    addSnapshot(snapshots, Newest, "incremental", snapshots / Middle, 1)
    let recovered = recoverChain(snapshots, config)
    check recovered.isOk
    check recovered.value.orphansRemoved == 0
    check names(snapshots) == @[Oldest, Middle, Newest]
