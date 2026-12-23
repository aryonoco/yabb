# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2023-2026 Aryan Ameri
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#

## Process execution utilities for YABB
## Wraps external command execution with timeout and error handling

{.push raises: [].}

import std/[osproc, streams, os, sequtils, strutils]
import ../wrappers/log
import ../types
import ../errors

const
  DefaultTimeout* = 120_000 ## 2 minutes - general commands
  LongOperationTimeout* = 600_000_000 ## About a week- btrfs send/receive, scrub, balance
  PipelineFailureBase* = 64 ## Exit code offset for failed send/receive stages

type CommandResult* = object
  exitCode*: int
  output*: string # Combined stdout (stderr merged if poStdErrToStdOut)

proc runCommand*(
    cmd: string,
    args: openArray[string] = [],
    workingDir: string = "",
    timeout: int = DefaultTimeout,
    dryRun: bool = false,
): YabbResult[CommandResult] =
  ## Execute external command with timeout
  ## Respects DRY_RUN mode for commands that modify state
  if dryRun:
    debug "DRY_RUN: Would execute", cmd = cmd, args = $args
    return ok(CommandResult(exitCode: 0, output: ""))

  debug "Running command", cmd = cmd, args = $args

  try:
    # Note: outputStream is available by default (no poParentStreams)
    let process = startProcess(
      cmd,
      workingDir =
        if workingDir.len > 0:
          workingDir
        else:
          getCurrentDir(),
      args = @args,
      options = {poUsePath, poStdErrToStdOut},
    )

    defer:
      process.close()

    # Wait with timeout
    let finished = process.waitForExit(timeout)
    if finished == -1:
      process.kill()
      return err(yabbErr(ecInvalidVar, "PROCESS", "Command timed out: " & cmd))

    let output = process.outputStream.readAll()
    ok(CommandResult(exitCode: finished, output: output))
  except OSError as e:
    err(yabbErr(ecInvalidVar, "PROCESS", "Failed to run command " & cmd & ": " & e.msg))
  except IOError as e:
    err(
      yabbErr(ecInvalidVar, "PROCESS", "IO error running command " & cmd & ": " & e.msg)
    )
  except ValueError as e:
    err(
      yabbErr(
        ecInvalidVar,
        "PROCESS",
        "Invalid argument running command " & cmd & ": " & e.msg,
      )
    )

proc runBtrfs*(
    args: openArray[string], dryRun: bool = false
): YabbResult[CommandResult] =
  ## Convenience wrapper for btrfs commands
  runCommand("btrfs", args, dryRun = dryRun)

proc runBtrfsReceiveFromFile*(
    args: openArray[string], tempFile: string, dryRun: bool = false
): YabbResult[void] =
  ## Run btrfs receive -f tempfile (direct file read)
  ## Used internally - for main backups, use runBtrfsSendReceive() for streaming
  ## IMPORTANT: args MUST include the destination mount path (e.g., config.dstDir)
  if dryRun:
    debug "DRY_RUN: Would run btrfs receive", args = $args
    return ok()

  # Build args with -f for direct file input (more robust than piping through Nim)
  # Use immutable filterIt + concatenation instead of mutable append
  let recvArgs = @["receive", "-f", tempFile] & toSeq(args).filterIt(it != "receive")

  debug "Running btrfs receive", args = $recvArgs

  let recvRes = runCommand("btrfs", recvArgs, timeout = LongOperationTimeout)
  if recvRes.isErr:
    return err(recvRes.error)
  if recvRes.value.exitCode != 0:
    return
      err(btrfsError("btrfs receive failed with exit code " & $recvRes.value.exitCode))

  ok()

func quoteShellArg(s: string): string =
  ## Quote a string for safe use in shell commands
  ## Wraps in single quotes and escapes any single quotes within
  if s.len == 0:
    return "''"
  result = "'"
  for c in s:
    if c == '\'':
      result.add("'\"'\"'") # End quote, add escaped quote, start new quote
    else:
      result.add(c)
  result.add("'")

func buildSendReceiveCommand*(sendArgs: openArray[string], destDir: string): string =
  ## Build `btrfs send | pv | btrfs receive` so that a failure of ANY stage is seen.
  ##
  ## A shell pipeline returns only its last stage's status, so a failed send would
  ## go unseen unless btrfs receive notices it too. `pipefail` is not available in
  ## every /bin/sh, so each stage writes its own status to fd 3 instead.
  ## Exit code: 0 if all succeeded, else PipelineFailureBase + failed-stage bits.
  ## A stage which reports nothing (e.g. killed subshell) counts as failed.
  let sendCmd = "btrfs send " & sendArgs.mapIt(quoteShellArg(it)).join(" ")
  let recvCmd = "btrfs receive " & quoteShellArg(destDir)

  # pv shows progress: -p bar, -t timer, -e ETA, -r rate, -b bytes
  "{ st=$( { { " & sendCmd & " 3>&-; echo \"s$?.\" >&3; } | " &
    "{ pv -pterb 3>&-; echo \"p$?.\" >&3; } | " & "{ " & recvCmd &
    " >&4 3>&-; echo \"r$?.\" >&3; }; } 3>&1 ); } 4>&1; " & "rc=0; " &
    "case \"$st\" in *s0.*) ;; *) rc=$((rc+1)) ;; esac; " &
    "case \"$st\" in *p0.*) ;; *) rc=$((rc+2)) ;; esac; " &
    "case \"$st\" in *r0.*) ;; *) rc=$((rc+4)) ;; esac; " & "[ $rc -eq 0 ] || exit $((" &
    $PipelineFailureBase & "+rc))"

func describePipelineFailure*(exitCode: int): string =
  ## Name the stages which failed, from buildSendReceiveCommand's exit code
  let bits = exitCode - PipelineFailureBase
  if bits < 1 or bits > 7:
    return "btrfs send|receive failed with exit code " & $exitCode
  let stages = [(1, "btrfs send"), (2, "pv"), (4, "btrfs receive")]
  "Backup stream failed in: " &
    stages.filterIt((bits and it[0]) != 0).mapIt(it[1]).join(", ")

proc runBtrfsSendReceive*(
    sendArgs: openArray[string], destDir: string, dryRun: bool = false
): YabbResult[void] =
  ## Stream btrfs send directly to btrfs receive via pipe with progress
  ## Uses: btrfs send [args] | pv -pterb | btrfs receive [destDir]
  ##
  ## This is the PRIMARY method for backups - no temp files, true streaming.
  ## Progress is displayed via pv (pipe viewer). Fails if any stage fails.
  if dryRun:
    debug "DRY_RUN: Would stream btrfs send | pv | btrfs receive",
      sendArgs = $sendArgs, destDir = destDir
    return ok()

  let fullCmd = buildSendReceiveCommand(sendArgs, destDir)

  info "Starting streaming backup", dest = destDir
  debug "Running shell command", cmd = fullCmd

  # Execute via shell for pipe support
  try:
    let exitCode = execShellCmd(fullCmd)
    if exitCode != 0:
      return err(btrfsError(describePipelineFailure(exitCode)))
    ok()
  except OSError as e:
    err(btrfsError("Failed to execute streaming backup: " & e.msg))

func parseStreamCheck*(output: string, maxBytes, threshold: int): YabbResult[bool] =
  ## Interpret "s<send status>" and "n<byte count>" from the change detection command.
  ## If head took its fill, send was cut off on purpose and its status means nothing.
  ## Otherwise send ran to its end, so a failure means the comparison is unknown.
  func field(label: char): int =
    let found = output.splitWhitespace().filterIt(it.len > 1 and it[0] == label)
    try:
      if found.len == 1:
        parseInt(found[0][1 ..^ 1])
      else:
        -1
    except ValueError:
      -1

  let status = field('s')
  let bytes = field('n')

  if bytes < 0:
    err(btrfsError("Failed to parse change detection output"))
  elif bytes >= maxBytes:
    ok(true)
  elif status != 0:
    err(
      btrfsError("btrfs send failed while checking for changes (exit " & $status & ")")
    )
  else:
    ok(bytes >= threshold)

proc checkSendStreamHasContent*(
    parentSnapshot: string, currentSnapshot: string, dryRun: bool = false
): YabbResult[bool] =
  ## Check if btrfs send produces meaningful content (i.e., there are changes)
  ## Uses streaming with early termination via SIGPIPE - O(1) regardless of delta size
  ## Returns ok(true) if changes exist, ok(false) if no changes
  ##
  ## This avoids writing terabyte-sized deltas to temp files.
  ## head terminates btrfs send after reading StreamCheckBytes via SIGPIPE.
  if dryRun:
    debug "DRY_RUN: Would check for changes",
      parent = parentSnapshot, current = currentSnapshot
    return ok(true) # Assume changes in dry run

  # Stream check with early termination via SIGPIPE
  # head -c N reads max N bytes then sends SIGPIPE to terminate btrfs send
  # btrfs send header alone is ~188 bytes; anything more means real changes
  const
    StreamCheckBytes = 512
    NoChangesThreshold = 300

  # Prints "s<send status>" and "n<byte count>", in either order
  let shellCmd =
    "{ { btrfs send --quiet -p " & quoteShellArg(parentSnapshot) & " " &
    quoteShellArg(currentSnapshot) & " 2>/dev/null 3>&-; echo \"s$?\" >&3; } | head -c " &
    $StreamCheckBytes & " | echo \"n$(wc -c)\"; } 3>&1"

  debug "Checking for changes (streaming)",
    parent = parentSnapshot, current = currentSnapshot

  try:
    # Must run through shell for pipe/redirection support
    let output = execProcess("/bin/sh", args = ["-c", shellCmd], options = {poUsePath})
    parseStreamCheck(output, StreamCheckBytes, NoChangesThreshold)
  except OSError as e:
    err(btrfsError("Change detection failed: " & e.msg))
  except IOError as e:
    err(btrfsError("Change detection IO error: " & e.msg))

{.pop.}
