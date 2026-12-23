# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2023-2026 Aryan Ameri
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#

## Snapshot creation, verification, and management
## Main module for BTRFS snapshot workflow

import std/[times, os, strutils, posix, sequtils, options, algorithm]
import uuids
import ../wrappers/log
import ../types
import ../errors
import ../utils/[paths, retry, process, functional]
import operations
import properties

{.push raises: [].}

func isValidSnapshotName*(name: string): bool =
  ## Validate snapshot name format: backup.YYYY-MM-DDTHHMMSSZ
  ## Pure Nim implementation - no PCRE dependency
  ## Equivalent to regex: ^backup\.[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z$
  if not name.startsWith(SnapshotPrefix):
    return false

  let tspart = name[SnapshotPrefix.len .. ^1]
  # Expected format: YYYY-MM-DDTHHMMSSZ (18 chars)
  # Breakdown: 4 + 1 + 2 + 1 + 2 + 1 + 6 + 1 = 18
  if tspart.len != 18:
    return false

  # Check each character position
  # YYYY-MM-DDTHHMMSSZ
  # 0123456789012345678
  #           1111111
  template isDigit(c: char): bool =
    c >= '0' and c <= '9'

  result =
    tspart[0].isDigit and tspart[1].isDigit and tspart[2].isDigit and tspart[3].isDigit and
      # YYYY
    tspart[4] == '-' and tspart[5].isDigit and tspart[6].isDigit and # MM
    tspart[7] == '-' and tspart[8].isDigit and tspart[9].isDigit and # DD
    tspart[10] == 'T' and tspart[11].isDigit and tspart[12].isDigit and # HH
    tspart[13].isDigit and tspart[14].isDigit and # MM
    tspart[15].isDigit and tspart[16].isDigit and # SS
    tspart[17] == 'Z'

proc formatSnapshotName*(timestamp: DateTime): string =
  ## Format a snapshot name from timestamp
  SnapshotPrefix & timestamp.format("yyyy-MM-dd'T'HHmmss'Z'")

proc formatSnapshotName*(): string =
  ## Format snapshot name using current UTC time
  formatSnapshotName(now().utc)

proc parseSnapshotTimestamp*(name: string): YabbResult[DateTime] =
  ## Parse timestamp from snapshot name
  if not name.startsWith(SnapshotPrefix):
    return
      err(yabbErr(ecInvalidVar, "SNAPSHOT", "Invalid snapshot name format: " & name))
  let tsStr = name[SnapshotPrefix.len ..^ 1]
  try:
    ok(parse(tsStr, "yyyy-MM-dd'T'HHmmss'Z'", utc()))
  except TimeParseError:
    err(
      yabbErr(ecInvalidVar, "SNAPSHOT", "Invalid timestamp in snapshot name: " & name)
    )

proc getLastSnapshot*(): Opt[string] =
  ## Read last snapshot path from tracking file
  if fileExists(LastSnapshotFile):
    try:
      let path = readFile(LastSnapshotFile).strip()
      if path.len > 0 and dirExists(path):
        return Opt.some(path)
    except IOError:
      discard
  Opt.none(string)

proc saveLastSnapshot*(path: string, dryRun: bool): YabbResult[void] =
  ## Save snapshot path to tracking file (atomic write)
  ## Uses write-to-temp + rename pattern for crash safety
  if dryRun:
    debug "DRY_RUN: Would update last snapshot reference", path = path
    return ok()

  let tempPath = LastSnapshotFile & ".tmp"
  try:
    # Write to temp file first
    writeFile(tempPath, path & "\n")
    # Atomic rename (POSIX guarantees atomicity for rename on same filesystem)
    # Note: moveFile only raises OSError in practice, but std/os annotation is incomplete
    {.cast(raises: [OSError]).}:
      moveFile(tempPath, LastSnapshotFile)
    ok()
  except OSError as e:
    # Clean up temp file on failure
    try:
      removeFile(tempPath)
    except OSError:
      discard
    err(btrfsError("Failed to update last snapshot file: " & e.msg))
  except IOError as e:
    # Clean up temp file on failure (writeFile can raise IOError)
    try:
      removeFile(tempPath)
    except OSError:
      discard
    err(btrfsError("Failed to update last snapshot file: " & e.msg))

proc detectChanges*(
    parentSnapshot: string, currentSnapshot: string, config: YabbConfig
): YabbResult[bool] =
  ## Detect if there are changes between snapshots using streaming
  ## Returns err(ecNoChanges) if no changes detected
  ## Uses early termination via SIGPIPE - O(1) regardless of delta size
  ## No temp files needed - works for terabyte-sized deltas

  # Validate input paths exist
  if not dirExists(parentSnapshot):
    return err(btrfsError("Parent snapshot does not exist: " & parentSnapshot))
  if not dirExists(currentSnapshot):
    return err(btrfsError("Current snapshot does not exist: " & currentSnapshot))

  debug "Comparing snapshots",
    parentSnapshot = parentSnapshot, currentSnapshot = currentSnapshot

  # Stream-based change detection with retry
  let hasChangesRes = retry(
    config.retryCount,
    config.retryDelay,
    proc(): YabbResult[bool] {.raises: [].} =
      checkSendStreamHasContent(parentSnapshot, currentSnapshot, config.dryRun),
    "Checking for changes (streaming)",
  )

  let hasChanges = hasChangesRes.valueOr:
    return err(error)

  if not hasChanges:
    debug "No changes detected between snapshots"
    return err(noChangesError("No changes detected between snapshots"))

  info "Changes detected between snapshots"
  ok(true)

proc verifySnapshot*(path: string, config: YabbConfig): YabbResult[bool] =
  ## Verify snapshot integrity
  ## Checks: directory, subvolume, readonly, required props, name, timestamp, parent
  if config.dryRun:
    debug "DRY_RUN: Would verify snapshot", path = path
    return ok(true)

  # 1. Verify directory existence
  if not dirExists(path):
    return err(btrfsError("Snapshot path does not exist: " & path))

  # 2. Verify btrfs subvolume with retry
  let showRes = retry(
    config.retryCount,
    config.retryDelay,
    proc(): YabbResult[CommandResult] {.raises: [].} =
      runBtrfs(["subvolume", "show", path]),
    "Verifying btrfs subvolume",
  )
  if showRes.isErr or showRes.value.exitCode != 0:
    return err(btrfsError("Not a valid btrfs subvolume: " & path))

  # 3. Verify read-only status with retry
  let roRes = retry(
    config.retryCount,
    config.retryDelay,
    proc(): YabbResult[string] {.raises: [].} =
      getProperty(path, "ro"),
    "Checking read-only property",
  )
  if roRes.isErr or roRes.value != "true":
    return err(btrfsError("Snapshot is not read-only: " & path))

  # 4. Verify required metadata properties - find first missing
  proc checkProp(prop: string): bool =
    retry(
      config.retryCount,
      config.retryDelay,
      proc(): YabbResult[string] {.raises: [].} =
        getProperty(path, prop),
      "Checking property " & prop,
    ).isErr

  let missingProp = RequiredProps.toSeq.findFirst(checkProp(it))
  if missingProp.isSome:
    return err(btrfsError("Missing required property: " & missingProp.get))

  # 5. Verify snapshot name format
  let name = extractFilename(path)
  if not isValidSnapshotName(name):
    return err(btrfsError("Invalid snapshot name format: " & name))

  # 6. Verify snapshot timestamp is valid
  let tsRes = parseSnapshotTimestamp(name)
  if tsRes.isErr:
    return err(btrfsError("Invalid snapshot timestamp: " & name))

  # 7. Verify parent snapshot exists if incremental
  let typeRes = getProperty(path, PropType)
  if typeRes.isOk and typeRes.value == "incremental":
    let parentRes = getProperty(path, PropParent)
    if parentRes.isOk:
      let parentPath = parentRes.value
      if parentPath != "none" and not dirExists(parentPath):
        return err(btrfsError("Parent snapshot not found: " & parentPath))

  debug "Snapshot verified successfully", path = path
  ok(true)

proc getHostname(): string =
  ## Get system hostname
  try:
    readFile("/etc/hostname").strip()
  except IOError:
    "unknown"

proc getPlatform(): string =
  ## Get system platform (architecture)
  let res = runCommand("uname", ["-m"])
  if res.isOk and res.value.output.strip.len > 0:
    res.value.output.strip()
  else:
    "unknown"

proc getFilesystemLabel(path: string): Opt[string] =
  ## Get BTRFS filesystem label for path
  let res = runCommand("btrfs", ["filesystem", "label", path])
  if res.isOk and res.value.exitCode == 0:
    let label = res.value.output.strip()
    if label.len > 0:
      Opt.some(label)
    else:
      Opt.none(string)
  else:
    Opt.none(string)

proc discardFailedCopy(destPath: string, dryRun: bool): YabbResult[void] =
  ## Remove the destination snapshot of a failed transfer.
  ## It is removed whatever it looks like: a Received UUID alone does not prove
  ## that the stream was complete. Only call for a path which this run created.
  if not dirExists(destPath):
    return ok()
  deleteSubvolume(destPath, dryRun).isOkOr:
    return err(
      btrfsError(
        "Incomplete copy could not be removed, delete it by hand: " & destPath & " (" &
          error.msg & ")"
      )
    )
  warn "Removed incomplete destination snapshot", path = destPath
  ok()

type SnapshotDecision = object ## Immutable snapshot planning result
  parentSnapshot: Opt[string]
  doFullSnapshot: bool
  tempCompareSnapshot: string # Path to temp snapshot for cleanup (empty if none)
  noChangesDetected: bool

# Forward declarations - defined after createBackupSnapshot
proc listSnapshots*(snapshotDir: string): YabbResult[seq[Snapshot]]

proc findUsableParent*(
    config: YabbConfig, snapshotDir: string
): YabbResult[Opt[string]] =
  ## Find the parent for an incremental send: the tracked snapshot if it is usable,
  ## else the newest usable one. Usable means it verifies, and dstDir holds a
  ## complete copy of it (btrfs receive needs that copy).
  ##
  ## Returns none only when neither side holds an earlier backup, so a full send is
  ## never chosen silently: it may take days, or not fit on the destination.
  let snapshots = listSnapshots(snapshotDir).valueOr:
    return err(error)
  let destSnapshots = listSnapshots($config.dstDir).valueOr:
    return err(error)

  let newestFirst = snapshots
    .sorted(
      proc(a, b: Snapshot): int {.raises: [].} =
        cmp(b.timestamp, a.timestamp)
    )
    .mapIt(it.path)
  let tracked = getLastSnapshot()
  let candidates =
    if tracked.isSome:
      @[tracked.get] & newestFirst.filterIt(it != tracked.get)
    else:
      newestFirst

  let parent = candidates.findFirst(
    block:
      let copied = isReceivedCopy(it, $config.dstDir / extractFilename(it))
      let usable = copied.isOk and copied.value and verifySnapshot(it, config).isOk
      if not usable:
        warn "Snapshot cannot be used as parent", path = it
      usable
  )
  if parent.isSome:
    ok(Opt.some(parent.get))
  elif candidates.len == 0 and destSnapshots.len == 0:
    ok(Opt.none(string))
  else:
    err(
      btrfsError(
        "Earlier backups exist, but none can be used as parent. " &
          "Refusing to start a full backup unasked; use --forceFull if you want one."
      )
    )

proc determineSnapshotDecision(
    config: YabbConfig, srcDir: string, snapshotDir: string
): YabbResult[SnapshotDecision] =
  ## Determine snapshot strategy based on previous snapshot and change detection
  ## Returns an immutable decision object with all necessary information
  ## Fails, rather than falling back to a full send, if the comparison fails
  let fullDecision = SnapshotDecision(
    parentSnapshot: Opt.none(string),
    doFullSnapshot: true,
    tempCompareSnapshot: "",
    noChangesDetected: false,
  )

  # If forcing full snapshot, skip all change detection
  if config.forceFull:
    return ok(fullDecision)

  let parent = findUsableParent(config, snapshotDir).valueOr:
    return err(error)
  if parent.isNone:
    return ok(fullDecision)

  # A dry run creates no comparison snapshot, so assume there are changes
  if config.dryRun:
    return ok(
      SnapshotDecision(
        parentSnapshot: parent,
        doFullSnapshot: false,
        tempCompareSnapshot: "",
        noChangesDetected: false,
      )
    )

  # Create temporary readonly snapshot for comparison
  let tempPath = snapshotDir / (TempComparePrefix & "." & $getpid())

  retry(
    config.retryCount,
    config.retryDelay,
    proc(): YabbResult[void] {.raises: [].} =
      operations.createSnapshot(
        srcDir, tempPath, readonly = true, dryRun = config.dryRun
      ),
    "Creating temp snapshot for change detection",
  ).isOkOr:
    return err(error)

  # Check for changes using readonly temp snapshot
  let changesRes = detectChanges(parent.get, tempPath, config)
  if changesRes.isErr and changesRes.error.code != ecNoChanges:
    discard deleteSubvolume(tempPath, config.dryRun)
    return err(changesRes.error)

  ok(
    SnapshotDecision(
      parentSnapshot: parent,
      doFullSnapshot: false,
      tempCompareSnapshot: tempPath,
      noChangesDetected: changesRes.isErr,
    )
  )

proc createBackupSnapshot*(
    config: YabbConfig, srcDir: string, snapshotDir: string
): YabbResult[Snapshot] =
  ## Create a new btrfs snapshot with full backup workflow
  let timestamp = now().utc
  let snapshotName = formatSnapshotName(timestamp)
  let snapshotPath = snapshotDir / snapshotName

  # Ensure snapshot directory exists
  ensureDir(snapshotDir, config.dryRun).isOkOr:
    return err(error)

  # Determine snapshot strategy - all decisions made upfront (immutable)
  let decision = determineSnapshotDecision(config, srcDir, snapshotDir).valueOr:
    return err(error)

  # Cleanup temp snapshot when done
  defer:
    if decision.tempCompareSnapshot.len > 0 and dirExists(decision.tempCompareSnapshot):
      discard deleteSubvolume(decision.tempCompareSnapshot, config.dryRun)

  # Check if no changes were detected
  if decision.noChangesDetected:
    info "No changes detected, skipping snapshot"
    return err(noChangesError("No changes detected"))

  # Use immutable references from decision
  let parentSnapshot = decision.parentSnapshot
  let doFullSnapshot = decision.doFullSnapshot

  # The failure path deletes destPath, so it must not hold an older backup
  let destPath = $config.dstDir / snapshotName
  if dirExists(destPath):
    return err(btrfsError("Destination snapshot already exists: " & destPath))

  # Create writable snapshot first (need to set xattrs before making readonly)
  let createRes = retry(
    config.retryCount,
    config.retryDelay,
    proc(): YabbResult[void] {.raises: [].} =
      operations.createSnapshot(
        srcDir, snapshotPath, readonly = false, dryRun = config.dryRun
      ),
    "Creating snapshot",
  )
  if createRes.isErr:
    return err(createRes.error)

  # Set metadata properties (must be done BEFORE making readonly)
  let uuid =
    try:
      $genUUID()
    except OSError, IOError:
      "unknown-" & $now().utc.toTime.toUnix
  let snapshotType = if doFullSnapshot: stFull else: stIncremental
  let chainPos =
    if parentSnapshot.isSome:
      getChainPosition(parentSnapshot.get) + 1
    else:
      0

  if not config.dryRun:
    # Get optional system info
    let kernelRes = runCommand("uname", ["-r"])
    let kernel =
      if kernelRes.isOk and kernelRes.value.output.strip.len > 0:
        Opt.some(kernelRes.value.output.strip())
      else:
        Opt.none(string)

    let fsUuidRes = runCommand("btrfs", ["filesystem", "show", srcDir])
    let fsUuid =
      if fsUuidRes.isOk:
        let match = fsUuidRes.value.output.find("uuid: ")
        if match >= 0:
          Opt.some(
            fsUuidRes.value.output[
              match + 6 ..< min(match + 42, fsUuidRes.value.output.len)
            ]
          )
        else:
          Opt.none(string)
      else:
        Opt.none(string)

    # Get additional metadata
    let fsLabel = getFilesystemLabel(srcDir)
    let platform = Opt.some(getPlatform())

    # Set metadata - fail if this fails

    setSnapshotMetadata(
      snapshotPath,
      SnapshotMetadata(
        uuid: uuid,
        timestamp: timestamp,
        snapshotType: snapshotType,
        parent: parentSnapshot,
        chainPosition: chainPos,
        chainLength: chainPos + 1,
        compression: $config.compression.algo & ":" & $config.compression.level,
        source: Opt.some(srcDir),
        hostname: Opt.some(getHostname()),
        kernel: kernel,
        fsUuid: fsUuid,
        fsLabel: fsLabel,
        platform: platform,
        destination: Opt.some($config.dstDir),
        sizeBytes: 0,
      ),
      config.dryRun,
    ).isOkOr:
      return err(error)

    # Now make snapshot read-only for sending
    operations.setReadonly(snapshotPath, true, config.dryRun).isOkOr:
      return err(error)

  # Build send args - immutable conditional expression
  let isIncremental = parentSnapshot.isSome and not doFullSnapshot
  let compressArgs =
    if config.compress:
      @["--compressed-data"]
    else:
      @[]
  let sendArgs =
    if isIncremental:
      compressArgs & @["-c", parentSnapshot.get, "-p", parentSnapshot.get, snapshotPath]
    else:
      compressArgs & @[snapshotPath]

  if isIncremental:
    info "Performing incremental snapshot send from parent"
  else:
    info "Performing full snapshot send"

  # Stream btrfs send | pv | btrfs receive (no temp files)
  let streamRes = retry(
    config.retryCount,
    config.retryDelay,
    proc(): YabbResult[void] {.raises: [].} =
      let sent = runBtrfsSendReceive(sendArgs, $config.dstDir, config.dryRun)
      if sent.isErr:
        # Nothing of a failed attempt may stay behind looking like a backup
        discardFailedCopy(destPath, config.dryRun).isOkOr:
          return err(btrfsError(sent.error.msg & ". " & error.msg))
      sent,
    "Streaming snapshot to destination",
  )
  if streamRes.isErr:
    # Cleanup source snapshot on failure to prevent chain corruption
    warn "Send failed, cleaning up source snapshot", path = snapshotPath
    discard deleteSubvolume(snapshotPath, config.dryRun)

    # Don't silently fallback - user should investigate and use --force-full if needed
    if parentSnapshot.isSome and not doFullSnapshot:
      return err(
        btrfsError(
          "Incremental send failed. Parent may be corrupted. " &
            "Use --forceFull for full backup. Error: " & streamRes.error.msg
        )
      )
    return err(streamRes.error)

  # Update chain length on all snapshots in the chain
  if not config.dryRun:
    let newChainLength = chainPos + 1
    discard updateChainLength(snapshotDir, newChainLength, config.dryRun)

  # Verify the source snapshot
  let verifyRes = verifySnapshot(snapshotPath, config)
  if verifyRes.isErr:
    return err(verifyRes.error)

  # Verify the destination snapshot (btrfs send preserves xattrs)
  let destVerifyRes = verifySnapshot(destPath, config)
  let copyRes =
    if config.dryRun:
      YabbResult[bool].ok(true)
    else:
      isReceivedCopy(snapshotPath, destPath)
  if destVerifyRes.isErr or not copyRes.valueOr(false):
    let reason =
      if destVerifyRes.isErr:
        destVerifyRes.error.msg
      else:
        "it is not a complete copy of " & snapshotPath
    # Remove both sides, so that neither is taken for a backup or used as parent
    discard deleteSubvolume(snapshotPath, config.dryRun)
    let removed = discardFailedCopy(destPath, config.dryRun)
    return err(
      btrfsError(
        "Destination snapshot verification failed: " & reason &
          (if removed.isErr: ". " & removed.error.msg else: "")
      )
    )

  # Update last snapshot tracking
  saveLastSnapshot(snapshotPath, config.dryRun).isOkOr:
    warn "Failed to update last snapshot reference", error = error.msg

  info "Snapshot created successfully", path = snapshotPath

  ok(
    Snapshot(
      path: snapshotPath,
      name: snapshotName,
      timestamp: timestamp,
      snapshotType: snapshotType,
      parent: parentSnapshot,
      uuid: uuid,
      verified: true,
    )
  )

proc tryParseSnapshot(path: string): Opt[Snapshot] =
  ## Try to parse a path as a valid snapshot, returning None if invalid
  let name = extractFilename(path)
  if not name.startsWith(SnapshotPrefix):
    return Opt.none(Snapshot)
  let tsRes = parseSnapshotTimestamp(name)
  if tsRes.isErr:
    debug "Skipping invalid snapshot", path = path, error = tsRes.error.msg
    return Opt.none(Snapshot)
  Opt.some(
    Snapshot(
      path: path,
      name: name,
      timestamp: tsRes.value,
      snapshotType: stFull, # Will be updated if we read metadata
      parent: Opt.none(string),
      uuid: "",
      verified: false,
    )
  )

proc listSnapshots*(snapshotDir: string): YabbResult[seq[Snapshot]] =
  ## List all valid snapshots in directory
  if not dirExists(snapshotDir):
    return ok(newSeq[Snapshot]())

  let entries =
    try:
      toSeq(walkDir(snapshotDir, checkDir = true))
    except OSError as e:
      return err(btrfsError("Failed to list snapshots: " & e.msg))

  # Filter directories, parse as snapshots, keep valid ones
  let snapshots = entries
    .filterIt(it.kind == pcDir)
    .mapIt(tryParseSnapshot(it.path))
    .filterIt(it.isSome)
    .mapIt(it.get)

  ok(snapshots)

{.pop.}
