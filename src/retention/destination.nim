# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2023-2026 Aryan Ameri
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#

## Destination retention - deletes old received snapshots from dstDir
##
## Off unless [retention.destination] is configured. "daily = 7" keeps the newest
## snapshot of each of the 7 most recent days WHICH HAVE ONE (UTC), and likewise for
## the other tiers. Gaps between backups therefore never cost a backup its place,
## unlike the source policy, which looks at fixed calendar windows before now.
##
## Anything doubtful means that nothing is deleted.

import std/[algorithm, options, os, sequtils, sets]
import ../wrappers/log
import ../types
import ../errors
import ../btrfs/[snapshot, operations]
import ../utils/[functional, shutdown]
import policy

type
  DestCandidate* = object ## A snapshot in dstDir, with its btrfs identity
    snapshot*: Snapshot
    info*: SubvolumeInfo

  DestRetentionPlan* = object ## What to keep and delete, newest first
    keep*: seq[Snapshot]
    delete*: seq[Snapshot]
    ignored*: seq[Snapshot] ## Not read-only or not received: never touched

{.push raises: [].}

proc newestPerPeriod*(
    newestFirst: seq[Snapshot], period: RetentionPeriod, count: Natural
): seq[Snapshot] =
  ## Newest snapshot in each of the `count` most recent periods which have one
  let keys = newestFirst.mapIt(getRetentionKey(period, it.timestamp))
  let newest =
    toSeq(0 ..< newestFirst.len).filterIt(it == 0 or keys[it] != keys[it - 1])
  newest[0 ..< min(count.int, newest.len)].mapIt(newestFirst[it])

func isEligible(candidate: DestCandidate): bool =
  candidate.info.readonly and candidate.info.receivedUuid.isSome and
    isValidSnapshotName(candidate.snapshot.name)

proc planDestinationRetention*(
    candidates: seq[DestCandidate],
    sourceIds: HashSet[string],
    currentName: string,
    policy: RetentionPolicy,
): YabbResult[DestRetentionPlan] =
  ## Decide which destination snapshots to keep. Always keeps the newest one, the
  ## one just made, and every one whose source snapshot still exists (it may be
  ## needed as incremental parent).
  if not policy.isEnabled:
    return err(btrfsError("Destination retention policy keeps nothing"))
  if sourceIds.len == 0:
    return err(btrfsError("No source snapshots found to compare with"))

  let newestFirst = candidates.filter(isEligible).mapIt(it.snapshot).sorted(
      proc(a, b: Snapshot): int {.raises: [].} =
        cmp(b.timestamp, a.timestamp)
    )
  if newestFirst.allIt(it.name != currentName):
    return err(btrfsError("The new backup is not among the destination snapshots"))

  let protectedNames = candidates
    .filterIt(it.info.receivedUuid.valueOr("") in sourceIds)
    .mapIt(it.snapshot.name)
  let tiers = [
    (rpHourly, policy.hourly),
    (rpDaily, policy.daily),
    (rpWeekly, policy.weekly),
    (rpMonthly, policy.monthly),
    (rpYearly, policy.yearly),
  ]
  let tierNames =
    tiers.mapIt(newestPerPeriod(newestFirst, it[0], it[1]).mapIt(it.name)).concat()
  let keepNames =
    (@[newestFirst[0].name, currentName] & protectedNames & tierNames).toHashSet()

  ok(
    DestRetentionPlan(
      keep: newestFirst.filterIt(it.name in keepNames),
      delete: newestFirst.filterIt(it.name notin keepNames),
      ignored: candidates.filterIt(not it.isEligible).mapIt(it.snapshot),
    )
  )

proc readCandidates(dir: string): YabbResult[seq[DestCandidate]] =
  ## List snapshots in a directory with their identity; any failure fails the whole
  let snapshots = listSnapshots(dir).valueOr:
    return err(error)
  let infos = snapshots.filterIt(isValidSnapshotName(it.name)).mapIt(
      (it, getSubvolumeInfo(it.path))
    )
  let failed = infos.findFirst(it[1].isErr)
  if failed.isSome:
    return err(failed.get[1].error)
  ok(infos.mapIt(DestCandidate(snapshot: it[0], info: it[1].value)))

proc applyDestinationRetention*(
    config: YabbConfig, current: Snapshot
): YabbResult[tuple[kept, deleted, failed: int]] =
  ## Delete old snapshots from dstDir. Call only after `current` was sent and
  ## verified in this run. An error means that nothing was deleted.
  let policy = config.destinationRetention
  if not policy.isEnabled:
    return ok((kept: 0, deleted: 0, failed: 0))

  let source = readCandidates($config.snapshotDir).valueOr:
    return err(error)
  let existing = readCandidates($config.dstDir).valueOr:
    return err(error)

  # A dry run has made no snapshot, so add the one which it would have made
  let candidates =
    if config.dryRun:
      existing &
        DestCandidate(
          snapshot: current,
          info: SubvolumeInfo(receivedUuid: Opt.some("dry-run"), readonly: true),
        )
    else:
      existing

  let sourceIds = source.mapIt(it.info.sendIdentity.valueOr("")).toHashSet()
  if "" in sourceIds:
    return err(btrfsError("A source snapshot has no UUID"))

  let plan = planDestinationRetention(candidates, sourceIds, current.name, policy).valueOr:
    return err(error)

  plan.ignored.applyIt:
    warn "Ignoring destination snapshot which is not a complete copy", name = it.name
  plan.keep.applyIt:
    info "Keeping destination snapshot", name = it.name

  let outcomes = plan.delete.mapIt(
    block:
      let path = $config.dstDir / it.name
      if config.dryRun:
        info "DRY_RUN: Would delete destination snapshot", path = path
        true
      elif isShutdownRequested():
        false
      else:
        let res = deleteSubvolume(path)
        if res.isOk:
          info "Deleted destination snapshot", path = path
        else:
          warn "Failed to delete destination snapshot", path = path
        res.isOk
  )
  ok(
    (
      kept: plan.keep.len,
      deleted: outcomes.countIt(it),
      failed: outcomes.countIt(not it),
    )
  )

{.pop.}
