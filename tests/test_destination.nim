# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2023-2026 Aryan Ameri
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#

## Tests for destination retention: selection, safety rules and configuration

import unittest
import std/[os, sequtils, sets, times]

import ../src/types
import ../src/config
import ../src/btrfs/[operations, snapshot]
import ../src/retention/[destination, policy]

const Policy = RetentionPolicy(daily: 7, weekly: 4, monthly: 6)

proc snap(name: string): Snapshot =
  Snapshot(
    path: "/dst/" & name, name: name, timestamp: parseSnapshotTimestamp(name).get
  )

proc candidate(name: string, received = "id-", readonly = true): DestCandidate =
  let id =
    if received == "id-":
      Opt.some("id-" & name)
    elif received.len > 0:
      Opt.some(received)
    else:
      Opt.none(string)
  DestCandidate(
    snapshot: snap(name), info: SubvolumeInfo(receivedUuid: id, readonly: readonly)
  )

proc dailyNames(first: DateTime, days: int): seq[string] =
  toSeq(0 ..< days).mapIt(formatSnapshotName(first + initDuration(days = it)))

proc loadToml(body: string): YabbResult[YabbConfig] =
  let path = getTempDir() / "yabb_test_destination.toml"
  writeFile(
    path,
    "[paths]\nsrc_dir = \"/tmp\"\ndst_dir = \"/tmp\"\nsnapshot_dir = \"/tmp\"\n" & body,
  )
  defer:
    removeFile(path)
  loadConfig(path)

suite "Destination retention - selection":
  test "daily backups for a year keep 7 daily, 4 weekly, 6 monthly":
    # Ends on Thursday 24 December 2026
    let names = dailyNames(dateTime(2025, mDec, 25, 13, 30, 0, zone = utc()), 365)
    let plan = planDestinationRetention(
      names.mapIt(candidate(it)), ["other"].toHashSet, names[^1], Policy
    ).get
    check plan.keep.mapIt(it.name[7 .. 16]) ==
      @[
        "2026-12-24", "2026-12-23", "2026-12-22", "2026-12-21", "2026-12-20",
        "2026-12-19", "2026-12-18", "2026-12-13", "2026-12-06", "2026-11-30",
        "2026-10-31", "2026-09-30", "2026-08-31", "2026-07-31",
      ]
    check plan.delete.len == 365 - plan.keep.len

  test "gaps do not use up places":
    let names =
      @[
        "backup.2025-01-10T000000Z", "backup.2025-03-10T000000Z",
        "backup.2025-06-10T000000Z", "backup.2026-01-10T000000Z",
      ]
    let plan = planDestinationRetention(
      names.mapIt(candidate(it)), ["other"].toHashSet, names[^1], Policy
    ).get
    check plan.delete.len == 0

  test "only the newest of a day is kept":
    let names = @["backup.2026-01-10T000000Z", "backup.2026-01-10T120000Z"]
    let plan = planDestinationRetention(
      names.mapIt(candidate(it)), ["other"].toHashSet, names[1], Policy
    ).get
    check plan.keep.mapIt(it.name) == @[names[1]]
    check plan.delete.mapIt(it.name) == @[names[0]]

  test "a week across New Year is one week":
    check getRetentionKey(rpWeekly, dateTime(2025, mDec, 31, zone = utc())) ==
      getRetentionKey(rpWeekly, dateTime(2026, mJan, 2, zone = utc()))

suite "Destination retention - safety":
  let old = "backup.2026-01-10T000000Z"
  let new = "backup.2026-01-10T120000Z"

  test "keeps a copy whose source snapshot still exists":
    let plan = planDestinationRetention(
      @[candidate(old), candidate(new)], ["id-" & old].toHashSet, new, Policy
    ).get
    check plan.delete.len == 0

  test "never deletes writable or incomplete snapshots":
    let plan = planDestinationRetention(
      @[
        candidate("backup.2026-01-10T010000Z", received = ""),
        candidate("backup.2026-01-10T020000Z", readonly = false),
        candidate(new),
      ],
      ["other"].toHashSet,
      new,
      Policy,
    ).get
    check plan.delete.len == 0
    check plan.ignored.len == 2

  test "deletes nothing if the new backup is missing or incomplete":
    check planDestinationRetention(@[candidate(old)], ["other"].toHashSet, new, Policy).isErr
    check planDestinationRetention(
      @[candidate(old), candidate(new, received = "")], ["other"].toHashSet, new, Policy
    ).isErr

  test "deletes nothing without source snapshots or without a policy":
    check planDestinationRetention(
      @[candidate(old), candidate(new)], initHashSet[string](), new, Policy
    ).isErr
    check planDestinationRetention(
      @[candidate(old), candidate(new)], ["other"].toHashSet, new, RetentionPolicy()
    ).isErr

suite "Destination retention - configuration":
  test "off by default":
    check not loadToml("[retention]\ndaily = 7\n").get.destinationRetention.isEnabled
    check not loadToml("").get.destinationRetention.isEnabled

  test "all zero means off":
    check not loadToml("[retention.destination]\ndaily = 0\n").get.destinationRetention.isEnabled

  test "periods left out are zero, and the source policy is not affected":
    let cfg =
      loadToml("[retention.destination]\ndaily = 7\nweekly = 4\nmonthly = 6\n").get
    check cfg.destinationRetention == Policy
    check cfg.retention.hourly == DefaultRetentionHourly
    check cfg.withOverrides(false, false, false).destinationRetention == Policy

  test "typos and invalid values are errors":
    check loadToml("[retention.destination]\ndayly = 7\n").isErr
    check loadToml("[retention.destination]\ndaily = -1\n").isErr
    check loadToml("[retention.destination]\ndaily = \"7\"\n").isErr

suite "Subvolume identity":
  const Shown =
    "snap\n\tName: \t\t\tsnap\n\tUUID: \t\t\taaa\n\tParent UUID: \t\tppp\n" &
    "\tReceived UUID: \t\tbbb\n\tFlags: \t\t\treadonly\n"

  test "parses UUIDs and flags":
    let info = parseSubvolumeInfo(Shown)
    check info.uuid == Opt.some("aaa")
    check info.receivedUuid == Opt.some("bbb")
    check info.readonly
    check info.sendIdentity == Opt.some("bbb")

  test "dash means absent":
    let info =
      parseSubvolumeInfo("\tUUID: \t\taaa\n\tReceived UUID: \t-\n\tFlags: \t-\n")
    check info.receivedUuid.isNone
    check not info.readonly
    check info.sendIdentity == Opt.some("aaa")
