# ADR 051: Upgrade a Compose install with one command

**Proposed, 2026-12-25. Not implemented.**

## Context

An operator must be able to do maintenance on prefixd at any time, also during an
attack, without taking down the network or losing the protection that is active.

Today an upgrade is about twenty copied commands. The dangerous part comes after the
stop: a migration is one-way, leased rules leave the speaker within 60 seconds, and
the way back is a long guide section. `prefixdctl update verify` checks a release and
the host, but changes nothing and needs cosign installed by hand.

## Decision

`prefixdctl update apply 0.32.0` upgrades the bundled Compose setup: one controller, the
bundled PostgreSQL, one direct step. It runs on the host as the calling user. The
controller and the dashboard get no Docker access, and no upgrade starts by itself.

**What the network sees:** BGP sessions stay up, active rules stay, and new attacks get
no new rule until prefixd is back, usually in about a minute.

```text
running      verify, download, check, back up, test the backup, rehearse
------------ typed confirmation ------------
stopped      stop, hold the rules, copy the database, pin the images, start
running      ready: replace the dashboard, list what is left
             never ready: go back to the old version, once
```

A failure before the stop leaves the old version running. A failure before the images
are pinned starts the old container again. A failure after that is section 5.

### 1. Trust

The command goes on only if all of this holds. No flag skips a check.

- The signed manifest passes the seven certificate claims that `update verify` uses. Its
  version is the one typed and the one of this `prefixdctl`, and its commit is the one
  this `prefixdctl` was built from. A release therefore upgrades only to itself, and
  its steps, manual points and known Compose layouts are compiled in.
- Without cosign on `PATH`, the check runs in the official cosign image, by a compiled-in
  digest: calling user, no capabilities, read-only root, a fresh private folder. If
  Docker cannot run it, the result is "not verified".
- The images are pulled by the digests in the manifest.

**The first time**, from a version without `update apply`, the guide gives one short
script. It downloads the manifest, its signature and the existing
`prefixd-linux-<arch>.tar.gz`, checks the manifest with the same claims, checks that it
names the wanted version and the digest of that file, and unpacks `prefixdctl`. The
version is signed content, so an older release under a new name fails. This needs no new
release file. What remains to trust is the guide, as for the first install.

Rejected: separately signed `prefixdctl` files (a second trust path), and an upgrade
container with the Docker socket (it owns the host).

### 2. What is checked before the stop

The command changes only `PREFIXD_IMAGE` and `PREFIXD_DASHBOARD_IMAGE` in `.env`, through
a new file and a rename. Everything else must fit the new images as it is:

- **Compose files.** `release/upgrades.json` says `images_only` or `files` for each source
  version. `files` is refused with the guide link. The rendered services that the
  command touches or needs must match a known layout and the running containers. An own
  override file, another database address or a published PostgreSQL port is refused.
- **Images.** Environment, volumes, entrypoint, command and user must be equal in the old
  and new image, for controller and dashboard. A difference is refused.
- **Configuration.** The new and the old `--check` pass on the files. Their digests are
  kept; a change before the end stops the upgrade or the way back.
- **Owner.** The lease owner that the running controller reports must equal the one from
  the files and the database.
- **Database.** Settings, rights, comment, connection limit or another owner on the
  database itself are refused, because a copy does not have them. The query is the one of
  the [PostgreSQL 16 to 18 guide](../how-to/upgrading.md#postgresql-16-to-18) plus the
  connection limit. A session that is not the controller is refused too.
- **Space.** Free bytes are read on the real database volume and in the backup folder. The
  volume needs twice the database, the WAL of the rehearsal and 2 GB; if both are one
  disk, the dump comes on top.
- **Routes.** Refused are a pending withdrawal, an enforced scrubber diversion that has
  not ended (it cannot be held), an unknown lease with leased rules, and a speaker below
  the minimum. These run again after the confirmation and after the stop.

**Rehearsal.** A dump goes to a private folder and is restored into a scratch database.
The command copies that database the way it will later copy the real one, and the new
version migrates it. This tests the backup and the rights, and measures copy and
migration. Both scratch databases are removed before the stop.

**Manual points.** Each source version in `release/upgrades.json` has points with one
sentence and a guide link: `check` (the command tests it), `before` (shown before the
confirmation) or `after` (shown at the end). The release check refuses an upgrade note that
is neither a point nor listed under `not_shown` with a reason, for every skipped release
too. New alert rules, a new Compose file and a new speaker are `after` points. The list
says first that a plain `docker compose up -d` with a new Compose file can restart the
speaker.

### 3. Active rules are held, for at most five minutes

While prefixd is stopped, the command renews the lease so that active leased rules
stay, also past their own end. Nobody can withdraw a rule in that time. **All renewals
together end at one latest time: five minutes after the stop begins.** It is fixed once,
stored, and kept by every rerun. The plan names it before the confirmation.

| Step | Allowed |
|---|---|
| Stop the old version (Compose grace period) | 65 s |
| Read the speaker, renew | 5 s |
| Copy | twice the measured time, `C` |
| Start, migrate, notice a failure | 30 s + three times the measured time, `M` |
| Go back: stop, check, swap, start, ready | 60 s |
| Last lease of a controller that started and died | 60 s |

That is 220 s + 2`C` + 3`M`. With leased rules active, the plan is refused if it is more
than 300 s, so if 2`C` + 3`M` is over 80 s; the message names both times. Four minutes would
leave 20 s for both, too little for a busy disk. Without leased rules there is no such
limit. The last row is `blackhole.lease_seconds`: with a longer setting the latest time
moves by the difference, and the plan shows that number.

- **The speaker says what is true.** The command prints only an end time that it has just
  read from the speaker. A new controller renews to its own 60 seconds and so shortens
  the hold. After a failed start the command reads, renews to the latest time, reads again.
- It never shortens a lease, never renews for less than 5 seconds (the rustbgpd minimum)
  and never while a withdrawal is pending. A missing answer is an error, not "no rules".
- If a withdrawal or diversion appeared during the stop, or the renewal fails, the old
  version starts again.
- Rules without a lease stay until a controller withdraws them. They are counted apart.

**One helper, one fence.** A helper container from the new image is created before the
stop and waits for the controller fence. It gets it when the old process is gone, renews
at once, and makes the copy in the same session. It renews again if the lease got shorter
before Docker reports the old container as stopped. It leaves when `.env` is written and
the new version may start. It also leaves when the command dies.

### 4. The database copy

`CREATE DATABASE prefixd_before_0_32_0 TEMPLATE prefixd STRATEGY FILE_COPY` holds the
last state before the migration. PostgreSQL makes it completely or not at all, and
refuses while another session is connected. `FILE_COPY` writes almost no WAL; the default
writes the whole database again and stopped PostgreSQL in every full-disk test.

The free space is read again after the stop. If the disk fills up anyway, PostgreSQL can
stop and restart until there is space. The command calls this state **"the database is
recovering"**: it waits within the limit, then says how much space to free and that
`update back` continues. It never starts a controller against it.

### 5. Going back

The command goes back by itself in exactly one case: **the new version never became ready,
the copy is complete, and the old version's check passes.** The confirmation says so.

**Proof of ready.** The controller opens its port and loads its certificate, then writes
its version and the time into one row for its lease owner, and only then starts its
background tasks and answers requests. A standby writes the row when it takes the fence.
If the write fails, the controller exits. The row counts if it differs from the one in
the copy. If the table is missing at the old schema, the new version was
never ready. If it is missing at a newer schema or cannot be read, the command does not go
back. Before this row, a controller writes only what the old version also writes from the
same files at its next start: configured safelist entries, the end of open attacks they
cover, the speaker target, and missing origin labels with their audit entry. This is the
only loss, and the reason why no list of "work" is needed.

**Failed** means: the container exited twice, or there is no progress for 60 seconds. A
higher schema version or a working migration session is progress. Three minutes after the
stop begins, a version that is not ready also counts as failed if leased rules are active;
without them the last resort is ten minutes plus 3`M`.

1. Stop the new controller, keep its last log lines, and check the three conditions.
   A stopped container also stays stopped after a reboot.
2. Read and renew the lease, up to the latest time.
3. Pin the old images. Then swap in one transaction: `prefixd` becomes
   `prefixd_failed_<time>`, the copy becomes `prefixd`. Nothing is deleted.
4. Start the old version and wait until it is ready.

PostgreSQL cannot rename a database while a session is connected, so the fence is given
up just before the swap. A controller that connects in that moment makes the swap fail
and changes nothing.

This is tried once. If the old version does not start either, by minute four with leased
rules active, the command stops it, reads the speaker and prints the true state and the
next command. `prefixdctl update back` does
the same steps, with the same conditions, after an interruption.

**After the new version was ready, nothing goes back by itself.** The command never
restores a dump. Both cases link the guide.

Rejected: waiting for a person to type `update back`. Within these conditions there is
nothing to decide, and the rules run out meanwhile. The price: a cause outside prefixd,
such as a dead disk, also leads to the swap, and then the old version fails too.

### 6. Confirmation, state and reruns

The operator types the version again. Automation passes `--confirm 0.32.0`; it is refused if
rules are active or a `before` point exists. `--plan` stops before the downloads.

One file, `.prefixd/update.json` (mode 0600, no secrets), holds both versions, the image
digests, the configuration digests, the backup folder, the latest time and "the copy is
final". It is written before the stop and synced to disk. "Final" is set before the images
are pinned; from then on the copy is never made again, also when a release has no
migration. A rerun compares the file with containers, `.env`, database names and speaker,
and reality wins. If the old version runs on its old images, that attempt is over and the
next one starts from the beginning. Otherwise a rerun skips the checks that need a running
controller.

One lock beside the file covers `apply` and `back`. After the stop, the command ignores
Ctrl-C and a closed terminal until it reaches a named state.

Exit codes: 0 done, 7 refused, 8 not verified, 1 failed and the old or new version runs,
and a new code 14 for "prefixd is not running".

## After an interruption

This table is for a command that was killed. **A reboot and `docker compose down` also stop
the speaker: BGP sessions drop, and all rules are gone until a controller runs.** Data and
the state file stay. After `down`, `apply` and `back` start PostgreSQL and the speaker first.

| Killed during | State | After a reboot | Plain `up -d` | After `down` | Next |
|---|---|---|---|---|---|
| Checks, backup, rehearsal | Old version runs; scratch files may be left | Old runs | No change | `up -d` starts the old | `apply` cleans up |
| Stop, hold, copy | Old images and data, stopped; rules end at the latest time | **Stays stopped** | Starts the old | `up -d` starts the old | `apply` or `up -d` |
| Start, migration | New images, final copy; new version starting or failing | New starts | Starts the new | `up -d` starts the new | `apply` waits for it or goes back |
| Going back, before the swap | Old images, new data, stopped | **Stays stopped** | Old refuses the data, no change | The same | `back` |
| Going back, after the swap | Old images and data, stopped or starting | Stopped or old runs | Starts the old | `up -d` starts the old | `back` or `up -d` |
| Dashboard | New version runs | New runs | Replaces the dashboard | `up -d` starts the new | `apply` finishes |

In the third row nobody enforces the latest time: while Docker restarts a failing version,
each start renews for 60 seconds, until the last leased rule has reached its own end.

## What the operator sees

A good run:

```text
Upgrade prefixd 0.31.1 to 0.32.0

  Release                   ok, signature verified
  Your configuration        ok with 0.32.0, and with 0.31.1 for the way back
  Backup                    ok, tested: /home/ops/prefixd-backup/20261225-2110
  Database change           39 to 45, took 2 s on a copy
  Active rules              3 with a lease, 1 without

prefixd will be stopped for about a minute. BGP sessions and active rules stay.
  - New attacks get no rule until prefixd is back.
  - A rule can stay past its end, at most until 5 minutes after the stop.
  - If 0.32.0 does not start, prefixd goes back to 0.31.1 by itself.

Before you continue: scripts that read operations.incident need a change.  <guide link>

Type 0.32.0 to start, or press Enter to stop: 0.32.0

  Stopping 0.31.1           21:14:10 UTC, rules held until 21:19:10 UTC at the latest
  Database copied           ok
  0.32.0 started            ok, ready at 21:14:52 UTC
  Rules                     4 of 4 still there
  Dashboard                 ok

Done. prefixd 0.32.0 is running. Still to do, no hurry:
  - Install the new alert rules.  <guide link>
  - In a few days, delete the old copy:
    docker compose exec postgres dropdb -U prefixd prefixd_before_0_32_0
```

The new version does not start:

```text
  0.32.0 started            FAILED, it stopped twice:
                            "Cannot assign requested address (os error 99)"
  Going back to 0.31.1      ok, ready at 21:15:20 UTC
  Rules                     4 of 4 still there

prefixd 0.31.1 is running again with your data. The upgrade was not done.
The failed database is kept: prefixd_failed_20261225_2115
```

The worst case, neither version starts:

```text
PREFIXD IS NOT RUNNING.

  New attacks get no rule.
  3 rules with a lease stay until 21:19:10 UTC (3 minutes), then they are removed.
  1 rule without a lease stays until prefixd runs again.
  Your data is safe in the database prefixd.

  0.32.0 did not start:  "Cannot assign requested address (os error 99)"
  0.31.1 did not start:  "Cannot assign requested address (os error 99)"

Do not run "docker compose up" or "docker compose down" now.
Fix the cause, then run:

    /home/ops/prefixdctl update back

If you need a rule before that, set it on the router:  <guide link>
```

## Slices

Each one can merge alone. The first version is for the `rustbgpd` profile. GoBGP is
refused: its step to 0.32 needs a new Compose file and restarts GoBGP. A 0.32.1 that lists
0.31.1 as a source can bring the command, so 0.32.0 need not wait.

| Slice | Passes when | Must fail (negative control) |
|---|---|---|
| 1. cosign image; script for the first download | A published release verifies on a host without cosign, on both architectures | One changed byte; a wrong workflow; an older release under the new version; an unknown image digest says "not verified" |
| 2. Ready row | The row is there before the first answer and the first background task | A busy port, a bad certificate or a read-only database leaves no row and no answer |
| 3. `apply --plan` and points | It names every refusal and changes nothing | A new upgrade note without a point; an edited mount; an image with one more variable; each database setting; a seeded password appears nowhere |
| 4. Helper: rehearse, hold, copy | The lease ends at the latest time and no later; the copy is made under the fence | A running controller; a pending withdrawal; a longer lease already there; another owner; a full disk |
| 5. `apply` and `back` | The previous release with its unchanged files and the full stack, on PostgreSQL 16 and 18, upgrades: rule IDs, deadlines and lease generation stay, no repairs, speaker and PostgreSQL not recreated | Kill at every row of the table, then reboot, `up -d` or `down`, and continue; a version that dies after its first renewal goes back; one that was ready does not; both fail; the test without the copy step fails |
| 6. Later | GoBGP; own override files; download by the installed version; dashboard shows the command | Set with each one |

Slices 2, 4 and 5 get a second review. Slice 5 is the proof for `images_only`, and the
release workflow runs it for every listed source. Tests accept a test signature only
in a `test-utils` build; the release workflow checks that a release has none.

## Consequences

- The controller gets one new table and starts its background tasks after its port is open.
- The copy doubles the database on disk until someone deletes it, holds the same customer
  data, and must be gone before PostgreSQL 16 to 18.
- A large database on a slow disk cannot be upgraded this way while leased rules are active.
- If the host stalls longer than the allowed steps, rules end before prefixd is back.
- If the new version was ready and fails later, the way back is still the guide. This is
  the largest gap that remains.

## Appendix: what was tried

2026-12-25, published images, PostgreSQL 16.16 and 18.7, rustbgpd 0.88.0, prefixd 0.30.0 to
0.31.1 (schema 28 to 39), one leased rule, no router, a busy host.

- **Normal run, 525 MB:** stop 37 s, copy 6 s, start 32 s. With one renewal the rule stayed
  and the new controller repaired none. Unchanged Compose files of 0.30.0 worked.
- **Crash after the first renewal** (an address it cannot bind): the lease fell from 269 s to
  60 s at once. The second exit came within 2 s. Stop, read, renew, swap, start: the old
  version was ready 56 s after the stop began, 31 s of them the stop. The rule was still there.
- **Stalled host:** the same trial once took 3 minutes for the stop and the lease ran out.
  Going back still worked and the rule came back.
- **`FILE_COPY`:** about 2 KB of WAL instead of 174 to 512 MB. 200 to 560 MB took 0.2 to 2 s,
  3 GB took 83 s while the disk was overloaded.
- **Full disk:** the default copy stopped PostgreSQL 16 and 18. `FILE_COPY` gave a plain error
  on 16; 18 gave the error and then went into recovery too. After space was freed, both
  answered within 4 s with all rows.
- **Fence:** its session can make the copy. Copy and rename fail beside another session.
- **First download:** a script accepted 0.31.1, refused another version and a changed file.
- Not tried: schema 45, GoBGP, a router, a real reboot.
