# ADR 051: Upgrade a Compose install with one command

**Accepted, 2026-12-25. Amended 2026-12-26: recovery, copy permission and lease timing.**

## Context

An operator must be able to do maintenance on prefixd at any time, also during an attack,
without taking down the network or losing the protection that is active.

Today an upgrade is about twenty copied commands. The dangerous part comes after the stop: a
migration is one-way, leased rules leave the speaker within 60 seconds, and the way back is
a long guide section. `prefixdctl update verify` checks a release and the host, but changes
nothing and needs cosign installed by hand.

## Decision

`prefixdctl update apply 0.32.0` upgrades the bundled Compose setup: one controller, the
bundled PostgreSQL, one direct step. It runs on the host as the calling user. The controller
and the dashboard get no Docker access, and no upgrade starts by itself.

**What the network sees:** BGP sessions stay up, active rules stay, and new attacks get no
new rule until prefixd is back, usually in about a minute.

```text
running      verify, download, check, back up, test the backup, rehearse
------------ typed confirmation ------------
stopped      stop, hold the rules, copy the database, pin the images, start
running      ready: replace the dashboard, list what is left
             never ready: go back to the old version, once
```

A failure before the stop leaves the old version running. A failure before the images are
pinned starts the old container again. A failure after that is section 5.

### 1. Trust

The command goes on only if all of this holds. No flag skips a check.

- The signed manifest passes the seven certificate claims that `update verify` uses. Its
  version is the one typed and the one of this `prefixdctl`, and its commit is the one this
  `prefixdctl` was built from. A release therefore upgrades only to itself, and its steps,
  manual points and known Compose layouts are compiled in.
- Without cosign on `PATH`, the check runs in the official cosign image, by a compiled-in
  digest: calling user, no capabilities, read-only root, a fresh private folder. If Docker
  cannot run it, the result is "not verified".
- The images are pulled by the digests in the manifest.

**The first time**, from a version without `update apply`, the guide gives one short script.
It downloads the manifest, its signature and the existing `prefixd-linux-<arch>.tar.gz`,
checks the manifest with the same claims, checks that it names the wanted version and the
digest of that file, and unpacks `prefixdctl`. The version is signed content, so an older
release under a new name fails. This needs no new release file. What remains to trust is the
guide, as for the first install.

Rejected: separately signed `prefixdctl` files (a second trust path), and an upgrade
container with the Docker socket (it owns the host).

### 2. What is checked before the stop

The command changes only `PREFIXD_IMAGE` and `PREFIXD_DASHBOARD_IMAGE` in `.env`, through a
new file and a rename. Everything else must fit the new images as it is:

- **Compose files.** `release/upgrades.json` says `images_only` or `files` for each source
  version. `files` is refused with the guide link. The rendered services that the command
  replaces must match a known layout and the running containers. PostgreSQL and the speaker
  keep running and may be older, as after an upgrade by the guide: only their version, their
  data volume or socket and their network are checked. An own override file, another database
  address or a published PostgreSQL port is refused.
  The optional `router-check` reader inherits the controller image pin. Ignore that
  image in the layout comparison only when it matches the controller. Neither
  direction replaces the reader. The helper sees the read-only reports volume,
  not the reader's keys. Start or update the reader separately after success.
- **Images.** Environment, volumes, entrypoint, command and user must be equal in the old
  and new image, for controller and dashboard. The one reviewed addition is
  `BUN_CONFIG_DNS_TIME_TO_LIVE_SECONDS=0` in the dashboard: Bun must resolve the
  replacement controller's address instead of using its cached address. A change
  to an existing value, a duplicate or any other difference is refused.
- **Configuration.** The new and the old `--check` pass on the files. The new one runs in the
  new controller image, without a network and with the environment and the mounts, read-only,
  of the running controller. No copy of the files is made. Their digests are kept; a change
  before the end stops the upgrade or the way back.
- **Owner.** The lease owner that the running controller reports must equal the one from the
  files and the database.
- **Database.** Settings, rights, comment, connection limit or another owner on the database
  itself are refused, because a copy does not have them. The query is the one of the
  [PostgreSQL 16 to 18 guide](../how-to/upgrading.md#postgresql-16-to-18) plus the
  connection limit. A session that is not the controller is refused too.
- **Space.** Free bytes are read on the real database volume and in the backup folder. The
  volume needs twice the database, the WAL of the rehearsal and 2 GB; if both are one disk,
  the dump comes on top.
- **Routes.** Refused are a pending withdrawal, an enforced scrubber diversion that has not
  ended (it cannot be held), an unknown lease with leased rules, and a speaker below the
  minimum. Leased rules whose last own end is less than 65 seconds away are refused too: the
  old version renews only up to that end, so they could end during its stop, before the hold
  begins. These run again after the confirmation; all but the last also after the stop.

**Rehearsal.** A dump goes to a private folder and is restored into a scratch database. The
command copies that database the way it will later copy the real one, and the new version
migrates it. This tests the backup and the rights, and measures copy and migration. Both
scratch databases are removed before the stop.
Each scratch database gets the run ID as a database comment immediately after creation.
Cleanup checks the derived name, live role and comment. A collision, or a kill between
creation and marking, leaves an unproven database. Stop and name it for manual inspection;
never drop it on the strength of a journal alone. Discard unfinished dumps on failure or
on the next run. Report the path of every retained backup.

**Manual points.** Each source version in `release/upgrades.json` has points with one
sentence and a guide link: `check` (the command tests it), `before` (shown before the
confirmation) or `after` (shown at the end). The release check refuses an upgrade note that
is neither a point nor listed under `not_shown` with a reason, for every skipped release
too. New alert rules, a new Compose file and a new speaker are `after` points. The list says
first that a plain `docker compose up -d` with a new Compose file can restart the speaker.

### 3. Active rules are held, for at most five minutes

While prefixd is stopped, the command renews the lease so that active leased rules stay,
also past their own end. Nobody can withdraw a rule in that time. **The planned latest
end is four minutes plus `blackhole.lease_seconds` after the stop begins, so five minutes
with the shipped 60 seconds. There is no four-minute minimum.** The 0.31.1 controller
can renew to one lease before its port opens and fail before the helper repairs that
shorter renewal. Never extend the hold on exit: the command may no longer have the
fence or know which rules still belong to it. A controller request handled
late within its 30-second deadline can move the end by that delay; so can a Docker stop
that hangs. The planned end is fixed once, stored, and kept by every
rerun. The host saves the Linux boot ID and the deadline in milliseconds of boot time
(`/proc/sys/kernel/random/boot_id` and `/proc/uptime`). The helper must share the host's
time namespace. It refuses a different boot and checks boot time before each send.
Wall time is for display only. The plan names the limit before confirmation. If the command
is killed while the new version fails again and again, the last sentence of
[After an interruption](#after-an-interruption) applies, and the confirmation says so.

| Step | Allowed |
|---|---|
| Stop the old version (Compose grace period) | 65 s |
| Read the speaker, renew | 5 s |
| Copy | twice the measured time, `C` |
| New version: migrate, then no progress | three times the measured time, `M`, + 30 s |
| Stop it and record the return | 10 s |
| Wait for its sessions, end exact matches and wait again | 5 s + 5 s |
| Check, renew, swap | 10 s |
| Old version: no progress, stop it | 30 s + 10 s |
| Last lease of an old version that died near the end | `lease_seconds` |

That is 170 s + `lease_seconds` + 2`C` + 3`M`; `C` and `M` count as at least 5 seconds. With
leased rules active, refuse the upgrade if 2`C` + 3`M` exceeds 70 s, regardless of
`lease_seconds`. A minute less would leave only 10 s, below the 25 s minimum.
These are planning allowances, not the sum of all subprocess timeouts.
Slow Docker calls, a database restart or a slow return can exhaust the hold before
a controller is ready. Without leased rules there is no latest time. Rules without
a lease stay until a controller withdraws them.

The database fence can pass to the helper before Compose returns from stopping
the controller. The first free-space request allows the unspent part of that
same stop timeout before its five-second reply window. The helper keeps checking
the fence and lease during that wait. Neither the copy nor the hold gets a new
deadline, and a closed input cancels the wait.

- **The speaker says what is true.** The command prints only an end time that it has just
  read from the speaker. A missing answer is an error, not "no rules".
- With leased rules, `lease_seconds` must be 20 through 3,360. Adding the 240-second
  upgrade window must fit the speaker's 3,600-second maximum. The old version renews every third
  of it, so normally two thirds are left when it exits, and the handover may take 5 seconds.
  Right before the stop, the speaker must report at least half of it as left. The command
  waits up to one lease for that and otherwise refuses. A speaker that fails its renewals
  only during the stop is not covered.
- A held rule past its own end is removed as soon as a controller works again, also by an old
  version that starts on the way back and then fails. That is its normal end, not a loss.
- Under the fence the command checks for pending withdrawals before it renews and
  refuses if there is one. It never cuts a longer lease. Every renewal asks for at least
  the configured `lease_seconds`, even under the fence: a controller renewal still in
  flight can arrive first. Both versions use the same configuration. The speaker accepts
  5 to 3,600 seconds. Each helper renewal is one attempt with a 5-second gRPC deadline.
  A renewal carries a duration, and the
  speaker counts from when it handles it. So each request asks for 5 seconds, its own time
  limit, less than what is left. One that the speaker handles even later can end later by
  that delay.
- **A starting controller can renew early after a slow read.** It renews only
  when less than its own `lease_seconds` is left. It counts from the start of
  its read, so after a slow answer it can renew early by that delay. The lease then has
  `lease_seconds` left at renewal. The helper tries to repair the shorter hold
  while it is running. The older controller does not wait for a short lease.
  When it is ready, the controller renews to its own `lease_seconds`. From then on,
  [ADR 003](003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls) and
  [ADR 036](036-unban-hold.md#5-bounds) limit the lease as before. If all leased
  rules have expired at startup, the startup snapshot alone permits no renewal.
  Reconciliation reads active rows before removing expired rules. That read can
  grant the runtime margin and a renewal after readiness can shorten the hold
  to the configured lease. An empty read alone cannot lift the startup stop.
- If a withdrawal or diversion appeared during the stop, or the renewal fails, the old
  version starts again.

**One helper, one fence.** A helper container from the new image is created before the stop
and waits for the controller fence. It gets it when the old process is gone, checks and renews,
and makes the copy in the same session. When `.env` is written and the new version may
start, the helper must receive a positive unlock reply before reporting release.
Before release it checks the fence before each renewal, including while measuring
space or copying. The check uses one persistent read-only probe session on the
`postgres` database. It matches the fenced backend's start time as well as its PID, and
has its own second after a slow lease read. The first input line has 5 seconds. Closing
input or sending ready before the copy completes is an error. After `copied`, the helper
finishes `release` before processing the next line. Ready or EOF stops the watch; other
input fails it. The fence expires at the boot deadline. Without leased rules the helper
allows at most 10 minutes overall. In both modes it allows at most 10 seconds from
`copied` to release. The host has eight seconds total to check the database,
configuration, layout and stopped controller and publish the pins. If that
window closes before the rename, it restarts the original controller and
archives the copy. The helper waits 80 seconds for the fence, longer than
the host's 75-second stop limit. Host handshakes allow 25 seconds plus any
lease sampling period; the speaker report allows 30 seconds.
If the stop times out or loses its reply, close the helper. A `docker start`
during shutdown can succeed without restarting anything. Wait up to another
75 seconds for `docker wait` on the admitted ID before starting that same
container. If the wait expires or fails, do not start it. Keep the old pins
and the `Stopping` journal. No copy was authorized. Check Docker and the
controller, then repeat `apply`. Exit 1 if the controller answers ready or 14
if it does not. The wait does not extend the lease.
After a positive `released` without a lease, do not wait for the helper to exit.

After interruption, `watch` can resume the hold on the way back without taking the
fence or making a second copy. It checks the database binding, speaker generation and
the original boot deadline. It must not run alongside another helper.

The helper watches for a late renewal from the old process, even during migration or
the way back. It starts a read every 2 seconds, allows 5 seconds for the answer, one
second for the fence check and 5 for repair. A controller can renew just after a repair
lands. The helper must allow up to 5 seconds for that repair's reply before it can trust
a fresh read. The 20-second minimum leaves 2 seconds to spare (5 + 2 + 5 + 1 + 5 = 18
seconds). It stops when a version
is ready or less than `lease_seconds` + 5 seconds remain. It checks for ready after
each read and before each send. After fence release one last renewal can race readiness
and a pending withdrawal. It cannot block the delete. The ready controller renews at
once and every third of the lease; if it dies too, the hold can last to the confirmed limit.

### 4. The database copy

`CREATE DATABASE prefixd_before_0_32_0 TEMPLATE prefixd STRATEGY FILE_COPY` holds the last
state before the migration. PostgreSQL makes it completely or not at all, and refuses while
another session is connected; later connections wait. `FILE_COPY` writes almost no WAL; the
default writes the whole database again and stopped PostgreSQL in every full-disk test.

A space measurement is not permission to copy. Only after `copy ready` may the host
send `copy`. Before that send, a failed helper cannot have started the statement.
Restart the old controller then, or on a definite `not copied` reply, even if a
diagnostic space measurement fails. Once permission may have reached the helper,
a lost reply without conclusive read-back is unknown. Never start either version
on that evidence. A recovering server or a name collision is also inconclusive.
The copy name uses the target version with each punctuation character replaced by `_`.
After the host measures free space, the fenced session repeats the database checks and
size calculation immediately before creation. Only insufficient space, a full disk or
PostgreSQL recovery warrants space advice. Report free and required bytes separately,
and never ask for zero more bytes when space is already sufficient.

Bound the statement on the server. The statement timeout and the helper's own wait are
capped to the time left before the boot deadline, at most 10 minutes and at most
PostgreSQL's 32-bit millisecond limit. On timeout or a lost reply, close the session. A
new read-only session on the same cluster must see the creating backend gone before a
fresh catalog read can say `copied without fence` or `not copied`. Otherwise the
outcome is `unknown`. A copy name that already exists is also `unknown`, never
`not copied`. Never start a controller on `unknown` or during recovery. Rerun
to resolve the state. A copy confirmed without the fence is archived, never
used for handoff. The original controller restarts with the old pins.

### 5. Going back

The command goes back by itself in exactly one case: **the new version never became ready,
the copy is complete, and the old version's check passes.** The confirmation says so.

**Proof of ready.** The controller opens its port and loads its certificate, then writes its
version and the time into one row for its lease owner, and only then starts its background
tasks and answers requests. Only lease renewal runs earlier. A standby writes the row when
it takes the fence. If the write fails, a starting controller exits and a standby stays in
standby and tries again. Only the target version's row counts, and only if it is
not already in the copy. Starting the old controller again can change its own row;
that is not evidence for the target. Migrations commit one by one, so a failed one can leave a schema
between both versions. If the table is missing and the migration that creates it is not
recorded, the new version was never ready. If that migration is recorded and the table is
missing, or either cannot be read, the command does not go back. Before this row, a
controller writes only what the old version also writes from the same files at its next
start: configured safelist entries, the end of open attacks they cover, the speaker target,
and missing origin labels with their audit entry. A controller from before migration 46
can acknowledge work without a ready row. An absent row alone cannot authorize a swap.

After a failed PostgreSQL probe, count exits from the first successful read.
Neither failed reads nor recovery extend the startup deadlines.

**Failed** means: the container exited twice, there is no progress for 30 seconds, or it is
not ready 30 seconds + 3`M` after its start. A higher schema version or a working migration
session is progress; a restart is not. Without leased rules it is 60 seconds and ten minutes
+ 3`M`. The old version is judged the same way, without a migration. It may be older than the
ready row, so for it "ready" means that `/v1/ready` answers 200 from a container with the old
image digest. The row only decides whether the command may go back.

1. Keep the new pins. Before stopping the target, identify its PostgreSQL sessions by
   controller container address, role, database, PID and backend start. Stop with 10 seconds
   of grace and record the return intent, OIDs and failed database name. Give those sessions
   five seconds to leave. End only exact matches on the same cluster and live database,
   then wait up to five seconds for them to disappear. Never end an unidentified session.
   If the container already exited, it may have no address. Leave unidentified sessions
   alone and repeat `back` when the migration finishes. After a swap, use the promoted
   database's OID, not the failed database's OID, to identify the live sessions.
   Re-read schema and readiness. If the new version became ready, restart it, never the old one.
2. If the old version knows every committed migration, keep the live data. No swap.
3. Otherwise check for work accepted after the copy, under the same connection guard
   as the swap. Compare event, mitigation, withdrawal and audit counts, latest times
   and timestamp sums, excluding startup origin tagging. Count acknowledgements,
   completions and mitigations by status. Compare PostgreSQL digests of operators, tokens,
   notification preferences, OIDC identities and nonzero automation revisions.
   Signal groups and membership, corroboration, observations, incidents, paused events
   and attack ends are derived or short-lived; safelist, diversion and speaker changes
   have transactional audit entries or repeat from startup configuration.
   Counts detect inserts behind a future maximum. Sums detect changes to older
   timestamps, but offsetting changes can cancel. This is not a row-by-row comparison.
   Comparison and rename have separate ten-second limits.
   This checks for intervening writes, not arbitrary database corruption. A difference
   or an unreadable column refuses the swap and names the table, never its contents.
   A standby can sign users out or consume an SSO callback before recording readiness,
   so after comparison and under the same guard, clear sessions, SSO grants and pending
   sign-ins from the copy only; abort on error and repeat the cleanup on retry.
4. Swap in one transaction: `prefixd` becomes `prefixd_failed_<time>`, the copy becomes
   `prefixd`. Both databases are kept. Only now pin the old images and start the old version.

Both commands continue a recorded return. A proven mismatch disqualifies the
copy and leaves `apply` to continue forward. After restoring the old controller,
restore its dashboard too; a dashboard failure does not undo the return.

On a rerun the OIDs distinguish an interrupted swap from a completed one. Never swap
twice. If the promoted database has already been migrated by a plain `up`, continue
forward without a copy. The same applies if the return kept the original database
and a plain `up` migrated it before the old pins were written. A copy already retired
by that decision may be stale. Name it if still present; never swap it in.
On failure name the tested backup and the manual restore guide.

Try once. If both versions fail, stop all controllers, read the speaker and print the
observed end or "unknown", then the next command. A late `apply` or `back` skips an
expired hold and still starts a controller. Never move the deadline to cover a retry.
Before handoff only the original container has run, so leave Docker retrying
that container on its unchanged database and pins, even on an early `apply`.

**After the new version was ready, nothing goes back by itself**, and the command never
restores a dump. The price of going back without a question: a cause outside prefixd, such
as a dead disk, also leads to the swap, and then the old version fails too.

### 6. Confirmation, state and reruns

Refresh rule counts after rehearsal and show them at confirmation. A change between
zero and nonzero in either class requires a new check. A different positive count does
not change the plan. Recheck the last leased expiry and all other gates after confirmation.
The operator types the version again. Automation passes `--confirm 0.32.0`; it is refused if
rules are active or a `before` point exists. `--plan` downloads only the new controller
image, for the configuration check, and stops before the rehearsal.

One file, `.prefixd/update.json` (mode 0600, no secrets), holds both versions, the image
digests, the configuration digests, the backup folder, the latest time and "the copy is
final". It is written before the stop and synced to disk. "Final" is set before the images
are pinned and counts only with the new pins. With old pins the old controller may have
worked in the meantime. Preserve that copy under a unique name, start the old version
on its live data and get fresh confirmation before making a new copy. After a confirmed
copy, a failure before pinning must start the original container even if archiving or
writing the journal fails. Keep the journal for another attempt in that case. A rerun checks
containers, `.env`, database names and OIDs, and the speaker. Skip checks that require
a running controller only while recovering a stopped installation.

One lock on the directory covers `apply` and `back`. After the stop, the command ignores
Ctrl-C and a closed terminal until it reaches a named state.

Exit codes: 0 done, 7 refused, 8 not verified, 1 failed and the old or new version runs, and
14 when readiness or the upgrade state cannot be established.

## After an interruption

This table is for a command that was killed. **A reboot and `docker compose down` also stop
the speaker: BGP sessions drop, and all rules are gone until a controller runs.** Data and
the state file stay. After `down`, `apply` and `back` first start PostgreSQL and speaker.
The command records whether nginx was running. Once the controller and dashboard are
settled, clear the journal before restoring and checking that proxy. A proxy failure
warns with a next step, never reopens a finished upgrade or return. Do not publish a
port on an installation that had no proxy. A failed database read at the startup limit
stops the unconfirmed new controller without authorizing a swap. A recovery
error during the copy leaves the outcome unknown and both controllers stopped.

| Killed during | State | After a reboot | Plain `up -d` | After `down` | Next |
|---|---|---|---|---|---|
| Checks, backup, rehearsal | Old version runs; scratch files may be left | Old runs | No change | `up -d` starts the old | `apply` cleans up |
| Stop, hold, copy | Old images and data, stopped; rules end at the latest time, before the first renewal with the old lease | **Stays stopped** | Starts the old | `up -d` starts the old | `apply` or `up -d` |
| Original restarted before handoff, not ready | Old pins and data; Docker retries on exit | Old retries | Old retries | `up -d` starts the old | Check controller logs, fix the cause, then `apply` |
| Start or migration | New pins and final copy | New starts or stays stopped | Starts the new | `up -d` starts the new | `apply` waits or goes back |
| Return recorded, before swap | New pins, final copy, stopped | Stays stopped | Starts the new | `up -d` starts the new | `back` or `apply` resumes the return unless the new version reached ready |
| After swap, before old pins | New pins, old data | Stopped | Can migrate again | Same | `back` checks OIDs; `apply` if migrated |
| After old pins | Old images and data | Stopped or old runs | Starts the old | `up -d` starts the old | `back` or `up -d` |
| Dashboard | New version runs | New runs | Replaces the dashboard | `up -d` starts the new | `apply` finishes |

While Docker restarts a failing new version, nobody enforces the latest time: near its end
each start renews for `lease_seconds`, until the last leased rule has reached its own end.

## What the operator sees

A good run:

```text
Upgrade prefixd 0.31.1 to 0.32.0

Release verified. Both versions accept the configuration.
Backup tested: /home/ops/prefixd-backup/prefixd-rehearsal-<id>/prefixd.dump
Database change: 39 to 46, 2000 ms on the copy.
Active rules: 3 with a lease, 1 without.
For about a minute nobody can withdraw a rule or protect a new attack.
With leased rules, allow up to four minutes for both starts under normal conditions.
A failed start can shorten protection to one lease (60 seconds). The planned latest end is 300 seconds after the stop. A slow stop or late renewal can delay it.
If this command is killed and the new version keeps failing, the limit is not enforced. Run the command again.
If 0.32.0 never becomes ready, prefixd goes back by itself only if the old configuration passes and the database checks find no conflicting work.
Before you continue: Update SQL reports that read mitigations.unban_hold_until.  <guide link>
Type 0.32.0 to start, or press Enter to stop: 0.32.0
Stopping 0.31.1 at 2026-12-25T21:14:10Z.
Planned latest lease end: 2026-12-25T21:19:10Z.
Database copied.
0.32.0 ready at 2026-12-25T21:14:52Z.
Speaker: 3 leased rules, 1 unleased, 0 expired blackholes.
Observed lease end: 2026-12-25T21:15:52Z.
Dashboard ready. Done. prefixd 0.32.0 is running.
- Move rustbgpd to 0.90.2 when a BGP session restart is safe.  <guide link>
After checking the upgrade, remove the old copy: docker compose exec postgres dropdb -U prefixd prefixd_before_0_32_0
```

The new version does not start:

```text
0.32.0 failed: The controller exited twice.
The failed database is kept: prefixd_failed_20261225_211410
Going back to 0.31.1.
Speaker: 3 leased rules, 1 unleased, 0 expired blackholes.
Observed lease end: 2026-12-25T21:16:20Z.
prefixd 0.31.1 is running again with your data. The upgrade was not done.
Next: prefixdctl update apply 0.32.0
```

The worst case, neither version starts:

```text
0.32.0 failed: The controller exited twice.
The failed database is kept: prefixd_failed_20261225_211410
Going back to 0.31.1.
0.31.1 failed: The controller stopped making progress.
Speaker: 3 leased rules, 1 unleased, 0 expired blackholes.
Observed lease end: 2026-12-25T21:19:03Z.
Neither version started. Fix the cause before retrying.
PREFIXD IS NOT RUNNING OR COULD NOT BE REACHED. New attacks may get no rule.
Tested backup: /home/ops/prefixd-backup/prefixd-rehearsal-<id>/prefixd.dump
https://github.com/lance0/prefixd/blob/main/docs/how-to/upgrading.md#one-way-restore-drill
Next: prefixdctl update back
```

## Slices

Each one can merge alone. The first version is for the `rustbgpd` profile. GoBGP is refused:
its step to 0.32 needs a new Compose file and restarts GoBGP. A 0.32.1 that lists 0.31.1 as
a source can bring the command, so 0.32.0 need not wait.

| Slice | Passes when | Must fail (negative control) |
|---|---|---|
| 1. cosign image; script for the first download (being built) | A published release verifies on a host without cosign, on both architectures | One changed byte; a wrong workflow; an older release under the new version; an unknown image digest says "not verified" |
| 2. Ready row (being built) | The row is there before the first answer and the first background task except lease renewal | A busy port, a bad certificate or a read-only database leaves no row and no answer |
| 3. `apply --plan` and points | It names every refusal and changes nothing | A new upgrade note without a point; an edited mount; an image with one more variable; each database setting; a seeded password appears nowhere |
| 4. Helper: rehearse, hold, copy; lease rule before ready | The lease ends at the latest time and no later; the copy is made under the fence; `just check-leases` covers the rule | A version that is not ready shortens a lease; a ready one keeps the longer lease; a late old renewal; a running controller; a pending withdrawal; a longer lease already there; another owner; a full disk |
| 5. `apply` and `back` | The previous release with its unchanged files and the full stack, on PostgreSQL 16 and 18, upgrades: rule IDs, deadlines and lease generation stay, no repairs, speaker and PostgreSQL not recreated | Kill at every row of the table, then reboot, `up -d` or `down`, and continue; a version that dies or hangs before ready goes back; one that was ready does not; both fail; the test without the copy step fails |
| 6. Later | GoBGP; own override files; download by the installed version; dashboard shows the command | Set with each one |

Slices 2, 4 and 5 get a second review. The release checklist requires the slice 5 proof
for every `images_only` source. Only a debug build with `test-utils` can load local lab
manifests instead of authenticating the releases. The lab uses a private registry for the
candidate images. Release builds have no such switch.

## Consequences

- The controller gets one new table and opens its port before most background tasks.
- The copy doubles the database on disk until someone deletes it, holds the same customer
  data, and must be gone before PostgreSQL 16 to 18.
- A large database on a slow disk cannot be upgraded this way while leased rules are active.
- If the host stalls longer than the allowed steps, rules end before prefixd is back.
- If the new version was ready and fails later, the way back is still the guide. This is the
  largest gap that remains.

## Appendix: what was tried

2026-12-25, published images, PostgreSQL 16.16 and 18.7, rustbgpd 0.88.0, prefixd 0.30.0 to
0.31.1 (schema 28 to 39), one leased rule, no router, a busy host.

- **Normal run, 525 MB:** stop 37 s, copy 6 s, start 32 s. With one renewal the rule stayed
  and the new controller repaired none. Unchanged Compose files of 0.30.0 worked.
- **Crash after the first renewal** (an address it cannot bind): the lease fell from 269 s
  to 60 s at once. The second exit came within 2 s. The old version was ready 56 s after the
  stop began, 31 s of them the stop, with the rule still there.
- **Stalled host:** the same trial once took 3 minutes for the stop and the lease ran out.
  Going back still worked.
- **`FILE_COPY`:** about 2 KB of WAL instead of 174 to 512 MB. 200 to 560 MB took 0.2 to
  2 s, 3 GB took 83 s while the disk was overloaded.
- **Full disk:** the default copy stopped PostgreSQL 16 and 18. `FILE_COPY` gave a plain
  error on 16; 18 gave the error and then went into recovery too. After space was freed,
  both answered within 4 s with all rows.
- **Fence:** its session can make the copy. Copy and rename fail beside another session.
- **Killed migration client:** its session stayed and blocked the rename until it was ended.
  The migration was then rolled back completely, on 16 and 18.
- Not tried: schema 45, GoBGP, a router, a real reboot.