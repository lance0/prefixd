# Upgrade Guide

## Upgrade the bundled Compose installation

Use the **target release's** `prefixdctl` on the Linux host that runs Compose.
Release 0.32.0 supports only the preview (`--plan`), not `apply` or `back`.
For releases that support both commands, use one controller, rustbgpd and the bundled
PostgreSQL 16 or 18 on the same host. For GoBGP, separate hosts, custom overrides
or older versions, follow the [manual checklist](#upgrade-checklist).

### Get the target command on the host

From a trusted checkout, use the [first download script](../../scripts/first-download.sh),
not a script from the unverified archive. On Linux x86_64 or arm64, install
`curl`, `jq`, GNU coreutils, `tar` and gzip. Use cosign 3.1.6 or leave cosign
off `PATH` to use its pinned image with local Docker. See
[first download requirements](#first-download-of-prefixdctl) for network and Docker details.

Replace `X.Y.Z` with the target version. Run these commands from the trusted
checkout on the Compose host. The script verifies the signed manifest and archive
digest before extracting `prefixdctl` into a fresh private directory.

```bash
version=X.Y.Z
script="$PWD/scripts/first-download.sh"
bindir=$(mktemp -d "$HOME/prefixdctl.XXXXXXXX") &&
  (cd "$bindir" && sh "$script" "v$version") &&
  export PATH="$bindir:$PATH" &&
  prefixdctl --version
```

Stop if verification fails or the version differs. Keep that directory on `PATH`
for recovery. In the same shell, change to the deployment directory. With Docker
access and a token that can read health, run:

```bash
prefixdctl --token-file .prefixd/cli.token update apply "$version" --plan
prefixdctl --token-file .prefixd/cli.token update apply "$version"
```

The first command checks the installation. The second verifies both releases,
downloads the images, tests a private backup under `$HOME/prefixd-backup` and
times the database copy and migrations. Keep the backup and `.prefixd/update.json`
private. Read the manual steps before typing the target version. Press Enter to cancel.
Do not change `.env`, the configuration or the Compose project during the upgrade.
The command keeps the owner, group and mode of `.env` or refuses before stopping.
Counts at confirmation reflect the rules after rehearsal. If either class changes
between none and some, run the check again.

**During the stop nobody can withdraw a rule or protect a new attack.** Allow
about a minute, up to four minutes for both starts with leased rules. The speaker
stays up. A rule can stay past its own end. A failed start can shorten
protection to one lease (60 seconds by default). The planned latest end is
four minutes plus one lease after the stop, not a guaranteed minimum.
A late renewal or a stalled Docker stop can delay that end. Rely on the
reported speaker observation, not a countdown. Unleased rules can stay longer.
Without leased rules each start can wait ten minutes, plus three times the
measured migration time for the new version. A minute without progress ends
the wait. A lease with no rules does not prevent a quiet upgrade.

If the new controller never became ready, the command tries the old version once
when safe. It keeps the live database if the old version can read it. Otherwise
it checks the copy against live data before swapping them and keeps the failed
database. Promoting the copy signs everyone out and cancels pending SSO sign-ins
without changing API tokens; keeping the live database preserves sign-ins.
A swap can discard a corroborating signal accepted after the copy,
even if the sender received HTTP 200. Neither command restores the dump.
After readiness use the
[manual rollback procedure](#rollback), even if the controller immediately dies.

### Resume an interrupted upgrade

Use the same binary, directory, API address and token file. Follow the last
command printed. If the original controller restarted before handoff but is
not ready, Docker keeps trying on exit. Check `docker logs --tail 50 prefixd`,
fix the cause and repeat `apply` once the controller is ready. If killed
during the forward upgrade, repeat `update apply X.Y.Z` with the same token.
If interrupted while going back, run `prefixdctl update back`. A recorded return
also continues on `apply`. If the command could not save that decision, fix disk
space or permissions and use `back`. If the state file cannot be read, keep both
databases and the tested backup. Restore the original private state file or
follow the [one-way restore drill](#one-way-restore-drill). Do not run
`docker compose down`: it stops the speaker and drops the routes. If the command
is killed while the new controller keeps restarting, nothing enforces the hold
limit. Resume promptly, even if the lease has already expired.
If `down` already ran, resume directly. The command restores PostgreSQL,
the speaker and the previously running nginx proxy. A proxy warning after
completion does not undo the upgrade or return. Check nginx and test
`/v1/ready` at your public address with normal certificate verification.
If a plain `up` migrated the database again after the return decision,
both commands continue forward. Keep any named unused copy until you have
checked the installation.

A failed comparison leaves both databases in place. Do not replace newer work
with the copy. Fix the new version and resume forward, or follow the
[one-way restore drill](#one-way-restore-drill) with the printed backup.
After success, check the dashboard and reconciliation before removing the
named old copy. A later `docker compose up -d` with a new Compose file can
restart the speaker. Schedule that change for a quiet window. A running
`router-check` container keeps its old image until `docker compose up -d`
recreates it. To update just the reader after a successful upgrade, run
`docker compose up -d --no-deps router-check`.

## Router session alerts and migration 047

After 0.32.0, a router peer that prefixd previously saw enabled and Established
opens `router_session_down` on the POP's `controller` operations incident when
it stays down for at least a minute (60 seconds or two reconciliation
intervals, whichever is longer), even when no mitigation rule is active. A peer
that never connected stays visible in health detail and `prefixdctl doctor`
without paging. No new configuration setting is added.

Migration 047 moves the database from schema 46 to schema 47:

- Adds an optional nullable `detail TEXT` column to `operations_incidents`
  (catalog-only; rewrites no rows) and updates both
  `operations_incidents_causes_check` and
  `operations_incidents_open_kind_causes_check` to allow `router_session_down`
  in the `controller` class. Both constraint checks scan `operations_incidents`
  (30 days of resolved rows) once under an `ACCESS EXCLUSIVE` lock bounded by
  the usual [lock wait limit](#postgresql-migrations-029-to-039).
- Creates `router_session_peers` keyed by `(pop, target_id, peer_address)` with
  a foreign key to `speaker_targets(target_id)` to persist armed peers and
  confirmed outages across restarts and takeovers. Creating the table locks no
  data table and writes rows only when peer state changes.

Actions before and during upgrade:

- **Choose the [v0.32.0 → 0.33.0 path](#v0320--0330) for your installation.**
  Migration 047 is one-way. Older binaries refuse schema 47 at startup.
  Leave the controller running if you use the bundled upgrade command.
- **Accept `router_session_down` and optional `detail` in clients.** Consumers
  of `operations.incidents[].causes`, WebSocket `operations_incident` frames,
  and webhook `causes` arrays must accept `router_session_down` and the
  optional `detail` string. Existing dashboards ignore `detail` and display
  unknown cause codes directly.
- **Go back only by restore.** There is no down migration. Stop every writer,
  compare restored rules and withdrawals with live routes on the speaker, and
  follow the [database downgrade procedure](#database-schema-version-and-downgrade).
  Never edit `schema_migrations` to start an older binary.

## Database migrations 040 to 046

Upgrading from 0.31.1 applies migrations 040 through 046 in one start, moving the
database from schema 39 to schema 46. The upgrade is one-way: older binaries refuse
schema 46, and prefixd refuses to start on PostgreSQL older than 16 before touching
the database (16 and 18 are tested; see [PostgreSQL 16 minimum](#postgresql-16-minimum)).

Stop every controller sharing the database, take and verify a backup at schema 39,
and upgrade all controllers together with the dashboard following the
[v0.31.1 → 0.32.0 path](#v0311--0320). Lock impact across the seven migrations:

- [Migration 040](#unban-hold-and-migration-040): brief `ACCESS EXCLUSIVE` catalog
  rename on `mitigations`; reads and rewrites no rows.
- [Migration 041](#separate-detector-incidents-and-migration-041): `ACCESS EXCLUSIVE`
  on `operations_incidents` (30 days of resolved rows) for column, row, constraint,
  and index updates.
- [Migrations 042 and 044](#attacks-sent-by-customers-and-migration-042): `ACCESS
  EXCLUSIVE` on `events` for full table reads and index builds (0.1 to 10 seconds for
  042 and under 1 second for 044 on 1 million events in tests).
- [Migration 043](#address-lookups-and-migration-043): replaces `prefixd_victim_inet`
  with no table locks and keeps existing indexes.
- [Migration 045](#transit-providers-and-migration-045): `ACCESS EXCLUSIVE` on
  `mitigations` and `observed_rules` for constraint checks; rewrites no rows.
- [Migration 046](#ready-record-and-migration-046): creates `controller_ready` and
  locks no existing table.

## Example router neighbor

The shipped `configs/rustbgpd.toml` and `configs/gobgp.conf` now keep the
documentation neighbor `192.0.2.1` (AS 65001) in a commented block. A fresh
speaker starts without a BGP peer, so prefixd reports no configured routers
instead of an idle placeholder. Existing installs keep the old neighbor in
their mounted config until it is removed and the speaker is recreated.

Remove the example neighbor from the active speaker config:

1. In `configs/rustbgpd.toml` (or `configs/gobgp.conf`), delete or comment out
   the `[[neighbors]]` block for `192.0.2.1` and AS 65001. Keep every block for
   a real router. For a different router, uncomment the new example block only
   after replacing its address and AS.
2. Check the speaker config before replacing the container:

   ```bash
   docker compose run --rm --no-deps rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml
   ```

3. Recreate the speaker so the container reads the new file:

   ```bash
   docker compose --profile rustbgpd up -d --no-build --force-recreate rustbgpd
   ```

   For GoBGP:

   ```bash
   docker compose --profile gobgp up -d --no-build --force-recreate gobgp
   ```

   [Recreating the speaker ends its BGP sessions and withdraws its rules; prefixd
   announces active mitigations again](../tutorials/quickstart.md#peer-with-a-router).
   Rules added by another tool do not come back.

If Git refuses to replace an edited speaker config, keep your own file. It also
holds your AS number, router ID and policies, not only the neighbors. For
rustbgpd (for GoBGP, use `configs/gobgp.conf`):

```bash
cp configs/rustbgpd.toml ../rustbgpd.toml.mine
git restore configs/rustbgpd.toml
# check out the release here, as the upgrade steps say
cp ../rustbgpd.toml.mine configs/rustbgpd.toml
```

Then remove only the example neighbor from it, as above. The release changes
nothing else in these files.

Existing installs that keep the old example neighbor keep its old behavior:
the speaker reports the peer as Idle, `prefixdctl doctor` fails on it, and an
active enforced rule is reported as unexported. Removing the block moves health,
the dashboard, `prefixdctl status` and `prefixdctl doctor` to the no-router
messages and removes the fake peer from metrics and alerts.

## Move rustbgpd to 0.90.4

Compose now ships rustbgpd 0.90.4. **The minimum stays 0.88.0**, and prefixd
still accepts 0.90.0, 0.90.1 and 0.90.2; the qualified releases are 0.88.0,
0.90.3 and 0.90.4.

**Why move from 0.90.3:** 0.90.4 fixes a case where a client receiving its first
table in pages and reading more slowly than routes changed could keep a
withdrawn FlowSpec rule in effect. When its send queue was full at the time the
rule changed, the rule waited until the last page of the table, which could last
as long as other routes kept changing. In 0.90.3 this affected a client that
negotiated FlowSpec next to IPv4 or IPv6 unicast and joined an existing update
group while the RIB had no FlowSpec rule; clients with their own table (such as
Add-Path clients) were not affected. 0.90.4 sends changed and withdrawn FlowSpec
rules between pages, and pages the unicast first table or resynchronization
alongside FlowSpec while the RIB has at most 1,024 FlowSpec rules (above 1,024
rules, the table still goes out in one step).

**Before you start**

- **Check the speaker config with 0.90.4 before replacing the speaker.** Run
  `rustbgpd --check --strict` from the 0.90.4 image or binary. 0.90.4 refuses
  several invalid settings that older versions accepted:
  - empty or whitespace-only names under `[peer_groups]` or
    `[policy.neighbor_sets]`;
  - `address = "0.0.0.0"` under `[[neighbors]]` (`0.0.0.0` selects local
    injections; listener addresses are unaffected);
  - a neighbor or dynamic range with `slow_peer_isolation = true` and an
    effective `slow_peer_duration = 0`;
  - `v4_aggregation_len` outside 8–32 or `v6_aggregation_len` outside 16–128 in
    `[inbound_admission]` even when `enabled = false`, and
    `slow_peer_threshold_pct` outside 1–100 on any peer group even if unused.
  The shipped `configs/rustbgpd.toml` passes `--check --strict` unchanged. Read
  the [0.90.4 release notes](https://github.com/lance0/rustbgpd/releases/tag/v0.90.4)
  if the speaker carries additional settings.
- Choose a quiet window. Recreating the speaker ends its BGP sessions and
  withdraws every injected rule. While the controller stays running, active
  mitigations come back automatically: with injection leases on (the shipped
  default, `leased_flowspec: true` and `blackhole.lease_seconds`), prefixd
  detects the restarted speaker's new incarnation and re-adds leased rules
  within seconds; unleased rules return on the next reconciliation poll
  (`timers.reconciliation_interval_seconds`, 30 seconds by default). Receiving
  routers remain without the rules until their BGP sessions reconnect and
  converge. Rules added by another tool do not come back; withdraw active
  [scrubber diversions](#scrubber-diversion-and-downgrade) first.
- Before a planned stop on 0.90.1 through 0.90.4 with Graceful Restart peers,
  run `rbgp prepare-restart` (`dc exec -T rustbgpd rbgp --addr
  unix:///run/rustbgpd/grpc.sock prepare-restart` with Compose). See
  [Move rustbgpd to 0.90.3](#move-rustbgpd-to-0903) for Graceful Restart
  behavior, FRR notes and moving from 0.88.0 or 0.90.0.

**Compose**

1. If `.env` sets `PREFIXD_RUSTBGPD_IMAGE`, remove that line so Compose uses
   the pinned 0.90.4 image. `dc` and `ctl` are the helpers from
   [Stage the images](#stage-the-images).

   ```bash
   dc config --images | grep rustbgpd:
   ```

   Expect `rustbgpd:0.90.4` with its digest.
2. Pull the image and check the configuration before replacing the container:

   ```bash
   dc pull rustbgpd &&
   dc run --rm --no-deps -T rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml
   ```

   Expect `config OK`. Fix anything it reports before continuing. If an override
   gives the speaker a fixed address and this stops with `Address already in
   use`, check without a network using the `IMAGE` printed in step 1:

   ```bash
   docker run --rm --network none \
     -v "$PWD/configs/rustbgpd.toml:/etc/rustbgpd/config.toml:ro" \
     IMAGE rustbgpd --check --strict /etc/rustbgpd/config.toml
   ```

3. Replace only the speaker while the controller stays running:

   ```bash
   dc up -d --no-deps --no-build --wait rustbgpd &&
   dc exec -T rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock health
   ```

   Expect `Version: 0.90.4`.
4. After one reconciliation interval, compare `ctl speaker list-routes` and the
   rules on each receiving router with before. `list-routes` covers FlowSpec
   only; check blackholes on the routers separately.

**Bare metal:** run `rustbgpd --check --strict` from 0.90.4 as the daemon's
user, install 0.90.4, restart `rustbgpd`, verify `Version: 0.90.4` from
`rbgp health`, and after one reconciliation interval compare `prefixdctl speaker
list-routes` and the rules on each router with before.

**Going back to 0.90.3:** 0.90.3 stays accepted. Set `PREFIXD_RUSTBGPD_IMAGE` in
`.env` to the digest below, repeat steps 2 to 4 of Compose above, and expect
`Version: 0.90.3`. The 0.90.3 slow-client FlowSpec limit above applies again.

```text
ghcr.io/lance0/rustbgpd:0.90.3@sha256:afb60700cb4b387ea9207658570bc4879743f8376d6d88813420a138cc37147a
```

To go back to 0.90.0 or 0.88.0, follow the rollback steps under
[Move rustbgpd to 0.90.3](#move-rustbgpd-to-0903).

## Dashboard CSV exports

Every dashboard CSV export now quotes every cell and prefixes formula-like values
with an apostrophe so spreadsheets keep them as text. This covers cells starting with
`=`, `+`, `-`, `@`, a tab, a line break, or full-width `＝`, `＋`, `－`, or `＠`, as
well as formulas after a semicolon or line break. Update any script that splits
downloaded CSV lines on commas instead of using a CSV parser.

## Ready record and migration 046

Migration 046 adds the table `controller_ready`, with one row for each lease owner:
the version of the controller that last became ready, and when. It changes no other
table and waits for no lock.

A controller now opens its port and loads its certificate, then writes this row, and
only then changes rules and answers requests. Lease renewal still starts before the
port opens, so leased rules stay while a start fails and is repeated. A standby writes
the row when it takes the fence; until then it answers reads and sign-ins without one.
Two things change:

- A start that fails on a busy port no longer changes rules before it exits. The
  message is `cannot open the HTTP listener on <address>`.
- The database must accept the row. If it does not, a starting controller exits with
  `controller ready record failed` and the cause. A standby logs the same, stays in
  standby and tries again every 5 seconds.

It is one-way and runs in the same upgrade as migrations 040 to 045, so the database
ends at schema 46. Follow the stop, backup and restore steps in the
[v0.31.1 → 0.32.0 path](#v0311--0320).

## Inventory ownership by longest prefix

Before upgrading, run the new controller's `prefixd --check`. It refuses an
`inventory.yaml` where two different customers list the same network (compared
after ignoring host bits and IPv6 spelling) or the same asset address; the error
names both customers and the network or address. The same network or asset twice
in one customer is accepted. `--check` stops at the first conflict, so repeat it
until it passes. A network or asset listed for two customers makes the new
controller refuse to start; leased rules then leave rustbgpd when the lease ends.
Keep each conflicting network under one customer and list the other customer's
hosts as assets or as a longer prefix.

A network of one customer inside another customer's network is allowed and passes
`--check` silently. Addresses in those networks can change owner, along with the
displayed name, playbook `customer_id` selection, customer quota and correlation
dimensions; compare them by hand before the upgrade. Unlisted addresses have no
service, so `service_id` does not change. Whole-network destinations still need
one customer's prefix to cover the network without another customer's prefix or
asset overlapping it, and remain refused or withdrawn under an overlap as before.

Only a live host rule whose address changes owner stops renewing; all other rules
renew as before. Such a rule keeps its recorded customer and ends at its deadline.
`attack.ending` and `attack.unprotected` tell the operator; destinations with an
explicit `events` list need both names. FastNetMon reports an attack once, so no
next report comes: the address has no rule until FastNetMon ends the ban and bans
again, or someone adds a rule by hand after the old one ended or was withdrawn.
Extending the rule is refused with `409 conflict_ownership_changed`. Change
overlapping networks while those addresses have no live rule.

Unban and operator withdrawal continue to work. See [Changing a customer
ID](../reference/configuration.md#changing-a-customer-id) for the same lifecycle
for single addresses.

## Changed answers when creating mitigations by hand

Two answers of `POST /v1/mitigations` change. The first one also applies to
`POST /v1/vpn/mitigations`, `POST /v1/vpn/source-rules` and
`POST /v1/mitigations/{id}/upstreams`.

- When the reply to the database COMMIT is lost, the answer is now `503` with code
  `creation_unknown`. It was `500` with code `internal_error`. The mitigation may
  exist and be active. A client that repeats a creation on every `503` must handle
  this code first: look for the mitigation and its audit entry, then decide.
  Detector events are not affected and keep `503` `storage_unavailable`.
- A request with `"action": "blackhole"` that has a field prefixd does not know is
  now refused with `400` and names the field. It was ignored. A misspelled
  `upstreams` would otherwise create a local blackhole. Remove such fields from
  your scripts. FlowSpec requests still ignore them.

## Transit providers and migration 045

Migration 045 prepares blackholes that go to selected transit providers. It adds
the column `upstreams` to `mitigations` and allows one more value in
`observed_rules.effect`. Existing rules, pending withdrawals and observed rules do
not change, and with an empty `blackhole.upstreams` every blackhole stays local. See
[transit providers](../reference/configuration.md#transit-providers).

The migration rewrites no rows, but it reads `mitigations` and `observed_rules`
once to check the new constraints. It holds an `ACCESS EXCLUSIVE` lock on each
table until it commits, so every read and write of them waits. It takes the locks
under the usual [lock wait limit](#postgresql-migrations-029-to-039).

It is one-way and runs in the same upgrade as migrations 040 to 046, so the database
ends at schema 46. An older binary refuses that schema. Stop all controllers that
share the database, verify a backup and upgrade them together; follow the stop,
backup and restore steps in the [v0.31.1 → 0.32.0 path](#v0311--0320). To go
back, restore the backup.

## Length limits for customer IDs and the POP

Before upgrading, run the new controller's `prefixd --check`. It refuses a
`customer_id` in `inventory.yaml` or a `pop` over 255 UTF-8 bytes, because
PostgreSQL can refuse to store a report whose index entry is too long. The new
controller does not start with such a value; leased rules then leave rustbgpd when
the lease ends.

- Shorten a customer ID while the customer has no live rule. See
  [Changing a customer ID](../reference/configuration.md#changing-a-customer-id).
  Shorten it in the `--base` file of a [NetBox import](netbox.md) as well, before the
  next import.
- Do not just shorten `pop`: stored rules, withdrawals and the speaker target belong
  to that name, and [no procedure here renames it](#drained-target-transfer). Stay
  on the old version and open an issue.

The corroborator route now answers `400` for a `vector`, `customer_id`, `pop`,
`service_id` or `interface` over 255 bytes. A very long one failed with `500`
before. A `service_id` or `interface` from 256 to about 2,700 bytes worked before and
is refused now, although `--check` still accepts it in `inventory.yaml`.

## Address lookups and migration 043

On PostgreSQL 16, prefixd 0.31.0 and 0.31.1 can refuse detector unbans with
`503` after a burst of attacks or while the `events` table has no statistics. See
[Unbans answer 503 on PostgreSQL 16](troubleshooting.md#unbans-answer-503-on-postgresql-16)
for the error text and a statement that fixes a running 0.31 database.

Migration 043 replaces the function `prefixd_victim_inet` with one that gives the
same results and also runs in parallel workers. It locks and rewrites no table, and
the indexes on the function stay valid. It also applies after the workaround. The new
function needs PostgreSQL 16, so prefixd now
[refuses to start on an older server](#postgresql-16-minimum) before it applies any
migration.

It runs in the same one-way upgrade as migrations 040 to 046, so the
database ends at schema 46. Follow the stop, backup and restore steps in the
[v0.31.1 → 0.32.0 path](#v0311--0320).

## Attacks sent by customers and migration 042

After 0.31.1, prefixd records which customer each ban concerned and, for an attack
that one of your own addresses sent, both outgoing rates. See
[outgoing reports](../reference/api.md#outgoing-reports). It still makes no rule
for such a report.

Migration 042 adds the columns `customer_id`, `sent_bps` and `sent_pps` to
`events` and builds a small partial index. It rewrites no rows, but it reads the
table once. It holds an `ACCESS EXCLUSIVE` lock on `events` for the whole
migration, so every read and write of that table waits. With one million
events (1.1 GB) that took 0.1 to 4 seconds in memory and 0.7 to 10 seconds from disk,
on PostgreSQL 16 and 18 on a busy test machine. On a slow disk, allow for reading
the whole table.

Migration 044 replaces that index with a larger one that holds every column of the
[list](../reference/api.md#list-addresses-that-sent-attacks). It reads the table once
more under the same `ACCESS EXCLUSIVE` lock on `events`. In an upgrade from 0.31.1
that took under a second in the same test, because migration 042 had just read the
table. On its own, with 50,000 sent attacks, it took 0.2 to 1.3 seconds in memory and
1.5 to 3.5 seconds from disk, and the index has 5.8 MB instead of 2 MB. It also sets
`autovacuum_vacuum_insert_scale_factor = 0` and `autovacuum_vacuum_insert_threshold =
10000` on `events`, so PostgreSQL vacuums this table after every 10,000 new events
instead of after a fifth of the table. Without that, the list can answer `503` when
the table is not in memory. This replaces your own `autovacuum_vacuum_insert_*` values
on `events`; a very busy installation can raise the threshold again after the upgrade.

Both apply in the same one-way upgrade as migrations 040 to 046; follow the stop,
backup and restore steps in the
[v0.31.1 → 0.32.0 path](#v0311--0320).

- **Replace a copied cleanup job.** The
  [retention SQL](troubleshooting.md#database-growth) now keeps attacks sent by
  your own addresses for 90 days instead of 7. A job with the old SQL still
  deletes them after 7 days.
- **The record starts with the upgrade.** Attacks reported before the upgrade are
  not in it, nor in a list made from it. The cleanup deletes them after 7 days as
  before.
- **The kind of a sent attack can change.** The native FastNetMon endpoint now
  reads it from the outgoing counters, for example `syn_flood` instead of
  `ack_flood`, or `unknown` when they are missing. Check filters on
  `event.outgoing_only` alerts. Reports that can get a rule do not change.
- **Refusals name the customer.** `reject` audit entries of detector events have
  the new field `customer_id`.

## Separate detector incidents and migration 041

After 0.31.1, controller faults (`withdrawal_pending`, `speaker_observation`,
`reconciliation_failing`) and detector faults (`detector_silent`,
`detector_traffic_stale`) open and resolve separate incidents per POP so a
silent detector cannot keep the single PagerDuty or Opsgenie page open over a
later controller failure.

Migration 041 adds `kind` (`controller` or `detector`) to
`operations_incidents`, enforces class-matched causes on open rows, and
replaces `operations_incidents_one_open` on `(pop)` with
`operations_incidents_one_open_per_kind` on `(pop, kind) WHERE resolved_at IS
NULL`. It runs in one transaction under the usual
[lock wait limit](#postgresql-migrations-029-to-039) and takes an
`ACCESS EXCLUSIVE` lock on `operations_incidents` for the full migration
(`ALTER TABLE`, row updates, constraint checks and index build), so reads and
writes of this small table (30 days of resolved incidents) wait until the
migration commits.

Migrations 040 to 046 apply in the same controller start, so one upgrade carries
them all, with [042 and 044](#attacks-sent-by-customers-and-migration-042),
[043](#address-lookups-and-migration-043),
[045](#transit-providers-and-migration-045) and
[046](#ready-record-and-migration-046):

- **Stop all controllers together.** The migrations are one-way and move the
  database to schema 46; older binaries refuse schema 46. Stop the active
  controller and every standby that shares the database, take and verify a
  backup at schema 39, and upgrade them all. Do not run mixed versions.
- **Count the stop against live rules.** Leased rules end when their lease does.
  Unleased rules, including every GoBGP rule, can outlive their expiry until a
  controller runs again. See [Controller restart](#controller-restart).
- **Open incidents across the upgrade.** Controller-only and detector-only open
  rows keep their `incident_id` and `causes`, so pre-upgrade pages resolve
  normally and the other class can open a second page immediately. An open row
  that mixes both classes becomes `controller` with detector causes removed
  (closing its existing page when controller causes clear); a detector that is
  still silent after restart opens a new `detector` page after one heartbeat
  interval. Resolved rows keep their original `causes` as history.
- **Update API and webhook clients, and upgrade the dashboard with the
  controller.** `GET /v1/health/detail` replaces `operations.incident` with
  `operations.incidents` (a list ordered `controller`, then `detector`, with no
  legacy `incident` field) and adds `kind` to each incident. WebSocket
  `operations_incident` frames add `kind`. Generic webhooks and PagerDuty and
  Opsgenie details add `incident_kind`. `operations.recovered` alert messages
  now also name the ended causes (`Operations recovered at <pop>: <causes>`).
- **Update log alerts for incident failures.** Failed incident writes now log
  `operations incident write failed` (carrying `kind`) instead of
  `operations incident evaluation failed`, which still logs read and evaluation
  failures. Match both messages in log alerts for operations incident failures.
- **Go back only by restore.** There is no down migration. Stop every writer,
  compare the restored rules and withdrawals with the live rules on the speaker,
  and follow the
  [database downgrade procedure](#database-schema-version-and-downgrade). If the
  two cannot be reconciled, stay on the new version and fix the problem there.
  Never edit `schema_migrations` to start an older binary. Check provider pages
  opened after the upgrade.

## Unban hold and migration 040

This section matters for behavior only if `timers.unban_hold_seconds` or a
playbook's `unban_hold_seconds` is set. The migration applies to every install.

Through 0.31.1, a hold longer than the step's `ttl_seconds` was cut to the rule's
expiry when the ban arrived, and stayed cut when renewal kept the rule alive. An
unban after that point withdrew the rule at once. Now the full hold of the latest
ban is stored, and each unban compares it with the rule's current expiry. The
hold still adds no time to a rule. A `ttl_seconds` raised only to cover the hold
can go back to its earlier value for a playbook whose attacks are renewed;
without renewal the rule still ends at its TTL.

Migration 040 renames the column `mitigations.unban_hold_until` to
`unban_hold_requested_until`. It reads and rewrites no rows. It takes a brief
`ACCESS EXCLUSIVE` lock on `mitigations` under the usual
[lock wait limit](#postgresql-migrations-029-to-039).

Migration 040 applies in the same one-way upgrade as migrations 041 to 046;
follow the stop, backup and restore steps in the
[v0.31.1 → 0.32.0 path](#v0311--0320).

- **Rules from before the upgrade keep the hold they have.** One that was already
  cut stays cut until the next ban of that rule. Deferred unbans, pending
  withdrawals and stored decisions do not change.
- **Check API clients.** `unban_hold_until` keeps its name and is never later than
  `expires_at`. It can now rise together with `expires_at`, so do not store it as
  a fixed deadline. SQL reports that read the old column must use
  `CASE WHEN unban_hold_requested_until IS NOT NULL THEN
  LEAST(unban_hold_requested_until, expires_at) END`. `LEAST` alone ignores
  `NULL` and shows a hold for a rule without one.

## Export evidence after 0.31

Upgrade `prefixdctl`, the dashboard and the controller together. There is no
fallback for older controllers:

- Newer `prefixdctl status` treats `speaker.*_exports` entries without
  `retained` as unreadable and omits per-prefix `unexported` detail lines
  under `*_export_unexported` (the top-level health status and reason still
  display).
- The newer dashboard shows a listed rule without `retained: false` as
  `"Not exported to any peer."` with a note that this can be from an earlier
  read. Against an older controller it says so for every listed rule.
- Older clients ignore `retained` and treat retained warnings as current export
  failures.
- The newer dashboard against an older controller counts an attack that has a
  rule a second time as one without a rule, because older controllers do not
  send the location of a report. If you roll the controller back, roll the
  dashboard back too.

Update other health clients to check `retained` on each `unexported` entry and
`historical` on each export summary. An entry is `retained: true` when its own
read failed, its ownership tenure ended, the candidate inventory failed in this
tenure, or one of its listed Established peers changed state or restarted; a
retained warning is not a current export failure. `observed_at` now dates
successful reads only. While there are rules, it stays historical across
ownership loss until a read succeeds in the new tenure. Blackhole read failures degrade health with
`blackhole_export_error` even after a committed read.

Install the new [alert rules](grafana.md#export-alerts)
(`grafana/prometheus-alerts.yml`) with the controller. In Compose a reload can
keep reading the old file, so recreate the container:
`docker compose up -d --no-deps --force-recreate prometheus`. With your own
Prometheus, copy the file and reload. Until then one failed export read
restarts the five-minute wait of the old rule. Route
`PrefixdBlackholeExportUnknown` alongside `PrefixdBlackholeNotExported`.
The new warning fires after 1 minute of read errors on the active controller
and clears as soon as Prometheus evaluates a clean sample. The five-minute
warning now aggregates by `(job, fence_domain, reason)` using the peak count
over the last 2 minutes and drops the `instance` label. This bridges a failed
pass and a failover inside one `fence_domain`, while delaying clearing until
2 minutes after the last positive sample (including after a standby step-down).
A cleared warning alone does not prove recovery.

An isolated export read failure does not open an operations incident or
interrupt a recovery hold. The evaluator uses peer-session reads and the
reconciliation result, not the [health detail](../reference/api.md#health-detail-authenticated)
status. A separate failure of either input still follows its usual thresholds.
The recovery hold remains two reconciliation intervals or 60 seconds,
whichever is longer.

## GoBGP network service

Only for Compose installs with the `gobgp` profile, after 0.31.1. Follow the
GoBGP list in [v0.31.1 → 0.32.0](#v0311--0320); GoBGP has no blackholes.

**If an override file sets or resets `ports` for `gobgp`, move that to
`gobgp-net` before `up -d`. A leftover `ports: !reset []` publishes port 179 on
every host address again, without a warning.**

The new `gobgp-net` container (`prefixd-gobgp-net`) holds the network that GoBGP
and the controller share. Before, GoBGP held it, and any restart or crash of
GoBGP left the controller without PostgreSQL, GoBGP or clients until someone
recreated it.

After staging and moving `ports`, `networks` and any `logging` override to
`gobgp-net`, check both:

```bash
docker compose --profile gobgp config -q &&
docker compose --profile gobgp config gobgp-net | grep -E 'host_ip|target|published'
```

No output from the second command means no published port. `target` is the port
in the container: only 179 belongs here. Without a `host_ip` line it is open on
every host address, and without a `published` line it gets a random host port.
This is the only check that shows a leftover `ports: !reset []`: Compose merges
it away, and `prefixdctl update verify` refuses override files without reading
them.

The step 4 command must not use `--no-deps`: `prefixd-gobgp` needs the new
`gobgp-net` service, and `--no-deps` fails with `cannot share network namespace
with service gobgp-net: container missing`. Start it after stopping the
controller so the controller can close its PostgreSQL sessions; the new `up -d`
creates `gobgp-net`, recreates `gobgp`, `dashboard`, `init` and `prefixd-gobgp`,
and `--wait` waits for readiness. GoBGP is recreated once: BGP sessions drop, and
routers lose the rules for about 5 seconds plus their reconnect time until the
controller announces its active rules again. Rule IDs and deadlines stay the
same, with one repair for each active rule, then none. After the change, `docker
network connect` commands need `prefixd-gobgp-net`. Everything else keeps its
name.

To go back to 0.31.1 without dropping BGP sessions, keep the new
`docker-compose.yml` and `gobgp-net` and follow step 7 of
[v0.31.1 → 0.32.0](#v0311--0320) (the recommended way back): in
`docker-compose.restore.yml` pin `init` and `prefixd-gobgp` to
`ghcr.io/lance0/prefixd:0.31.1`, `dashboard` to
`ghcr.io/lance0/prefixd-dashboard:0.31.1`, and set `DATABASE_URL` on
`prefixd-gobgp`; start with `--no-deps`.

To keep 0.32.0 on the old Compose layout, restore the old `docker-compose.yml`
and override files, keep the 0.32.0 `PREFIXD_IMAGE` and
`PREFIXD_DASHBOARD_IMAGE` in `.env`, then run this. BGP sessions drop and return
as GoBGP starts; expect one repair per active rule:

```bash
docker compose --profile gobgp stop prefixd-gobgp &&
docker compose --profile gobgp up -d --no-build --remove-orphans --wait --wait-timeout 120
```

`--remove-orphans` removes `gobgp-net`, which still holds port 179. To return to
0.31.1 on the old layout too, first restore the schema 39 backup and saved
configs per step 7, restore the old `docker-compose.yml`, override files and
`.env.pre-0.32.0`, add `docker-compose.restore.yml` with `init` and
`prefixd-gobgp` pinned to `ghcr.io/lance0/prefixd:0.31.1`, `dashboard` to
`ghcr.io/lance0/prefixd-dashboard:0.31.1`, and `DATABASE_URL` on
`prefixd-gobgp`; then run the same `stop` and `up ... --remove-orphans --wait
--wait-timeout 120` without `--no-deps`. BGP sessions drop once more; expect one
repair per active rule.

## Alertmanager attack labels

Alertmanager attack reports now read only `labels.victim_ip` and
`labels.vector`. `labels.instance` and `labels.alertname` are ordinary alert
labels, and the address and vector were never read from annotations. prefixd
still reads `annotations.bps`, `annotations.pps` and
`annotations.top_src_ports`; keep them. A firing alert without `labels.victim_ip`
or `labels.vector` gets its own `validation_failed` result, creates no event or
rule, leaves other alerts in the batch processed, and returns HTTP 200 so it is
not retried forever.

Setups that relied on the `labels.instance` or `labels.alertname` fallback stop
creating rules. Set the two labels on the attack rules, or add them with
Prometheus alert relabeling for attack alerts carrying the `prefixd_attack:
"true"` route label used in [Alertmanager setup](deployment.md#alertmanager-setup):

```yaml
# prometheus.yml
alerting:
  alert_relabel_configs:
    - source_labels: [prefixd_attack, victim_ip, instance]
      separator: ';'
      regex: 'true;;([0-9.]+)(?::[0-9]+)?'
      target_label: victim_ip
      replacement: '$1'
    - source_labels: [prefixd_attack, vector, alertname]
      separator: ';'
      regex: 'true;;(.+)'
      target_label: vector
      replacement: '$1'
```

A label that an attack rule already sets stays as it is. For an IPv6
`instance`, set `victim_ip` explicitly in the rule. Move the route off
`severity` to an operator-owned label. On that route, group by `victim_ip` and
`vector` with a short `group_wait` and `group_interval`; the defaults can hold a
second victim's alert back for up to five minutes.

**Keep the old route to prefixd beside the new one until every alert that fired
before the change has resolved.** New labels make a new alert. The old one
resolves with its old labels, so the new route alone never delivers its end, and
its rule stays until it expires; with `reports_end` on, prefixd can also keep
renewing it. Keeping the old route is safe: an ordinary alert on it gets only
`validation_failed`.

A resolved alert that lacks `labels.victim_ip` or `labels.vector` reads the
missing values from its stored firing, found by `fingerprint` and `startsAt`, so
an attack opened by 0.31.0 from `labels.instance` ends when its resolved
notification arrives. A resolve with missing labels and no
stored firing fails validation without a retry; see the
[API reference](../reference/api.md#alertmanager-webhook).

## FastNetMon SYN and ACK floods in the notify script

After the controller upgrade, replace the notify script on every FastNetMon
Community host:

```bash
sudo install -m 0755 scripts/prefixd-fastnetmon.sh /usr/local/bin/prefixd-fastnetmon.sh
```

The script now separates SYN and ACK floods like the native JSON endpoint, which does
not change. An incoming TCP attack is `syn_flood` only when SYN packets are more than
60% of the TCP packets and more than UDP and ICMP. Otherwise it is `ack_flood`. Before,
any counted SYN packet made it `syn_flood`.

Check that you have an `ack_flood` playbook before you install the script. Without one,
these attacks get no rule. An installed old script keeps sending the old vectors.

## FastNetMon vector selection after 0.31

Upgrade the controller, then replace the notify script on every FastNetMon
Community host; the native JSON endpoint needs only the controller. For the
standard path:

```bash
sudo install -m 0755 scripts/prefixd-fastnetmon.sh /usr/local/bin/prefixd-fastnetmon.sh
```

An installed old script keeps sending the old vectors. These incoming reports
change:

- A flood that FastNetMon counts only in its total, such as GRE or ESP, is now
  `unknown` instead of the vector of whatever TCP, UDP or ICMP runs beside it.
  The shipped `unknown_conservative` playbook then polices all traffic to the
  victim to 1 Mbit/s. With `reports_end: true` for `fastnetmon`, that rule is
  renewed for as long as the attack stays open, up to its automatic stop (6
  hours by default); without it, the rule ends after 60 seconds. Check your own
  `unknown` playbook, or add one: without it, such an attack gets no rule.
- Small TCP ACKs beside large packets of another protocol are also `unknown`,
  because the counters cannot tell a small ACK flood beside a large UDP download
  from normal ACKs beside a UDP flood.
- A mixed attack in which no protocol has half of the packets is also `unknown`.
  On a VPN endpoint, so is a small-packet UDP flood beside large ESP or GRE
  packets.
- The native endpoint no longer calls an ICMP flood `syn_flood`.
- A direct flood on a DNS, NTP or other UDP server is now `udp_flood` instead of
  `udp_amplification` on the server's own port.

[When the vector is unknown](detectors/fastnetmon.md#when-the-vector-is-unknown)
gives the exact rule.

## Upgrade checklist

These steps are for an upgrade from 0.30.0. From 0.31.0 follow
[v0.31.0 → 0.31.1](#v0310--0311); rustbgpd and PostgreSQL stay as they are. From
0.31.1 follow [v0.31.1 → 0.32.0](#v0311--0320); it applies migrations 040 to
046, replaces the dashboard and moves rustbgpd to 0.90.3. From 0.32.0 follow
[v0.32.0 → 0.33.0](#v0320--0330); it applies migration 047 and moves
rustbgpd to 0.90.4.

### Every install

1. Save a copy of the configuration files; 0.30.0 needs them if you go back. Move `guardrails` TTL limits to `timers`. **Before you stop 0.30.0**, run the new binary's `prefixd --check` and fix every refusal. Most of them also stop the new controller from starting; a playbook TTL outside the limits only warns at startup but blocks later saves and reloads. [FlowSpec TTL bounds](#flowspec-ttl-bounds)
2. Remove `policy_profile` from every customer in `inventory.yaml`. [Customer policy profiles](#customer-policy-profiles)
3. Stop detector inputs, queued retries and changes by operators, and let pending withdrawals finish. [Controller restart](#controller-restart)
4. Record the active rules on every receiver. **Check that their lease and lifetime outlast a rehearsed restart**; the default lease leaves about 40 seconds, then rustbgpd removes the rules until the new controller restores them. [Controller restart](#controller-restart)
5. Stop every controller that shares the database, then take a final backup off the database volume and verify it. [PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039)
6. Start the new controller; it applies migrations 029 to 039 itself. [PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039)
7. Confirm schema 39/39, health, rules and lease renewal. Without an Established peer, `degraded` is expected while rules are active. [Controller restart](#controller-restart), [Check the running schema version](#check-the-running-schema-version)
8. Compare rules, deadlines and speaker routes on every receiver. [Lease re-adds and repairs](#lease-re-adds-and-repairs)
9. Replace the dashboard, reload open tabs and install matching `prefixdctl`. [Update the clients](#update-the-clients)
10. Start detector inputs again and check health and delivery. [Late detector reports](#late-detector-reports)

### Only if it applies to you

| You use | Do this | When |
|---|---|---|
| FastNetMon script | Remove `EVENT_POST_ATTEMPTS`; after controller upgrades, install the new script and check `min_bps`/`min_pps` and `unknown` playbooks. [FastNetMon restart retries](#fastnetmon-restart-retries), [FastNetMon outgoing reports](#fastnetmon-outgoing-reports), [FastNetMon vector selection after 0.31](#fastnetmon-vector-selection-after-031) | Before, after |
| webhook or Alertmanager senders | Check port arrays, field paths, source/size fields, event IDs, NULs and time formats; handle `paused`, `attack_already_ended`, `awaiting_corroboration` and retryable 503 responses; inspect `failed` on 200. [Check webhook port formats](#check-webhook-port-formats), [Check webhook field paths](#check-webhook-field-paths), [Late detector reports](#late-detector-reports), [Time text and input](#time-text-and-input) | Before, after |
| Alertmanager attack alerts | Add `labels.victim_ip` and `labels.vector` (or relabel them) and add a route for an operator-owned label. Remove the old route to prefixd only after every alert from before the change has resolved. [Alertmanager attack labels](#alertmanager-attack-labels) | Before, after |
| own scripts that read exit codes, outcomes or times | Parse times instead of comparing their text; handle exit 4, 9 and 12, withdrawal `not_saved`/`unknown`/`pending`, `paused`, `attack_already_ended` and bulk `failed`/`pending`/`unknown` counts. [Time text and input](#time-text-and-input), [Withdrawal answers](#withdrawal-answers), [Review protection loss](#review-protection-loss) | Before, after |
| API or configuration clients | Send configuration `revision` on every `PUT`; handle playbook `mode`, missing `policy_profile`, audit filters, account columns, typed errors and missing policy decisions. [Update configuration writers](#update-configuration-writers), [Update the API clients](#update-the-api-clients) | Before, after |
| alert destinations with event filters | Add `event.not_owned`, `event.outgoing_only`, `attack.unprotected` and `attack.ending`; remove `mitigation.escalated` and review lists that become empty. [Uncovered address warnings](#uncovered-address-warnings), [Remove escalation filters](#remove-escalation-filters) | Before |
| alert destinations | After the upgrade press **Send test message** for every destination and replace a URL that redirects with its final URL. [Send a test alert](alerting.md#send-a-test-alert) | After |
| `http.rate_limit.burst` or `timers.reconciliation_interval_seconds` set to `0` | Raise it to at least `1`; the new `prefixd --check` refuses `0`. [Rate limit burst minimum](#rate-limit-burst-minimum), [Reconciliation interval minimum](#reconciliation-interval-minimum) | Before |
| scripts that `PUT /v1/config/alerting` with `"***"` | Send `saved_index`. [Alerting API secret merge](#alerting-api-secret-merge-saved_index) | Before |
| ICMP playbooks or scripts with ports | Remove `require_top_ports: true` from `icmp_flood` playbooks and `dst_ports` from manual ICMP rules. [ICMP rules and destination ports](#icmp-rules-and-destination-ports) | Before |
| scripts that run `prefixdctl operators create` | Use 8 to 256 bytes. [Password length](#password-length-in-prefixdctl) | Before |
| monitoring and alert rules | Update alert rules and log filters for health reasons, lease `estimate_lapsed`/`unknown`, `router_sessions`, timeout causes, read-abort counts and export alerts. [Update monitoring](#update-monitoring), [Update lease state monitors](#update-lease-state-monitors), [Export evidence after 0.31](#export-evidence-after-031) | After |
| Compose | Verify the release, stage files and images, replace controller separately keeping speaker, replace dashboard; schedule full maintenance for logging and rustbgpd 0.90.3. [Docker Compose Upgrade](#docker-compose-upgrade), [Full profile maintenance](#full-profile-maintenance) | During, after |
| GoBGP | Use profile `gobgp`, service `prefixd-gobgp` and `configs/prefixd-gobgp.yaml`; move `ports` and `networks` overrides to `gobgp-net`, repeat `logging` there, skip lease checks and verify routes. [GoBGP network service](#gobgp-network-service), [Other Compose profiles](#other-compose-profiles), [Check speaker support and blackhole playbooks](#check-speaker-support-and-blackhole-playbooks) | During, after |
| several controllers on one database | Stop every controller, including standbys, before migration; sync `safelist.prefixes` in standby files; upgrade all controllers together. [Safelist on takeover](#safelist-on-takeover), [PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039) | Before, during |
| safelist entries from an earlier release | Find stored rows PostgreSQL cannot cast to `inet` and delete them by exact text before upgrading; check `safelist.prefixes` for IPv6 lengths with a leading zero. [Safelist IPv6 prefix lengths](#safelist-ipv6-prefix-lengths) | Before |
| blackhole playbooks | Review blackhole leasing and detector sources, and run the new `prefixd --check` before you stop 0.30.0. It refuses an enforced blackhole step without its own lease or a listed source, as do startup, reload and save, even if 0.30.0 runs with that step now. The copy for going back needs `blackhole.detector_sources`. [Check speaker support and blackhole playbooks](#check-speaker-support-and-blackhole-playbooks), [Schema 029 is one-way](#schema-029-is-one-way) | Before |
| PostgreSQL 14 or 15 | Move to 16 or 18 first. Releases after 0.31.1 refuse to start on them. [PostgreSQL 16 minimum](#postgresql-16-minimum) | Before |
| a connection pooler or a low `max_connections` | Allow four more connections per controller for searches and observations. [Update the API clients](#update-the-api-clients) | Before |
| moving PostgreSQL from 16 to 18 | Rehearse it, then do it in a separate window with its own backup and comparison. [PostgreSQL 16 to 18](#postgresql-16-to-18) | Before or after |
| open attacks | Set `reports_end: true` only for sources that send ends, set Alertmanager `send_resolved: true`, reload and rerun `prefixd --check`. [Open attacks and migration 035](#open-attacks-and-migration-035) | After |

### Good to know

- Destination port 0 in a detector report never becomes a rule; a report with only port 0 counts as one without ports and can match a broader playbook. Manual rules can still use port 0.
- Existing port 0 rules stay until expiry or withdrawal; new rules store destination ports once, ascending, and split long lists.
- Audit searches cover the whole log and wait up to five seconds, then return `503`.
- A paused ban is recorded and answered `paused`; after resume a resend is a duplicate, and older dashboards show "Outcome not recorded".
- A matching end suppresses a late ban as `attack_already_ended`, and an unban stops an unfinished ban from retrying into a rule.

## Check FlowSpec playbook TTLs

Before upgrading, run the new binary's `prefixd --check --config /etc/prefixd`
against the files for each POP. A first step with a FlowSpec TTL outside the
admission limits now fails, naming the playbook, step, value and setting.
Later steps never run, so their TTLs are not checked against these limits.
Shorten or lengthen the step to fit, or review capacity before raising the
limit. For FastNetMon Community,
[check the ban window and quotas](detectors/fastnetmon.md#cover-the-community-ban-window).

An enforced conflict blocks reload and dashboard saves. Reload checks the
candidate playbooks against both the running limits and `prefixd.yaml` on
disk. Restart to apply changed limits. Startup still serves other playbooks:
`prefixdctl status` and the log warn about conflicts, and admission still
refuses an affected rule. Observing steps warn without blocking a save.

### Check playbook TTLs for open attacks

Review each source that has `reports_end: true`. A single ban can now keep a
qualifying detector FlowSpec rule active through repeated TTLs, up to the
[action age or rule lifetime](../reference/configuration.md#open-attacks).
Turn the setting off for detectors that do not send reliable ends.

Before starting the new binary, run `prefixd --check --config /etc/prefixd`.
With `reports_end: true`, a source must not be able to select an enforced
first step longer than `timers.open_attack_max_age_seconds` for its action.
Unlike a general FlowSpec TTL warning, this blocks startup, even in dry-run
and with correlation disabled. For example:

```text
playbook "udp" (enforce) step[0]: ttl_seconds 3601 exceeds timers.open_attack_max_age_seconds.discard 3600 for a source with reports_end; lower ttl_seconds to at most 3600
```

Check each action in a step with multiple rules. A playbook without a source
constraint counts unless an earlier enforced match handles every matching
report from each opted-in source. The check does not depend on today's
inventory. Observing playbooks, later steps, blackholes and sources with
`reports_end` off have no new limit.

Equality fits the first request but leaves no time to retry an interrupted
ban. Even an ordinary restart can interrupt admission: the controller stores
a ban received during shutdown and returns `503`. A later retry must fit the
full TTL from the retry time, so leave at least the detector's resend interval
between the TTL and the maximum age. To raise an age instead, review how long
the attack can stay open and restart to apply the timer before saving a longer TTL.

### FlowSpec TTL bounds

In `prefixd.yaml`, move `guardrails.min_ttl_seconds` and
`guardrails.max_ttl_seconds` to `timers`. Replace the matching timer value
with the old override, which took precedence. Leave the other timer alone
if only one bound was overridden. Delete both old keys, even if the values
already match. For example, if the timer maximum was 1800 and the override
was 900, set `max_ttl_seconds: 900` under `timers`.

Startup, `prefixd --check` and reload refuse either old key rather than
silently changing the limits. A refused reload leaves the running configuration
unchanged. The HTTP 422 response points to the controller log, which names
each old key and its replacement without printing values.
Run `prefixd --check --config /etc/prefixd` before restarting.
Upgrade the dashboard with the controller and read the bounds from `timers`
in `GET /v1/config/settings`. The separate `blackhole.max_ttl_seconds` and
`guardrails.max_lifetime_seconds` limits have not moved.

For new installations, use `configs/prefixd.yaml` instead of the removed
`prefixd.yaml.example`. **Set `mode: dry-run` before starting a trial.**
The Compose file's main configuration uses enforced mode, leases FlowSpec
rules and sets `http.secure_cookies: false` for plain HTTP. Remove that
cookie setting when serving the dashboard over HTTPS.

### Check playbook correlation overrides

Before upgrading, run `prefixd --check --config <dir>`. In `playbooks.yaml`,
set each `correlation.min_sources` to at least 1 and each
`correlation.confidence_threshold` to a finite number from 0.0 through 1.0,
or omit the field to inherit the global value. Startup, reload and
`PUT /v1/config/playbooks` reject invalid overrides and name the playbook.
A failed reload or update keeps the running configuration. The PUT returns
`400` and leaves the file unchanged.

### Playbooks that only observe

A playbook can now have [`mode: observe`](../reference/configuration.md#observe-a-playbook-before-enforcing-it).
Files without `mode` behave as before, and prefixd writes only `mode: observe`
to `playbooks.yaml`, never the default.

`GET /v1/config/playbooks` returns `mode` for every playbook. A client that
saves playbooks must send the field back. While a playbook observes, a save that
leaves it out for any playbook returns `400`.

Older versions refuse a file that contains `mode`. Before you go back to one,
**delete each observing playbook**. Removing only its `mode` line makes the
older version enforce it. Then remove any `mode: enforce` lines you added by hand.

### Check playbook order and matchers

Before upgrading, run the new release's `prefixd --check --config <dir>`. It
can refuse a `playbooks.yaml` that the running release accepts, and the new
controller does not start with a refused file:

```text
playbook[1] ("syn_flood_strict") can never be selected: playbook[0] ("syn_flood") comes first and matches every event it matches; remove one, move "syn_flood_strict" first or narrow "syn_flood"
```

The first matching playbook has always won, so the named later playbook never
ran. Delete it to keep the current behavior. Moving it first changes which
playbook answers attacks. A `udp_flood` entry that follows another `udp_flood`
entry with the same `match` is the common case.

The shipped ICMP discard warns about a missing size floor but still passes.
Startup, reload and `PUT /v1/config/playbooks` reject the following:

- an empty `playbooks` list, a playbook without steps, or an empty, repeated or
  over-long name;
- `ttl_seconds: 0`, which earlier releases replaced with
  `timers.default_ttl_seconds`, or a value above 86400;
- `require_confidence_at_least` or `require_persistence_seconds` on the first
  step, or a confidence outside 0.0 through 1.0.

Playbooks can now match on [`source`, `customer_id`, `service_id`, `min_pps` and
`min_bps`](../reference/configuration.md#match-criteria). A file without these
fields selects the same playbooks as before. When upgrading from 0.26.0 or
earlier, look for `match.source`: those releases ignored it, and it now limits
the playbook to that detector.

A `udp_amplification` event that falls back to a `udp_flood` playbook now uses
that playbook's correlation thresholds, not those of the `udp_amplification`
playbook. If you relied on a stricter `udp_amplification` override to hold such
events, set the same `correlation` on the `udp_flood` playbook. A signal group
that passed under one playbook no longer admits an event that selects another.
After [migration 033](#corroboration-and-migration-033), even groups left
open by the earlier release must pass again. A group that passed without a
playbook stays unnamed. Each playbook must qualify on the current evidence.

An event that waits at the selected playbook's gate never creates a rule. It
renews one only if that is the police rule the same source earned at a smaller
size, under [these conditions](../reference/configuration.md#match-criteria).
Such an event answers `extended` with a `reason`, not `awaiting_corroboration`,
so a client must not treat `reason` as a sign that nothing is mitigated. Any
other rule can expire during the attack. Before you add a playbook for one
customer or for larger attacks, make sure its `correlation` is no stricter than
the general playbook's if one source may be all you get. A larger event also
does not change the action or rate of an active rule with the same match; see
[match criteria](../reference/configuration.md#match-criteria).

`--check` also warns about a `customer_id` or `service_id` that `inventory.yaml`
does not contain. Correct the ID or add the entry; the playbook matches nothing
until then.

Before a downgrade, restore the `playbooks.yaml` from before you added the new
fields, or remove or replace the affected playbooks as a whole. **Do not delete
only the fields.** A discard limited to one customer would then match every event
of its vector. Check the order and `correlation` of what remains, and run the
target release's `prefixd --check` if it has one. Releases 0.27.0 to 0.30.0
refuse the fields. Releases up to 0.26.0 ignore them and apply the playbook to
every event of its vector. The
[database downgrade procedure](#database-schema-version-and-downgrade) still
applies. Update the dashboard with the controller.

## Review protection loss

Upgrade the controller before relying on confirmation in the dashboard or
`prefixdctl`. Run `prefixd --check --config <dir>` and inspect stored safelist
entries too. Startup warns but still loads a valid empty inventory.
A standby imports its `prefixd.yaml` safelist only when it takes over. Check
each standby's file before deployment: an extra prefix can exempt a whole
customer then. After import, prefixd checks coverage again before becoming
active. A warning or an unavailable check does not block takeover.

Alert on exit 12 from `prefixdctl reload` or `prefixdctl safelist add`, or
HTTP `409 protection_loss_unconfirmed`. Both commands require an Admin token
or session; the `.prefixd/cli.token` that `scripts/compose-bootstrap.sh` writes
is an Operator token and gets `403` (exit code 4), not exit 12. Check the
[affected addresses and customers](../reference/configuration.md#protection-loss)
before using the printed retry command. Do not feed the digest back
automatically. If a reload was unintended, repair the files **before
restarting**. The running configuration stayed unchanged, but a restart reads
the edited files.

Check every POP sharing the database before adding a safelist entry. The
entry applies to all of them, but the estimate uses only the local inventory.
Even a subnet inside one customer can require confirmation.

Reload used to ignore the request body. Scripts sending anything other than
an empty body, JSON `null` or a JSON object must switch to an empty body.
`confirm_protection_loss` accepts a string or `null`. Count expected refusals
separately from errors in `prefixd_config_reload_total{status="refused"}`.

### Safelist results

Send adds and deletes to the active controller. A standby returns `503`.
A failed audit write rolls back the change with `500 internal_error`.
A lost commit reply instead returns `500 mutation_outcome_unknown`: check
the [safelist](../reference/api.md#safelist) and active rules before retrying.

An add can save the entry but return `withdrawal_error`. In that case
[`prefixdctl safelist add`](../reference/cli.md#add-to-safelist) exits 9
and prints the warning on stderr. Read completed withdrawal IDs on stdout
or use `-f json` for the full response. Inspect remaining active rules;
the sweep excludes host FlowSpec rules.

## Destination port 0

Detector reports with `0` in `top_dst_ports` no longer create a rule for
destination port 0. Detectors use 0 for fragments or unknown ports, and routers
do not match port components against non-first fragments. Policy removes 0
before service allowed-port filtering, the eight-port limit and rule splitting,
so a report of only 0 behaves like no reported ports.

This also changes which playbook can match. A report with only port 0 skips
playbooks with `require_top_ports: true` and uses the next playbook that
matches, which can be broader, including a blackhole that was configured for
reports without ports. Before upgrading, inspect the playbooks that follow
port-requiring playbooks for the same vector and source, and preview a report
without ports: it shows what a report with only port 0 will do. After upgrading, test a
report with `top_dst_ports: [0]` in the preview for every source and size limit
in use.

`allowed_ports` filters reported ports and does not limit a report without
ports. A report with only 0 can therefore select a UDP police step and create a
rule for all UDP to the address or prefix; set `require_top_ports: true` on that
playbook to require at least one real destination port.

A selected host `discard` step without destination ports is refused with
`destination_ports_required`. A prefix `discard` always requires destination
ports at selection, so `[0]` skips it and, without another match, no playbook is
selected. When an event is stored, it keeps the reported list, and
`port_coverage.port_zero_reported` marks a stored destination-port outcome that
cannot cover non-first fragments. A policy refusal can happen before an event
is stored; that refusal has no stored outcome.

Existing rules already made from port 0 stay as they are: prefixd restores a
missing active rule with its stored criteria, including port 0, until it
expires or is withdrawn. A new report containing `[0, 4500]` with a new event ID
creates a separate rule for port 4500 beside the old rule, so both can coexist
for a while and each consumes a quota slot. Check quota headroom before
upgrading. Manual rules on port 0 remain allowed.

### Destination ports without repeats

New rules, from detectors and operators, hold destination ports in ascending
order without repeats. Events keep the list as the detector sent it. Existing
rules keep their original terms even when extended, so the controller can
withdraw the exact route it announced. No database rewrite is needed.

### Destination-port splitting and rates

Detector bans that got `422 too many ports` and installed nothing can now get `202` and install
up to `ceil(8 / max_ports)` rules (two quota slots by default, eight at `max_ports: 1`).
Review alerts on `422`, `prefixd_guardrail_rejections_total{reason="TooManyPorts"}` and
`prefixd_events_rejected_total{reason="guardrail"}`: these [split bans](../reference/api.md#destination-ports-and-splitting) no longer count as port-limit rejections.

### Check webhook port formats

Check `fields.top_dst_ports` and `fields.top_src_ports` against a real ban
before upgrading. Each JSONPath must select one array of integers from 0 to
65535, not text or several values. An invalid list now rejects that ban
instead of losing the port restriction. Check `results[].error` even on HTTP
200. See the [generic webhook example](detectors/generic-webhook.md).

## Check webhook field paths

Every `fields.*` JSONPath in a generic webhook adapter must now select at most
one value. A missing path keeps the field's existing default: `ban` for action,
receipt time for timestamp, absent rates, confidence, source ID and ports, and
`unknown` or `default_vector` for vector. A `null` value keeps that default for
action, vector, rates, confidence, source ID and ports; `victim_ip` is
required, so a missing or null `victim_ip` is refused, and a null `timestamp`
refuses a ban and becomes the receipt time for an unban. Selecting several
values rejects that event with a `validation_failed` mapping error, except that
an unban drops several matches for `timestamp`, `bps`, `pps`, `confidence` or
either port path as it does a bad value. Previously several matches were
silently dropped, so a webhook that worked by accident now gets an error. Check
every field path and every `computed` transform path against a real payload,
and inspect `results[].error` even on HTTP 200. An `action` path selecting two
`"unban"` values used to default to `ban`, which could create or extend a rule;
it is now refused.

An unban still reaches its rules when `timestamp`, `bps`, `pps`, `confidence`,
`top_dst_ports` or `top_src_ports` selects several values or a bad value: those
fields are dropped as before. Several matches on `action`, `vector`,
`victim_ip` or `source_id` refuse the event. A signed allowlist ban whose
`source_id` path selects several values is a per-item mapping error instead of
the previous `400` refusal. See
[each field path selects one value](detectors/generic-webhook.md#each-field-path-selects-one-value).

## Uncovered address warnings

Unfiltered alert destinations now receive `event.not_owned` for bans outside
customer inventory. Add it to each explicit destination `events` list that
should receive it, or to the top-level list for destinations that inherit it.
Keep the existing entries. Before downgrading, remove `event.not_owned` from
both levels of configuration and from saved `muted_events`. Review any list
that would become empty: it can widen delivery. See
[alert filters and repeat limits](alerting.md#choose-events-per-destination).

### Remove escalation filters

For upgrades past 0.30.0, check the inline `alerting` section of `prefixd.yaml`
and the separate `alerting.yaml` on every controller. The new version rejects
`mitigation.escalated` in global and per-destination `events` lists. No
controller emitted this event, including on a TTL extension.

1. Remove it from mixed lists. If it was the only entry, select the lifecycle
   events you want or remove the destination. For a global list, review every
   destination that inherits it. **Do not just clear the list:** an empty
   destination list inherits the global filter, and an empty global list
   allows all events.
2. Run `prefixd --check --config /etc/prefixd` with the new binary and the
   service environment before restarting. Correct both files even if one
   normally overrides the other.
3. Stop sending this name in `PUT /v1/preferences`. Reads omit the obsolete
   mute; saving the remaining preferences clears it from storage. No migration
   is needed. Historical mitigation statuses are unchanged.

### Check inventory keys

`inventory.yaml` now reports unrecognized keys at startup and reload and from
`prefixd --check`, using the same warnings as the other configuration files.
The path names customers, services and assets by position, for example
`customers[0].services[0].allowed_port`, and never includes the value. The old
documented, unimplemented `range_end` asset field is reported as an unknown
key. See also [customer policy profiles](#customer-policy-profiles).
Run the check with the new binary before upgrading and correct or remove each
reported key:

```bash
prefixd --check --config /etc/prefixd
```

An unknown key is ignored and the file still loads. A file that does not parse
or validate fails startup, `--check` and reload; a failed reload keeps the
previous inventory running until the file is fixed. See
[unknown keys](../reference/configuration.md#unknown-keys).

## FastNetMon outgoing reports

Upgrade every controller before replacing `scripts/prefixd-fastnetmon.sh`.
An older controller ignores the new direction and outgoing measurements
and can limit the sender. An old script still gets the old behavior from a
new controller. Keep outgoing detection off until both are updated.

Check playbook thresholds before switching scripts. FastNetMon Community
bans now include `bps`, so `min_bps` can start matching. On outgoing bans
`pps` is the incoming packet rate rather than the script's third argument
(the outgoing rate), so `min_pps` can stop matching.

Add `event.outgoing_only` to explicit destination `events` lists or the
global list they inherit. With neither filter, delivery includes the new
warning automatically. Before downgrading, remove this event from both
filters and stored notification mutes. Do not resend an `outgoing_only`
report to an older controller: it treats the report as an ordinary ban.
[Check the host when a warning arrives](detectors/fastnetmon.md#outgoing-reports);
PagerDuty and Opsgenie incidents need manual closure.

## FastNetMon restart retries

On each Community host, replace the script at `notify_script_path` after
upgrading the controller. For the standard path:

```bash
sudo install -m 0755 scripts/prefixd-fastnetmon.sh /usr/local/bin/prefixd-fastnetmon.sh
```

Keep the detector running. Existing calls do not gain the new behavior.
In `/etc/default/prefixd`, remove `EVENT_POST_ATTEMPTS` to avoid cutting
the ten-minute budget short. `EVENT_POST_DELAY_SECONDS` now sets the
initial delay. Rate-limit responses wait at least one second even with
`EVENT_RETRY_AFTER_MAX_SECONDS=0`. Allow nine minutes for a restart at the defaults. Check
`flock` and `sha256sum` and [prepare the runtime directory and log](detectors/fastnetmon.md#installation)
for the service account before relying on
[long retries](detectors/fastnetmon.md#delivery-during-a-restart).
The script now waits for earlier unbans at the same address, even across
directions. Overflow limits HTTP attempts, not the wait for earlier reports.
If ordering is unavailable or the budget expires before the first attempt,
the script warns and tries a ban once, but refuses an unban. Monitor
`short delivery`, `sending one unordered ban` and delivery errors. Compare
the detector's ban list with active rules after any unordered or failed delivery.
`logger` is optional for delivery. Wanguard does not
retry: check active anomalies after the restart.

## Safelist on takeover

Keep `safelist.prefixes` consistent across controllers. A standby now imports
its startup list on first takeover, skipping entries deleted since it started.
Keep the audit history intact while a standby waits. To keep an entry out
after a restart, remove it from every configuration file as well.

A failed import stops initial startup or leaves a standby unready until a
retry succeeds. Check the stored safelist for entries added by older standbys:
upgrading never removes them.

## Safelist IPv6 prefix lengths

New releases refuse an IPv6 prefix length with a leading zero, such as
`2001:db8::/032`, in the API, `prefixd --check`, startup, reload and configured
imports. PostgreSQL cannot parse that length as `inet`, so storing it as text
would make every safelist overlap check fail until the row is deleted. IPv4
lengths with a leading zero, host bits and uppercase IPv6 remain accepted.

Delete any stored bad row before upgrading. The old release still deletes the
exact stored spelling through the dashboard, the API or
`prefixdctl safelist remove '<prefix>'`; 0.31.0 also records the audit entry.
Find every stored row PostgreSQL cannot cast:

```sql
SELECT prefix FROM safelist WHERE NOT pg_input_is_valid(prefix, 'inet');
```

Delete each row by its exact stored spelling, and remove that spelling from
`safelist.prefixes` in every controller's `prefixd.yaml` before upgrading. The
new release refuses that file.

If a bad row remains after upgrading, startup still starts (configuration
validation does not read stored rows), logs `invalid stored safelist prefix`
with the prefix hash and `customer protection coverage unknown`, and reports
protection coverage as unknown. Until the row is deleted: safelist overlap
checks fail; configuration reload (`POST /v1/config/reload`) fails with `503
storage_unavailable`; adding a non-host safelist entry fails with `503
storage_unavailable`; and renewal and ending passes for open attacks fail.
Delete the stored row first, through the dashboard, API or `prefixdctl safelist
remove '<prefix>'`, and reload or repair afterward.

## Time text and input

prefixd now uses the jiff library for times. The upgrade needs no migration or
configuration change, and stored times stay the same.

**Time text.** Parse times instead of comparing their text. These fields now
leave out trailing zeros of a fraction, so a time can have any number of
fraction digits up to nine:

| Where | Before | Now |
| --- | --- | --- |
| Times that end in `Z` in API responses, WebSocket messages, the generic webhook, audit details and the JSON output of `prefixdctl` | `2026-12-22T10:00:00.120Z` | `2026-12-22T10:00:00.12Z` |
| Times that end in `+00:00`: mitigations, pending withdrawals, operator accounts, configuration `loaded_at`, and Slack, Teams, Discord, PagerDuty and Opsgenie alerts | `2026-12-22T10:00:00.120+00:00` | Unchanged |
| Log fields `added_at` and `expires_at` | `2026-12-22 10:00:00.120 UTC` | `2026-12-22T10:00:00.12Z` |

A receiver that checks the generic webhook's signature over the raw body needs
no change. Page cursors, saved diversions and rollback receipts keep their text
and work across the upgrade and back. Diversions keep their digits in the API too.

**Event reports.** RFC 3339 times up to 9999-12-30 22:00:00.999999999 UTC are
still accepted, as are surrounding spaces, one space between date and time, a
space before the offset, ` UTC` and more than nine fraction digits. An event,
batch entry, Alertmanager alert or webhook with one of these times is now
refused:

- a time before year 0 in UTC, such as `0000-01-01T00:00:00+01:00`
- a later time, such as `9999-12-31T23:59:59Z`
- any other text outside RFC 3339 that the old parser happened to read:
  one-digit parts (`2026-1-2T3:04:05Z`), a sign before a four-digit year
  (`+2026-…`, `-0001-…`), extra spaces between or inside the date, time and
  offset (`2026-12-22 10 : 00 : 00Z`, `+02 00`), or a Unicode minus sign (U+2212)

No supported detector is known to write these, but check your own scripts.
If a detector sends one of these, change its format before the upgrade: a
refused ban creates no rule. An unban through a generic webhook, and a FastNetMon
report, are still accepted, with the time of receipt. Stored events with a later
time stay readable and show `9999-12-30T22:00:00.999999Z`.

A leap second (`23:59:60`) now counts as `23:59:59`; before, PostgreSQL stored
the next second. An Alertmanager alert whose `startsAt` has one gets a different
event ID after the upgrade, so its resolve does not find the earlier alert.
Alertmanager itself never writes one; check your own scripts.

**Queries and other input.** `start` and `end` filters, `expires_at` and
`expires_at_cap` must be RFC 3339. They no longer accept surrounding spaces, a
space before the offset, ` UTC` or more than nine fraction digits. An API token
expiry after 9999-12-30 22:00 UTC now returns `422` instead of `400`.

## Late detector reports

Give each attack a new ID and keep it for retries and the end. If an end was
stored without its ban, reusing its ID for the same source, POP and destination
within 24 hours now suppresses the new ban. Accept `attack_already_ended` as
a successful [event response](../reference/api.md#ingest-attack-event) and
stored outcome, including in exports. Do not retry it. This applies regardless
of `reports_end` and does not change rules already installed.

For sources with `reports_end: true`, handle `422 attack_age_exceeded` as a
final refusal, including per-item errors in batches and signal adapters.
At the retry check, the full step TTL must fit the maximum age measured
from first receipt for every eligible rule. Extensions use the installed
action's age. Processing after the check can shorten the TTL. Do not send a new
ID to bypass the limit. Check clock synchronization across controllers before
takeover. See [Interrupted ban retries](../reference/api.md#interrupted-ban-retries).

### Check detector sources and sizes

Before upgrading, check that no detector sends a blank `source`, a negative
`bps` or `pps`, or a NUL character in its source, event ID or raw payload. Check
too that no signal adapter sends an event ID over 1024 bytes. A ban with one of
these now gets
[`400 validation_failed`](../reference/api.md#refused-values). Earlier releases
accepted a blank source or a negative size and answered a NUL with a `503`,
or a `500` on the corroborator route. A very long adapter event ID also got a
`503`. An unban now drops a negative size, an out-of-range confidence, more than
64 source ports or raw details that contain NUL, so none of them stops a
withdrawal. It still needs a usable source. An event ID is optional except where
the adapter requires one, but any ID sent must be valid. An empty or
whitespace-only event ID is now stored as none, so every delivery counts as new
and a second ban with it no longer answers `409 duplicate`; a sender that relied
on that must send a distinct ID per attack.

An Alertmanager or FastNetMon hostgroup unban repeats its ban's event ID. If a
live rule came from an adapter ID over 1024 bytes that an earlier release could
store, its unban is now refused. Withdraw the rule by hand or let it expire.

Fix the sender, because none of the documented senders resends these:

- The bundled FastNetMon script logs the `400` and exits 1.
- Alertmanager and generic webhook senders get HTTP 200 with the error in
  `results[]`, so alert on `failed`. If another item in the same request has a
  retryable error, the whole request gets `503` and a resend includes the bad item
  again. That item fails the same way each time and stores nothing.
- `/v1/events` clients get `400`, and batch clients get `207` with the item
  marked `rejected`. Don't resend either.

A ban that was stored but failed before it made a rule can still be resent after
the upgrade with the same source and event ID. If the new request is valid,
prefixd [continues with the stored event](../reference/api.md#interrupted-ban-retries),
including its original sizes.

Only an Admin credential, a verified mTLS client or auth mode `none` could send a
blank source. If one did, its detector can no longer unban the rules it created.
They still expire at their TTL. To remove one sooner, find its event with a blank
`source` in `GET /v1/events`, take the rule IDs from `outcome_mitigation_ids` and
[withdraw each one](../reference/api.md#withdraw-mitigation) with a reason.

### Handle awaiting_corroboration in detector clients

If your client matches `accepted`, handle `awaiting_corroboration` separately.
The controller recorded the event but created or extended no mitigation.
Read `reason` for the unmet thresholds. Check each batch or adapter result:
the HTTP codes and ingestion counts have not changed. Do not retry
`awaiting_corroboration`. Without a stable event ID, a repeat adds another
observation and can change the group's score.

Handle `paused` the same way: an automation pause held the ban back, prefixd
recorded it and created no rule. Do not resend it. After the pause its event ID
stays used up, so a resend is a duplicate. See
[automation pauses](#schema-029-is-one-way).

Keep the shipped `min_sources: 1` and `confidence_threshold: 0.5` for one
trusted detector. It can qualify alone with a score of at least 0.5 on its
first event. Lowering the minimum to zero would also let an omitted, null or
explicit zero score qualify alone. The bundled FastNetMon script sends 0.9
and already logs the [response](../reference/api.md#ingest-attack-event)
as `NO_MITIGATION` when no mitigation ID comes back.

## Open attacks and migration 035

prefixd can now keep an attack open until its detector ends it, show the open
attacks without a rule and alert on them. With a qualifying live detector
FlowSpec rule, an open attack renews it at half TTL up to the action age or rule
lifetime cap; other rules keep their TTL. An unban that closes a stored attack
also stops an unfinished ban from creating a rule on retry, even if the
detector sent a different ID for the unban or none. `GET /v1/events/{id}` and
`prefixdctl events show` show each live rule's automatic stop and any reason
renewal is blocked. `attack.ending` is due when at most 15 minutes remain to the
rule's automatic stop and at least half of the interval from its start has
passed (`created_at`, or `updated_at` when renewal is blocked). A complete pass
queues up to eight endings, earliest first. When the rule can still be extended,
the warning names the live enforced FlowSpec rule and says to extend it by ID;
the attack age does not cap an operator extension. A rule at
`guardrails.max_lifetime_seconds`, a blackhole or a dry-run simulation cannot be
extended, so its warning says what can be done after the rule stops. A final
automatic renewal can be shorter than `timers.min_ttl_seconds` when the stop is
closer; the minimum applies to the playbook TTL, new rules and operator
extensions. `attack.unprotected` is independent of `attack.ending` and alert
subscriptions: it reports an attack with no live rule, a partly refused attack
and an `unknown` attack once for that state, whether or not it has a live rule
or an ending warning was sent. The event detail's two fields are additive for
API clients; list responses are unchanged.

**Migration.** Migration 035 adds two nullable columns and one partial index to
`events`, and the table `attack_ends`. It rewrites no rows, but it reads the table once to build the index
and blocks all other reads and writes of `events` meanwhile. With one million
events (558 MB) in memory on PostgreSQL 16 that took 0.2 seconds; from a slow
disk, allow for reading the whole table. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

**Cleanup.** If a job runs the
[retention SQL](troubleshooting.md#database-growth), add its new last
statement, which removes the ends of deleted events.

**Turn it on.** An upgrade leaves it off. `prefixd --check` prints one
`open attacks:` line per source and names `fastnetmon` and `alertmanager` when
they have no key.

1. For Alertmanager, set `send_resolved: true` on the prefixd receiver. prefixd
   cannot see that setting.
2. Add `reports_end: true` to the source in `correlation.yaml`, only for a
   source that sends an unban or a resolve. See
   [open attacks](../reference/configuration.md#open-attacks) for the refused
   sources.
3. Run `prefixd --check`, then reload.
4. Add `attack.unprotected` and `attack.ending` to each explicit alert `events`
   list that should receive them. Destinations without a list receive them
   automatically.

Only bans received after that open an attack. To turn it off, remove the key and
reload; the open attacks of that source end at once.

**Before downgrading**, remove `attack.unprotected` and `attack.ending` from both
levels of the alerting configuration and from saved `muted_events`. Review any
list that would become empty: it can widen delivery. Older versions ignore
`reports_end` and `timers.open_attack_max_age_seconds` with a warning, and do
not return the event detail fields.

## Observed direction and migration 036

Migration 036 adds a nullable `direction` column to `observed_rules` under
a brief exclusive table lock. It rewrites no rows. Older observations still
use the stored event, if present, to match outgoing unbans. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

## Stored unban decisions and migration 037

Migration 037 adds two nullable columns to `events`, `unban_kept_ids` and
`unban_deferred_operation_ids`, under a brief exclusive table lock. It reads and
rewrites no rows: with one million events on PostgreSQL 16 the lock was held for
under 20 milliseconds. Unbans stored before it keep both columns empty, and a
resend of one is answered as before.

Once any source has [`reports_end`](../reference/configuration.md#open-attacks) on,
which the `correlation.yaml` of a new install sets, a script or detector can see
this from an unban on every ingest route:

- The status `rule_kept`, also as an event outcome, and the field
  `kept_mitigation_ids`. Another open attack still needs the rule, or the report
  that changed it last has no stored end. The unban is done, so do not retry it. An older dashboard shows the outcome as not recorded.
- `withdrawn` for a rule that a later report from the same source extended, once
  all attacks on it have ended. Before, a resolved alert that was not the last one
  answered `no_active_mitigation` and left the rule to its TTL. The same holds for
  an unban with the ID of the ban but another vector or direction.
- The same answer for every resend that is still admitted. Before, a resend of an `unban_deferred` changed
  to `withdrawn` once the hold was over or a ban had reclaimed the rule, and could
  answer `409` for a target that is active without a saved withdrawal.

With the setting off everywhere, these answers do not change. In both cases an
unban now decides on the rules as they are after it has their locks: one that
another request changed meanwhile no longer answers `409`, and a rule that was
added meanwhile is decided too.

The migration is one-way, like the others in this release. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

## Detector incidents and migration 038

Migration 038 lets an [operational incident](alerting.md#when-a-detector-goes-silent)
have the causes `detector_silent` and `detector_traffic_stale`. It replaces one
check constraint on `operations_incidents` and changes no row; open incidents
keep their ID. PostgreSQL reads the table once under a brief exclusive lock. It
is a small table: resolved incidents are removed after 30 days.

Only a source with `heartbeat_interval_seconds` can cause such an incident, so
an upgrade without that setting changes nothing. With it, a missed heartbeat now
sends `operations.degraded` to each destination with `operations: true`, also
during an automation pause. After the heartbeat returns, the incident stays open
for at least 60 more seconds. Scripts that read `causes` from health detail, the
WebSocket feed or a webhook must accept the two new values. While a watch waits
for its first heartbeat, `operations` in health detail is `unknown` with the new
reason `detector_waiting`. Upgrade the dashboard with the controller.

The migration is one-way, like the others in this release: older binaries refuse
schema 38, and their constraint would refuse the new causes. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

### Observed rules and migration 034

Migration 034 creates the empty `observed_rules` table and its indexes. It
changes and locks no existing table. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

The table stays empty until a playbook observes. Then prefixd
[keeps up to 200,000 rows and 30 days](../reference/configuration.md#observe-a-playbook-before-enforcing-it)
for each POP, which takes up to about 400 MB.

Check the server or pooler limit against the [combined connection budget](../reference/configuration.md#postgresql-connection-budget)
before upgrading. Observations and audit searches use separate pools.

## Rule reports and migration 039

Migration 039 adds a partial GIN index on `events (outcome_mitigation_ids)`
for bans that list at least one rule. It rewrites no rows, but it reads
`events` once to build the index. New reports and outcomes wait for the whole
build, and reads go on; the wait limit for the lock does not limit the build. With
one million bans on the test machine (PostgreSQL 16 and 18), the build took
about 3 to 11 seconds and the index used 45 to 69 MB. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

The migration is one-way, like the others in this release.

## PostgreSQL migrations 029 to 039

All migrations from 029 through 039 run automatically when the new controller
starts. They are one-way and move the database to schema 39; older binaries
refuse schema 39. Freeze detector inputs and retries, stop every controller
that shares the database, including standbys, take and verify a final backup,
and upgrade all controllers together. If a migration fails or must be undone,
go back only by restoring that backup with the
[database downgrade procedure](#database-schema-version-and-downgrade); a
restore can revive withdrawn rules and lose pauses, consumed event IDs and
revoked tokens.

Migrations 030 (`events`), 032 (`mitigations`), 033 (`signal_groups`), 035 and
037 (`events` again) take an `ACCESS EXCLUSIVE` lock on existing tables, which
blocks reads and writes. It is brief except in 035, which holds it while it
reads `events` once to build a partial index. Migration 039 (`events` again)
takes a `SHARE` lock: reads go on, and writes wait for the whole index build.
Migration 036 (`observed_rules`) and migration 038
(`operations_incidents`) take a brief `ACCESS EXCLUSIVE` lock on tables created
empty in the same start, so 036 and 038 have no older session to wait for.
Migration 029 adds tables and reads `speaker_pop_bindings` without locking
`events` or `mitigations`; 031 and 034 create new tables. Each migration waits
at most 2 seconds per lock attempt and retries up to five times with jittered
exponential backoff, giving up after about 17.5 seconds per migration. That
limits only the wait for the lock, not the index builds of 035 and 039. Allow up
to about 105 seconds across the six locking migrations against pre-existing
tables, before DDL execution or the separate wait for the migration advisory
lock. See
[Check the running schema version](#check-the-running-schema-version).

## Alerting API secret merge (`saved_index`)

`GET /v1/config/alerting` now includes a 0-based `saved_index` field on every
returned destination, and `PUT /v1/config/alerting` resolves redacted `"***"`
secrets and kept `*_env` bindings solely from `saved_index` (matching the
current `revision`) instead of guessing by channel, region, URL or uniqueness.

- **Clients that read, edit and write back the `GET` response keep working.**
  Upgrade the dashboard together with the controller so edits send
  `saved_index` back and flag cards whose saved position changed under an open
  draft.
- **Update hand-built `PUT /v1/config/alerting` scripts.** Any script that
  constructs a `PUT` body by hand with `"***"` secrets or kept `*_env` keys
  without `saved_index` now receives `400 validation_failed` naming the
  destination. Include `saved_index` from `GET /v1/config/alerting` or supply
  literal secrets.
- **Keep `saved_index` out of configuration files.** `saved_index` is an
  API-only field; it is never written to `alerting.yaml` and is refused by
  startup, `prefixd --check` and reload if added to `alerting.yaml` or inline
  `alerting` in `prefixd.yaml`.

## Rate limit burst minimum

`http.rate_limit.burst` must now be at least `1`. Previously `burst: 0` passed
startup and `prefixd --check`, leaving every rate-limited route returning `429`
indefinitely while liveness and readiness probes stayed healthy. Any
`prefixd.yaml` that sets `http.rate_limit.burst: 0` now fails startup and
`prefixd --check` with an error naming `http.rate_limit.burst`; raise `burst`
to at least `1` (default `500`) before upgrading.

## Reconciliation interval minimum

`timers.reconciliation_interval_seconds` must now be at least `1`. Previously
`0` passed startup and `prefixd --check` and then panicked the reconciliation
loop, leaving the server accepting bans without expiring or repairing rules.
Any `prefixd.yaml` that sets `timers.reconciliation_interval_seconds: 0` now
fails startup, reload and `prefixd --check` with an error naming
`timers.reconciliation_interval_seconds`; raise it to at least `1` (default
`30`) before upgrading.

## Password length in `prefixdctl`

`prefixdctl operators create` now refuses a password shorter than 8 or longer
than 256 bytes, as the API does. A script that creates accounts with a shorter
one exits with code 1. Existing accounts keep signing in.

## ICMP rules and destination ports

An `icmp_flood` ban that reported destination ports created a rule with ICMP and
a port, which matches no packet. Policy now ignores those ports, so the next ban
gets a rule for all ICMP to the victim. Check before upgrading:

- **Playbooks.** An `icmp_flood` playbook with `require_top_ports: true` is no
  longer selected. Remove that line to act on ICMP floods.
- **Scripts.** `POST /v1/mitigations`, `POST /v1/vpn/mitigations` and their
  previews refuse `icmp` or `icmpv6` with `dst_ports` with `400`. So do
  `/v1/diversions`, `/v1/vpn/diversions` and their previews for every protocol
  number other than 6 and 17. Stored diversions stay readable and are still
  withdrawn.
- **Live rules.** An existing ICMP rule with ports is no longer extended or
  renewed. It ends at its deadline or with its unban. A detector that reports an
  attack only once doesn't replace it: create a manual rule for an ICMP attack
  that is still running.
- **Quotas.** The old rule and its replacement each use a quota slot until the
  old one ends. If a quota is full, the replacement is refused with
  `quota_exceeded`: withdraw the old rule by hand, and the next ban creates it.

## Live discards of all traffic

A detector ban no longer extends an operator's discard of all traffic to a host.
Only a stored policy decision shows that a playbook created such a rule, and
0.30.0 and earlier stored none. If an `unknown` playbook with a `discard` step
created a rule on 0.30.0 and the rule is still live, it counts as an operator's:
bans without ports are refused with `destination_ports_required`, and the rule
ends at its TTL. The next ban after that creates a new rule, which later bans
extend. If the attack is still running, [extend the old
rule](extending-mitigations.md) by hand.

## PostgreSQL 16 to 18

**Before.** Use the same release, project, POP, mode, speaker and password
throughout. This is for the shipped single database and an unused
`postgres18-data`. A Compose `user:` override needs a bind-mounted storage
folder owned by that user; the shipped named volumes are created for root.
Rehearse first. Allow room for both clusters and a private backup off the
volume. Freeze inputs and retries, record installed rules and pending
withdrawals, and stop all other controllers, including standbys. Leave the
speaker running. **Do not move during an attack.** Expect routers to lose
leased rules until the controller is back: rustbgpd withdraws them within
the remaining lease (60 seconds by default). Only still-eligible rules can
return. In one small rehearsal, stopping the controller through seeing it
healthy again took 87 seconds, even with the `.env` edit automated. That is
an example, not a maintenance window. Unleased rules, including GoBGP's, can
outlive their TTL.

**Move.** Run in Bash from the checkout. Stop on any error. For GoBGP set
`controller=prefixd-gobgp` instead. Keep this shell open.

```bash
controller=prefixd-rustbgpd
extras() {
  docker compose exec -T postgres psql -XqAt -v ON_ERROR_STOP=1 -U prefixd <<'SQL' || return 1
SELECT line FROM (
  SELECT 'database ' || datname AS line
  FROM pg_database
  WHERE datname NOT IN ('prefixd', 'postgres', 'template0', 'template1')
  UNION ALL
  SELECT 'role ' || rolname
  FROM pg_roles
  WHERE rolname <> 'prefixd' AND rolname NOT LIKE 'pg\_%' ESCAPE '\'
  UNION ALL
  SELECT 'ALTER SYSTEM ' || trim(line)
  FROM regexp_split_to_table(
         coalesce(pg_read_file('postgresql.auto.conf', 0, 100000, true), ''), E'\n') AS line
  WHERE trim(line) <> '' AND trim(line) NOT LIKE '#%'
  UNION ALL
  SELECT concat_ws(' ', 'setting',
         CASE WHEN s.setdatabase = 0 THEN NULL ELSE 'database ' || d.datname END,
         CASE WHEN s.setrole = 0 THEN NULL ELSE 'role ' || r.rolname END,
         '=', cfg)
  FROM pg_db_role_setting s
  LEFT JOIN pg_database d ON d.oid = s.setdatabase
  LEFT JOIN pg_roles r ON r.oid = s.setrole
  CROSS JOIN LATERAL unnest(s.setconfig) AS cfg
  WHERE s.setdatabase <> 0 OR s.setrole <> 0
  UNION ALL
  SELECT 'extension ' || extname
  FROM pg_extension
  WHERE extname <> 'plpgsql'
  UNION ALL
  SELECT 'schema ' || nspname
  FROM pg_namespace
  WHERE nspname NOT IN ('public', 'tower_sessions', 'pg_catalog', 'information_schema', 'pg_toast')
    AND nspname NOT LIKE 'pg\_%' ESCAPE '\'
  UNION ALL
  SELECT 'tablespace ' || spcname
  FROM pg_tablespace
  WHERE spcname NOT IN ('pg_default', 'pg_global')
  UNION ALL
  SELECT 'replication slot ' || slot_name
  FROM pg_replication_slots
  UNION ALL
  SELECT 'database comment ' || datname || ': ' || shobj_description(oid, 'pg_database')
  FROM pg_database
  WHERE datname = 'prefixd'
    AND shobj_description(oid, 'pg_database') IS NOT NULL
  UNION ALL
  SELECT 'database owner ' || datname || ' = ' || pg_get_userbyid(datdba)
  FROM pg_database
  WHERE datname = 'prefixd'
    AND datdba <> (SELECT oid FROM pg_roles WHERE rolname = 'prefixd')
  UNION ALL
  SELECT 'database privilege ' || datname || ' = ' || datacl::text
  FROM pg_database
  WHERE datname IN ('prefixd', 'postgres') AND datacl IS NOT NULL
) found
ORDER BY line;
SQL
  dump=$(docker compose exec -T postgres pg_dump -U prefixd --schema-only postgres) ||
    return 1
  printf '%s\n' "$dump" |
    awk '!/^(--|\\restrict|\\unrestrict|SET |SELECT pg_catalog\.set_config\()/ && NF {
           print "database postgres: " $0
         }'
  docker compose exec -T postgres psql -XqAt -v ON_ERROR_STOP=1 -U prefixd -d postgres <<'SQL'
SELECT 'database postgres: large object ' || oid
FROM pg_largeobject_metadata
ORDER BY oid;
SQL
}
rows() {
  docker compose exec -T postgres psql -XqAt -v ON_ERROR_STOP=1 -U prefixd <<'SQL'
SELECT max(version) FROM schema_migrations;
SELECT concat_ws('|', 'locale', pg_encoding_to_char(encoding), datcollate, datctype,
                 datlocprovider)
FROM pg_database
WHERE datname = 'prefixd';
SELECT format('SELECT %L, md5(row_to_json(t)::text) COLLATE "C" FROM %I.%I t ORDER BY 2',
              schemaname || '.' || tablename, schemaname, tablename)
FROM pg_tables
WHERE schemaname IN ('public', 'tower_sessions')
ORDER BY schemaname, tablename COLLATE "C" \gexec
SQL
}
backup=$(mktemp -d "$HOME/prefixd-pg16.XXXXXXXX") &&
echo "$backup" &&
extras > "$backup/extras" &&
if test -s "$backup/extras" && test -z "${PREFIXD_CARRY_EXTRAS:-}"; then
  echo "This PostgreSQL cluster has more than the prefixd database:" >&2
  sed 's/^/  /' "$backup/extras" >&2
  echo "The move stopped before the dump; read PostgreSQL 16 to 18 before restarting." >&2
  false
fi &&
: > "$backup/pre-restore.sql" &&
docker compose stop "$controller" &&
rows > "$backup/before" &&
docker compose exec -T postgres pg_dump -Fc -U prefixd prefixd > "$backup/final.dump" &&
test -s "$backup/final.dump" &&
docker compose stop postgres
```

**If the list is not empty.** Staying on 16 is fine. Roles, role or database
settings and `ALTER SYSTEM` settings carry over by writing their SQL into
`$backup/pre-restore.sql` before the restore block; the restore runs that file
before `pg_restore`, so a listed role exists before grants and ownership. For
example (documentation values; use the role's real attributes and password):

```sql
CREATE ROLE app_reader LOGIN PASSWORD 'example-password';
ALTER ROLE app_reader SET statement_timeout = '30s';
ALTER DATABASE prefixd SET work_mem = '32MB';
ALTER SYSTEM SET maintenance_work_mem = '1GB';
```

Other databases, schemas besides `public` and `tower_sessions`, and extensions
are not carried automatically: move other databases by hand, verify a listed
schema's data after the restore, and confirm an extension exists in the 18
image, or stay on 16. Lines naming the `postgres` database report what an
operator put there; that database is not carried. Move those objects by hand
or stay on 16. Tablespaces, replication slots, database-level owner, privilege
and comment differences, and edits in `postgresql.conf`, `pg_hba.conf` or
`conf.d` inside the old volume are not carried either; apply them in the 18
cluster or stay on 16. The `rows()` comparison records the `prefixd` database
encoding, collation, ctype and locale provider, so a different destination
locale fails `cmp`; recreate the cluster with the matching locale or stay on
16. After handling every listed line, export
`PREFIXD_CARRY_EXTRAS=1` and run the Move block again; it creates a fresh
backup directory, so write `$backup/pre-restore.sql` in that directory before
the restore block.

Set `PREFIXD_POSTGRES_MAJOR=18` in `.env` (one line, not exported). The
one-off restore has no TCP listener. It marks the new volume complete only
after the transaction succeeds and the temporary server stops. The restore
block runs `chmod 644` on `pre-restore.sql` so a container with `user:` can
read it; the folder stays private, though the file can hold a password.

```bash
chmod 644 "$backup/pre-restore.sql" &&
docker compose run --rm --no-deps -T \
  -v "$backup/pre-restore.sql:/tmp/prefixd-pre-restore.sql:ro" \
  -e PREFIXD_PG_RESTORE=1 postgres < "$backup/final.dump" &&
docker compose up -d --wait postgres &&
rows > "$backup/after" &&
cmp "$backup/before" "$backup/after"
```

**If restore failed**, keep 18 selected and all controllers stopped. Wait
for the one-off container to exit. Set the failed copy aside without deleting
it, fix the cause, then repeat the restore block above with the same dump.
Do not retry an old dump if a controller has run since the backup. An old 18
copy from a previous move after Go back is also still present; the first
restore refuses with `Restore requires a source and an unused destination`.
Run this block to set it aside, then repeat the restore block with the fresh
dump.

```bash
docker compose stop postgres &&
docker compose run --rm --no-deps -T --entrypoint sh postgres -ec '
  cd /var/lib/postgresql
  test -f .restoring && test ! -e .restored || exit 1
  if test -d 18; then
    saved=$(mktemp -d failed.XXXXXXXX)
    mv 18 "$saved/"
    echo "Saved failed copy in $saved"
  fi'
```

**Check.** Require a silent `cmp` (schema version, the `prefixd` database
encoding, collation, ctype and locale provider, and per-table row hashes).
A restart [re-adds unchanged leased rules](#lease-re-adds-and-repairs);
that is not a repair. A pending withdrawal must never be re-announced.
**Starting any controller on 18 ends the way back**, even with inputs frozen:
reconciliation alone can change state. Start one controller. Check readiness,
tokens, lease renewal, pending cleanup and receiving routers against the
[preflight](#controller-restart) before resuming inputs.

```bash
docker compose start "$controller"
```

**Go back instead.** Only before starting a controller on 18, stop any
restore process. With 18 still selected, invalidate the restored copy so it
cannot later replace newer intent. This leaves both volumes in place.

```bash
docker compose stop postgres &&
docker compose run --rm --no-deps -T --entrypoint sh postgres -ec '
  cd /var/lib/postgresql
  if test -f .restored; then mv .restored .restoring; fi'
```

Set `PREFIXD_POSTGRES_MAJOR=16` in `.env`, then:

```bash
docker compose up -d --wait postgres &&
rows > "$backup/back" &&
cmp "$backup/before" "$backup/back" &&
docker compose start "$controller"
```

Repeat the same operational checks. Keep the rejected 18 copy isolated.
Never use `down -v`.
After a controller starts on 18, recover on 18: the 16 copy can now resurrect
withdrawn rules or lose pending deletions.

## Docker Compose Upgrade

These steps are for an upgrade from 0.30.0. From 0.31.0 follow
[v0.31.0 → 0.31.1](#v0310--0311); rustbgpd and PostgreSQL stay as they are. From
0.31.1 follow [v0.31.1 → 0.32.0](#v0311--0320); it applies migrations 040 to
046, replaces the dashboard and moves rustbgpd to 0.90.3. From 0.32.0 follow
[v0.32.0 → 0.33.0](#v0320--0330); it applies migration 047 and moves
rustbgpd to 0.90.4.

**From 0.30.0, replace the controller and dashboard separately.** A plain
`docker compose up -d` also replaces PostgreSQL and the speaker because
[container logging changed](#compose-container-log-limits). That drops BGP
sessions. Leave the [full restart](#full-profile-maintenance) for a quiet window.

These steps assume the shipped rustbgpd profile, one active controller,
local HTTP, the bootstrap operator token and named volumes. Keep the speaker
your release pins running (rustbgpd 0.88.0 for 0.30.0, 0.90.0 for 0.31.1) and
[move it to 0.90.3](#move-rustbgpd-to-0903) afterward. Keep
the same Compose project, POP, mode, speaker target, `.env`, mounts and overrides. Save the old image references and back up the
configuration **including the named volume**. Never use `down -v` to upgrade.
For [GoBGP or a legacy Compose stack](#other-compose-profiles), read the
exceptions first. For [bare metal](#bare-metal-upgrade), use the service manager.

### Stage the images

Read the [changes since 0.30.0](#changes-in-0310) first. Use Bash in the deployment
directory. Run one block at a time in the same shell. **Stop on any error.**
Keep the old controller running through preflight. For a release,
[verify the upgrade](#verify-before-upgrading) and
[verify the signed release](#verify-a-signed-release) against the installed
Compose files before staging replacements: `update verify` compares the
running containers with the rendered Compose files, so staged PostgreSQL
mounts would appear as drift. Set `manifest` to the verified target manifest
you kept. Select both images by digest. Compose defaults to the release pinned
in the checkout, which could still be 0.30.0.

```bash
export PREFIXD_IMAGE PREFIXD_DASHBOARD_IMAGE
PREFIXD_IMAGE=$(jq -er '.images.controller | .repository + "@" + .index_digest' "$manifest") &&
PREFIXD_DASHBOARD_IMAGE=$(jq -er '.images.dashboard | .repository + "@" + .index_digest' "$manifest") &&
docker pull "$PREFIXD_IMAGE" &&
docker pull "$PREFIXD_DASHBOARD_IMAGE"
```

For a **source rehearsal instead**, set `source_dir` to the target checkout
and choose unused local tags:

```bash
export PREFIXD_IMAGE=prefixd:upgrade PREFIXD_DASHBOARD_IMAGE=prefixd-dashboard:upgrade
docker build -t "$PREFIXD_IMAGE" "$source_dir" &&
docker build -t "$PREFIXD_DASHBOARD_IMAGE" "$source_dir/frontend"
```

Then stage `docker-compose.yml`, `docker-compose.postgres.yml`,
`scripts/postgres-guard.sh` and `grafana/prometheus-alerts.yml` together in
the deployment directory without replacing your configuration. The changed
service recreates the database
container once on the next full `up`. With no `PREFIXD_POSTGRES_MAJOR` it keeps
16 and the same data. [Moving to 18](#postgresql-16-to-18) is a separate
maintenance window, not part of the controller upgrade.

Keep these image settings for subsequent commands, including future restarts.
`PREFIXD_IMAGE` also selects the initializer. Run the **new** binary against
the mounted files, not `exec` in the running container:

```bash
dc() { docker compose --profile rustbgpd "$@"; }
ctl() {
  dc exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
    prefixdctl "$@" < .prefixd/cli.token
}
dc run --rm --no-deps -T prefixd-rustbgpd --check --config /etc/prefixd
```

Require `configuration OK`. Correct errors and review warnings before
continuing. The shipped `icmp_flood_discard` warns that it has no size
floor. This check skips the live speaker and database.

### Controller restart

Check `shutdown.drain_timeout_seconds`. The shipped Compose files now set
5 seconds; the default without the key stays 30. **A controller drains for the
time it loaded at its start.** Editing the file does not shorten this stop of
0.30.0, only later stops of the new controller. During the drain, new reports
get `503`. For a single controller without a load balancer, set 5 in the
existing file too. With a load balancer, allow time to notice the change in
`/v1/ready` and reroute traffic. Check the service manager's stop timeout against the [shutdown budget](../reference/configuration.md#shutdown).

Stop detector delivery and queued retries outside prefixd, freeze operator
writes and let pending withdrawals finish. Record the rules on each receiving
router. For example, on a rustbgpd receiver, run
`rbgp flowspec received 192.0.2.2 --family ipv4_flowspec` with your
speaker address, management socket and each applicable family. Record the
controller view too. Set `api` to your trusted local origin if not using
`http://localhost`. Keep the token on stdin:

```bash
rules() {
  dc exec -T postgres psql -X -U prefixd -d prefixd -v ON_ERROR_STOP=1 \
    -c 'SELECT count(*) AS rows FROM mitigations' \
    -c "SELECT mitigation_id, victim_ip, expires_at, expires_at - now() AS time_left
        FROM mitigations WHERE status IN ('active','escalated') ORDER BY expires_at"
}
lease() {
  printf 'Authorization: Bearer %s\n' "$(<.prefixd/cli.token)" |
    curl -fsS -H @- "${api:-http://localhost}/v1/health/detail" |
    jq -e '.speaker.lease'
}
ctl status && ctl speaker list-routes && rules && lease
```

Expect healthy, enforced, connected, the intended sessions Established and,
for live leased rules, a live lease with no overdue renewal. Compare matches,
actions and owners, not just counts. The local list covers FlowSpec only.
Check blackholes and diversions separately if used.

**Will the rules last?** Time a rehearsal on a comparable database. Allow
for shutdown (30 seconds of drain, plus up to 30 seconds for a request still in
progress; open dashboards and idle connections do not extend it),
backup, verification, migration lock waits, startup and successful renewal.
Add a margin. Fit that total inside **both** the shortest rule lifetime and
the remaining lease. `remaining_seconds` is an estimate, not a guarantee;
0.30.0 can overestimate after adoption. Confirm a recent successful renewal,
not just a live session. The default 60-second lease renews about every 20
seconds, so only about 40 seconds may remain when you begin.

[Migration lock waits](#postgresql-migrations-029-to-039) alone can
outlast that lease. On the upgrade from 0.30.0, migrations 030, 032, 033, 035
and 037 need `ACCESS EXCLUSIVE` on `events`, `mitigations`, `signal_groups`,
`events` and `events`, respectively, and 039 needs `SHARE` on `events`;
migrations 036 and 038 lock tables created empty in the same start, so they wait
for no older session. With
one contested lock per migration and success late on each fifth attempt, waits
and backoff together can approach 105 seconds, before DDL execution or the
separate wait for the migration advisory lock. Migration 039 also holds its lock
while it builds its index, which took about 3 to 11 seconds with one million
bans on the test machine. For a larger database, time it on a copy.

If time is short or unknown, postpone and resume inputs on the old stack.
If the lease lapses, rustbgpd removes
the rules until prefixd restores still-eligible intent. A rule past its TTL
may not return. Conversely, an unleased rule can outlive its TTL while
controller cleanup is stopped.

Stop **every** controller sharing the database, standby included. Repeat the
stop on each host before taking one final backup. No rolling upgrade.
Use private storage with room for the dump and a test restore. This example
checks the dump in a fresh database on the same PostgreSQL server:

```bash
dc stop prefixd-rustbgpd
```

```bash
umask 077
backup=$(mktemp -d "$HOME/prefixd-backup.XXXXXXXX") &&
echo "$backup" &&
probe="verify_${backup##*.}" &&
dc exec -T postgres pg_dump -U prefixd prefixd > "$backup/final.sql" &&
test -s "$backup/final.sql" &&
dc exec -T postgres createdb -U prefixd "$probe" &&
dc exec -T postgres psql -Xq -v ON_ERROR_STOP=1 -U prefixd -d "$probe" \
  < "$backup/final.sql" &&
dc exec -T postgres psql -X -U prefixd -d "$probe" \
  -c 'SELECT max(version) AS schema, (SELECT count(*) FROM mitigations) AS rows FROM schema_migrations' &&
dc exec -T postgres dropdb -U prefixd "$probe"
```

Expect schema **28** from 0.30.0 or **39** from 0.31.0 or 0.31.1, and the
original row count (including history). Keep the
dump off the database volume. If verification fails, do not migrate. While
the database is still unchanged, restart the original container with
`dc start prefixd-rustbgpd` and check coverage before retrying.

Start the new controller alone. It applies migrations before serving requests.

```bash
dc up -d --no-deps --no-build --wait --wait-timeout 90 prefixd-rustbgpd &&
ctl migrations && ctl status && ctl speaker list-routes && rules && lease
```

```bash
dc exec -T prefixd-rustbgpd bash -c '
  exec 3<>/dev/tcp/127.0.0.1/8080 &&
  printf "GET /metrics HTTP/1.0\r\n\r\n" >&3 &&
  cat <&3' | grep -E '^prefixd_(reconciliation_(runs|repairs)|lease_readds)_total'
```

From 0.30.0, expect migrations 029–039 once; from 0.31.0, expect no new
migration. In both cases expect schema **39/39**, healthy status, no pending
withdrawals and the same eligible IDs, expiry times, rules and lease generation.
While no router peer is Established, active rules make health `degraded`: on
rustbgpd with `flowspec_export_unexported` or `blackhole_export_unexported`, and
with `router_session_down` if a peer is configured. With Established peers it should
become healthy; otherwise follow its `reasons`.
Wait for a successful pass. Expect zero failed passes and zero repairs.
[Lease re-adds](#lease-re-adds-and-repairs) of unchanged rules are normal.
Check session uptime, withdrawals and the same rules at each receiver again.
Neither local acceptance nor a received route proves enforcement.

For an upgrade from 0.31.1, follow the [v0.31.1 → 0.32.0 path](#v0311--0320):
it applies migrations 040 to 046 once, ends at schema 46/46 and uses the same
checks.

If anything differs, keep inputs off. Check `dc logs prefixd-rustbgpd`,
[ownership and pending work](#pending-withdrawals-and-rollback) and the
receiver before proceeding. When you came from 0.30.0 or 0.31.1: a failed start
may already have migrated the database. **After migration, roll back only by
restoring the final backup to a fresh database.** The old binary refuses schema
39 (from 0.30.0) or 46 (from 0.31.1). A restore can
reactivate rules withdrawn after the dump and lose newer pauses and token
revocations. [Isolate detectors and reconcile against the speaker before
reconnecting](#schema-029-is-one-way).

For a 0.31.1 → 0.32.0 backup, use the restore commands and lost-state list in the
[v0.31.1 → 0.32.0 path](#v0311--0320); this block is for 0.30.0. To restore a
0.30.0 backup with Compose, keep the order in
[Schema 029 is one-way](#schema-029-is-one-way). After its steps 1 and 2, restore
the dump into a fresh database on the running server. Include any override files
the deployment uses before `docker-compose.restore.yml` in `COMPOSE_FILE`
(omit `docker-compose.override.yml` when the deployment has none). For GoBGP,
use `prefixd-gobgp` instead of `prefixd-rustbgpd` in the override and
commands.

```bash
dc exec -T postgres createdb -U prefixd prefixd_restored &&
dc exec -T postgres psql -Xq -v ON_ERROR_STOP=1 -U prefixd -d prefixd_restored \
  < "$backup/final.sql" &&
dc exec -T postgres psql -X -U prefixd -d prefixd_restored \
  -c 'SELECT max(version) AS schema FROM schema_migrations'
```

Expect schema **28**; drop `prefixd_restored` and restore again if it differs.
Write the older images and the restored connection string into
`docker-compose.restore.yml`:

```yaml
services:
  prefixd-rustbgpd:
    image: ghcr.io/lance0/prefixd:0.30.0
    environment:
      DATABASE_URL: postgres://prefixd:${POSTGRES_PASSWORD}@postgres:5432/prefixd_restored
  dashboard:
    image: ghcr.io/lance0/prefixd-dashboard:0.30.0
```

Stop every controller on the migrated database, on each host:

```bash
dc stop prefixd-rustbgpd
```

Put the configuration from step 4 back in **both** places:

- `configs/prefixd.yaml` in the checkout (GoBGP: `configs/prefixd-gobgp.yaml`),
  which is mounted over the volume.
- `playbooks.yaml`, `inventory.yaml`, `correlation.yaml` and `alerting.yaml` in
  the `prefixd-config` volume, owned by UID and GID 999. Remove a
  `correlation.yaml` or `alerting.yaml` that the saved copy does not have:
  0.30.0 would use it instead of the settings in `prefixd.yaml`. With
  `docker-compose.inventory.yml`, `inventory.yaml` is in the checkout instead.

Then start the older controller and dashboard at once, without touching the
migrated database or the speaker:

```bash
export COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml:docker-compose.restore.yml
dc up -d --no-deps --no-build --wait --wait-timeout 90 prefixd-rustbgpd &&
dc up -d --no-deps --no-build dashboard
```

If the start fails, read `dc logs prefixd-rustbgpd`. The shipped restart policy
repeats a failed start with growing delays. For a rule that the ledger `neither
desires nor is withdrawing`, run `dc stop prefixd-rustbgpd`, wait for the line of
step 6 in `dc logs -f rustbgpd`, then start again at once.

Verify readiness, schema 28, tokens, login, alert configuration, dashboard and
the active rule IDs, deadlines and speaker routes against the saved database
before reconnecting detectors. Before the next upgrade attempt, decide which
database to keep and remove `docker-compose.restore.yml` from `COMPOSE_FILE`.

### Update the clients

After controller verification, install the matching standalone `prefixdctl`
and replace the dashboard. The new CLI needs `read_at` for `speaker list-routes`;
the old one can mistake a pending withdrawal for completion.

```bash
dc up -d --no-deps --no-build dashboard
```

Reload open tabs, sign in and check the active rules. An old tab cannot save
configuration. Finish the [detector client updates](#update-the-api-clients),
then resume inputs. If you have standbys, start only upgraded ones and check
for `standby` without `--wait`.

### Full profile maintenance

If you have not applied the 0.31.0 Compose file in full, **the next plain
`up` still recreates the speaker and database** when you
adopt the new Compose logging settings, even after a successful staged
upgrade. It also [moves the speaker to rustbgpd 0.90.3](#move-rustbgpd-to-0903);
read that section first. Schedule it when no attack is running. BGP sessions
drop and the shipped peers lose the rules until sessions return and the speaker advertises
them again. Reconnect backoff can outlast container readiness. Save logs
and [check your logging driver](#compose-container-log-limits) first.

```bash
dc up -d --no-build
```

Repeat the controller and receiver checks above before resuming traffic.
Expect repairs if the speaker lost local rules.

### Other Compose profiles

For GoBGP use profile `gobgp`, service `prefixd-gobgp` and
`configs/prefixd-gobgp.yaml` instead. Skip the lease check. The first start of
the new controller also needs the new [GoBGP network service](#gobgp-network-service):
run the `--check` step before you stage `docker-compose.yml`, leave out
`--no-deps` when you start the controller, and expect GoBGP to be recreated and
one repair for each active rule instead of zero.
Do not enable both profiles. Older deployments with the `prefixd` service and
`./configs` bind mount need the [v0.19.1 procedure](#compose-keep-your-file-and-pin-the-image);
named volumes do not import their configuration.

## Dashboard

Check quiet hours in each browser. Saved hours keep the same numbers but
follow the display time zone, including daylight saving changes. Select UTC
to keep the old schedule. This affects [dashboard notifications](../reference/api.md#notification-preferences),
not delivery to alert destinations.

Upgrade the dashboard with the controller; an older dashboard cannot save
playbooks, alerting or correlation after
[configuration revisions](#update-configuration-writers), and an older tab
sends no revision. A new dashboard against an older controller turns
**Save** off. Reload every open tab after the upgrade.

The rebuilt pages use **Overview**, **Rules**, **Attacks**, **History**,
**Playbooks** and **Settings** (including **Settings → Access**, **Settings →
System** and **Settings → Alerts**). Old links keep working. The dashboard
shows the new outcomes, policy decisions, evidence and open attacks; an older
dashboard shows an unknown outcome as "Outcome not recorded" and cannot display
the new fields. Reports CSV adds `action`, `direction`, `outgoing_bps` and
`outgoing_pps`; Changes CSV adds `victim_ip` and `reason`.

Check [Customer policy profiles](#customer-policy-profiles),
[Withdrawal answers](#withdrawal-answers), [Update lease state monitors](#update-lease-state-monitors)
and [Review router session health](#review-router-session-health) for the
dashboard behavior that changed.

## Changes in 0.31.0

### Customer policy profiles

Remove `policy_profile` from each customer in `inventory.yaml`. The setting
never changed mitigation decisions, even when set to `strict`. Existing files
still load with any value. Startup, successful reload and `prefixd --check`
warn once, listing up to three customer IDs and the number of others.
The warning does not change the check's exit status.

Update clients that expect `policy_profile` in `GET /v1/config/inventory`
or `GET /v1/ip/{ip}/history`. Neither response includes the field anymore.
Upgrade the dashboard with the controller: older inventory searches expect
the field to be present.

### Systemd units in the release tarball

Releases from 0.31.0 on carry the systemd units under `systemd/` in
`prefixd-linux-*.tar.gz`: `prefixd.service`, the GoBGP drop-in under
`prefixd.service.d/` and the rustbgpd drop-in under `rustbgpd.service.d/`.
Releases through v0.30.0 have no units in the tarball; keep using the copy in
that release's source checkout for those versions.

Unpack the tarball for your architecture and compare its unit with the
installed one:

```bash
tar -xzf prefixd-linux-amd64.tar.gz systemd
diff -u /etc/systemd/system/prefixd.service systemd/prefixd.service
```

If the installed unit has local changes, move them to a drop-in first with
`sudo systemctl edit prefixd`; installing the new unit replaces the whole file.
A release can change `ExecStart`, security settings or the default `RUST_LOG`,
and a drop-in overrides those only where it sets them. Then install the unit and
check the result with its drop-ins before restarting prefixd:

```bash
sudo install -m 0644 systemd/prefixd.service /etc/systemd/system/prefixd.service
sudo systemctl daemon-reload
systemctl cat prefixd
```

Compare the GoBGP and rustbgpd drop-ins in the same way if you installed them.

### Monitor rustbgpd read aborts

Replace log filters for “local intent changed during the read” with
`prefixd_rustbgpd_read_aborts_total{outcome="failed"}`. Check the
[read and outcome labels](../reference/api.md#speaker-series) before comparing
counts: a single failed walk can include several aborted attempts.

### PostgreSQL 16 minimum

PostgreSQL 16 is the minimum supported version; 16 and 18 are tested. After 0.31.1,
prefixd refuses to start on an older server, before it changes the database, so the
old release still runs there. `prefixd --check` does not connect to the database and
cannot tell; ask the server with `SHOW server_version`. To move off 14 or 15,
stop the controller first, back up with `pg_dump`, restore into a fresh 16 or
18 cluster, compare the restored data, then point the controller at it.

### Identify the running build

For support, include **Controller version** and **Controller build** from
`prefixdctl status`, or the **Version** and **Build** rows in
**Settings → System**, plus `prefixdctl version` for the local CLI.
Include the channel, short commit and dirty state, even when unknown. Do not
send environment dumps, paths, tokens or credentials. The build is
self-reported. Verify the signed release and artifact digests
before installing or rolling back; `update check` compares versions only.

Official builds set `PREFIXD_BUILD_REF` (`main`, `dev` or the exact `vX.Y.Z`
release tag), `PREFIXD_BUILD_SHA` (full lowercase Git SHA) and
`PREFIXD_BUILD_DIRTY` (`true` or `false`) at compile time. Source builders
can supply those environment variables or Docker build arguments when known.
Omit unknown values. Without them a local build reports `unknown`; setting
them at runtime has no effect. No Compose changes are required.

### Update the API clients

Unset `PREFIXD_TOKEN` before using `PREFIXD_TOKEN_FILE` from the dashboard
setup instructions. The CLI refuses both together.

For API token rotation, choose a replacement name and set `expires_at`
explicitly to a future timestamp or `null`. The old token keeps its own
expiry and remains valid until then unless revoked. Verify delivery with the
replacement before [revoking the old token](../reference/api.md#rotate-api-token).

Branch on the snake_case `code` in [API errors](../reference/api.md#error-responses),
including malformed JSON, unknown routes, wrong methods, body limits, timeouts
and rate limits on JSON routes. Keep reading `error`, `retry_after_seconds`
and `event_outcome` when present. Read configuration and preference validation
lists from `details.errors` instead of top-level `errors`. A bad correlation
field can now return a field error instead of an empty `400`.

Remove repeated JSON keys at every level, even in `raw_details` or vendor
fields with no mapping. Single events and corroborator signals return `422
invalid_body`. An event batch rejects only the affected item with
`invalid_body`. Alertmanager, FastNetMon and generic webhook adapters reject
the payload with `400`. Check senders that build JSON from several sources.

All rules of a detector ban now share five seconds for database reads and write
preparation, including correlation, so a slow database can fail a ban sooner.
COMMIT is not limited and can hold the lifecycle lock longer. A ban that fails
on the database now answers `503` on every route; `/v1/events` and
`/v1/signals/fastnetmon` used to answer `500`. Detectors should resend the same
event ID on `503` with `storage_unavailable`. The updated FastNetMon script
does; check any script of your own that expects `500`. If some rules were created
and another one failed with a server error, the `202` answer has a new `warning`
field. The stored `outcome_reason` says the same if that write succeeds. The
missing rules are not created by a resend of the same event; create them by hand
or send a new event ID.

Check each rule of a split ban. Each admitted rule consumes quota. The
police rate is divided among all planned destination chunks, including
those refused.
A `202` can include a saved rule with `announcement_outcome: "unconfirmed"`
even if the controller sent no add: all FlowSpec adds for the event share
[six seconds](../reference/speaker-backends.md#interactive-speaker-deadline)
and the first timeout stops further adds. Check the next successful
reconciliation for rules that remain eligible. Do not assume the same event
ID will recreate a refused rule.

Upgrade the controller before using the new [audit filters](../reference/api.md#list-audit-entries)
with `prefixdctl audit list`. Older controllers ignore unknown filters and
can return more entries than requested.
Include searches and observations in the [PostgreSQL connection budget](../reference/configuration.md#postgresql-connection-budget).
Handle `503` by retrying later with a narrower time range.

[Reinstall the bundled script](detectors/fastnetmon.md#installation) on each
FastNetMon host. Keep `curl` and `jq` installed. Older controllers and proxies
that strip the JSON `code` field can prevent HTTP retries and leave withdrawal
outcomes unknown. Handle [exit 9 on a partial safelist result](../reference/cli.md#add-to-safelist).

The script resends the same event ID on transport failures and recognized
retryable errors. For `rate_limited`, it waits `retry_after_seconds` up to
`EVENT_RETRY_AFTER_MAX_SECONDS` (default 15). Set that cap to fit the notify
hook's time budget. A retried ban needs `duplicate_event` and the recorded
outcome to confirm prior intent. If you parse retry or error logs, account for
the new `code=` field.

### Update configuration writers

Configuration writes now require a revision. `GET /v1/config/playbooks`,
`GET /v1/config/alerting` and `GET /v1/config/correlation` return a top-level
opaque `revision`. Send it back in every `PUT`: as a top-level `revision`
field for playbooks and alerting, and as the `"revision"` field beside
`"config"` for correlation (`{"config": {...}, "revision": "..."}`). A missing
or empty revision is `400 validation_failed` with
`details.errors: ["revision is required"]`. A refusal writes nothing, publishes
nothing and audits nothing, and never includes the current revision or a
secret.

A mismatch is `409 conflict_config_revision` with `details.reason` naming how
to recover. Stop instead of retrying the same revision:

| `details.reason` | Recovery |
|---|---|
| `version_changed` | Another write made the running copy newer. `GET` the current copy, review your changes against it, and `PUT` with its revision. |
| `file_changed` | The file on disk changed. Run `POST /v1/config/reload`, then `GET` the reloaded copy and `PUT` with its revision. |
| `restart_required` | The alerting config in `prefixd.yaml` differs from the running copy. Restart the controller, or put the alerting you want in `alerting.yaml` and reload. |

Reload adopts valid hand edits; fix an invalid one before retrying. A
standalone `correlation.yaml` or `alerting.yaml` created while that section is
inline also returns `file_changed`. Every controller restart changes every
revision, so clients must `GET` again after a restart. Without `alerting.yaml`,
reload compares inline alerting with the running copy: equal alerting adopts
`prefixd.yaml` as the save source, while different alerting reports the
`alerting` keys in `restart_required` and alerting saves return `409
conflict_config_revision` with `details.reason: restart_required`.
Deleting `alerting.yaml` and reloading follows the same
rule; add `alerting.yaml` and reload or restart to recover. Alerting `***`
sentinels are merged after the revision check and before validation. An
external editor can still write between the check and the atomic rename.

Upgrade the controller and the dashboard together, then reload every open
dashboard tab. An older dashboard, or a tab opened before the upgrade, sends no
revision, so its saves are refused. A new dashboard against an older controller
turns **Save** off and says that the controller needs upgrading. Neither case
writes anything.

`GET /v1/config/correlation` returns `auth.secret_env` to every signed-in
role. Keep that name in the `PUT`. The response never includes the value of
the environment variable.

An HMAC webhook adapter's `auth.secret_env` must now be `PREFIXD_WEBHOOK_`
followed by one or more of `A-Z`, `0-9` or `_`, on disabled adapters too. A
disabled adapter with any other name, or an enabled one with lowercase letters
or other characters after the prefix, loaded before and is now refused at
startup, on reload and by `PUT`. Run `prefixd --check` with the new binary
before upgrading. Rename the variable in the controller environment and in the
file together, or remove the adapter. If the field holds a secret instead of a
name, replace that secret: earlier releases could show it in errors and logs.

A save whose serialized configuration would exceed 4 MiB is refused with `400
validation_failed` before any backup or temporary file is written. If an
existing file is already larger than 4 MiB, inspect it with `stat -c %s`, trim
it on the host (or restore its `.yaml.bak` when that copy is smaller), then
run `POST /v1/config/reload`. If startup itself refuses the file, fix it on
the host and restart. A check for a missing file returns `500` and says to
restore the file or reload the configuration. Inventory remains read-only
through the API; there is no `PUT /v1/config/inventory`. See
[configuration revisions](../reference/api.md#configuration-revisions) and
[editing through the API](../reference/configuration.md#editing-through-the-api).

### Keep configuration file access after upgrading

Use regular files. Startup, reload, `--check` and saves refuse devices and
FIFOs. A failed save removes temporary files. A replacement backup never
gets a wider mode than the file. See the [save rules](../reference/api.md#configuration-revisions).

Earlier saves could leave `alerting.yaml`, `correlation.yaml`, or their
`.bak` copies more readable than intended. Saves now create a temporary file
with mode `0600`, preserve an existing file's mode, keep a new file at `0600`,
and replace a `.bak` copy through a private temporary file without changing
the old backup in place. A save makes the controller's user the file owner
and its primary group the group owner unless the directory is setgid.

On Compose, `/etc/prefixd` is the `prefixd-config` named volume and
`prefixd.yaml` is the bind-mounted `configs/prefixd.yaml`; run the inspection
inside the controller (`dc exec prefixd-rustbgpd stat ...`) and set the
volume directory's group and setgid bit from a container that mounts it.

Inspect existing files and backups on every controller, then preserve
operator group access by setting the config directory's group and setgid bit:

```bash
stat -c '%a %U:%G %n' /etc/prefixd/alerting.yaml /etc/prefixd/alerting.yaml.bak \
  /etc/prefixd/correlation.yaml /etc/prefixd/correlation.yaml.bak
sudo chgrp prefixd-ops /etc/prefixd
sudo chmod g+s /etc/prefixd
```

The setgid directory makes new files and `.bak` replacements inherit
`prefixd-ops`; tighten file modes with `chmod 640` or `chmod 600` as your
operators require. Check every host and both files; a `.bak` left at `0644`
remains readable by others until the next save or until you change it.

### Update account reports

If you parse `prefixdctl operators list`, allow for a final **Created by**
column or use `--format json` and accept a nullable `created_by` field.
Include `sso_account.create` and `sso_account.restore` in
[account audit reports](../reference/api.md#account-actions). Earlier directory
sign-ins are not backfilled.

### Check operator text for NUL

A NUL character in operator-supplied text now returns `400 validation_failed`
naming the field and stores nothing; the message never repeats the value. This
covers the `reason` of manual and VPN mitigation creation, lifetime extension,
single and bulk withdrawal, safelist additions, automation pause and resume,
and diversion creation and withdrawal, plus the safelist `prefix` and VPN
`scope` paths.
Withdrawal routes keep `"withdrawal": "not_saved"`. Earlier releases answered
`500` for manual, VPN and safelist writes and accepted some escaped NUL values in
audit or diversion snapshots and lifetime extensions. The list
filters `GET /v1/mitigations` (`customer_id`, `victim_ip`),
`GET /v1/signal-groups` (`vector`) and `GET /v1/signals/corroborator/cache`
(`source`) now return `400 validation_failed` for NUL instead of `500`;
ordinary exact matches, including `victim_ip=any`, are unchanged. Check
operator tooling and scripts that pass free text, and treat the field-named
`400` as permanent rather than retrying it.

### Check configuration text for NUL

`prefixd` refuses to start or reload when a playbook name or another stored
configuration field contains a NUL character. This covers `pop`, the OIDC
issuer, inventory `customer_id`, service `service_id` and `name`, asset
`interface`, playbook match `source`, `customer_id` and `service_id`, webhook
adapter `source_id_prefix`, and scrubber profile `id`, `revision`, `scope`,
`policy_binding`, `qualification_receipt` and `return_leg.policy_binding`. Run
`prefixd --check` with the new binary before upgrading, then remove or replace
any refused value. `PUT /v1/config/playbooks`, event preview drafts and the
other configuration saves refuse the same values with `400 validation_failed`;
playbook-name errors name the playbook position, never the value. PostgreSQL
cannot store NUL in text or JSONB; earlier releases accepted some of these
values and failed on a later attack, mitigation, diversion or sign-in. See
[configuration validation](../reference/configuration.md#validation).

### Password login is refused in mTLS mode

`POST /v1/auth/login` now returns `403 login_disabled_mtls` in
`http.auth.mode: mtls`. mTLS clients authenticate by certificate, and a
password session does not authorize API requests in that mode; no session row,
cookie or `last_login_at` update is written. A leftover cookie can still be
read by `/v1/auth/me`, but it does not authorize operational requests in `mtls`
mode. Use a client certificate for API access and switch to
`http.auth.mode: credentials` for the dashboard. `none` mode keeps
`login_disabled`, and credentials-mode password login is unchanged. See
[login](../reference/api.md#login) and
[authentication modes](../reference/api.md#authentication).

### Reading peer state across versions

0.30.0 has no `router_sessions` block or doctor report. Treat a missing field as unavailable,
not as evidence that a peer is enabled. The [health detail reference](../reference/api.md#health-detail-authenticated)
lists the values. The `bgp_sessions` map and `prefixd_bgp_session_up` still
report only the BGP session state.

### Review database timeout alerts

If an alert counts all database timeouts by matching `cause=pool_timeout`,
include `cause=client_deadline` as well. The latter includes a request that
has too little time left to start a statement. Keep the causes separate
when diagnosing pool pressure. These are [log fields](../reference/speaker-backends.md#scheduler-database-waits),
not new Prometheus metrics.

Outside a lifecycle phase, match `error=database work timed out before commit`
for a client deadline. The backlog and incident warnings are new. These
lines carry no `operation`, `phase` or
`cause`:

- `withdrawal backlog health check failed`
- `hostgroup unban ban lookup failed`
- `detector unban storage access failed`
- `API token lookup failed`
- `operations incident evaluation failed`

`prefixdctl tokens verify` reports the same text. Update alerts that match the
SQLx text. A filter on `database work timed out before commit` now also
matches these lines, so select lifecycle timeouts by `operation` or `cause`.
The message names the client deadline, not the commit boundary: a credential
read has no commit, and a session write's deadline includes its commit, so
the write may have landed.

### Handle authentication storage failures

A failed [logout](../reference/api.md#logout) can leave the session valid.
Retry after `503 storage_unavailable` or `500 internal_error` rather than
treating the operator as signed out. A failed session or user lookup before
logout can also return `503` without changing the cookie.

If PostgreSQL cannot answer a credential lookup, expect `503` instead of
`401` or `500`. A database failure while loading a session or its user is
`503`. A corrupt record still returns `500`. Keep the cookie and check
database availability and pool pressure.

`POST /v1/auth/login` now returns `503 storage_unavailable` instead of `500`
when it cannot confirm session rotation or save. It issues no new cookie.
Check the current session before retrying: rotation may have ended the old one.
Other routes can still return `500` after a handler ran but its session save
failed. Do not assume a mutation rolled back.
A `503` from `GET /v1/scrubbers` can also mean a busy controller. Retry the
read rather than treating the profile list as empty. See
[authentication](../reference/api.md#authentication).

### Record event port coverage

Migration 030 takes a brief `ACCESS EXCLUSIVE` lock on `events` to add a
nullable JSONB column. It does not rewrite the table or backfill old events.
Reads and writes can wait while the lock is held. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).
Older events have no [recorded port coverage](../reference/api.md#destination-ports-and-splitting).
A missing marker does not mean every port was covered. For ports listed
under `unknown`, check active mitigations: the rule may exist despite a
server error during admission.

### Corroboration and migration 033

Migration 033 briefly takes an exclusive lock on `signal_groups` to add a
nullable column without rewriting rows. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

Check the expiry of live rules. Existing groups keep their evidence and
pass history, but the next new report must meet the current gate because
older passes do not identify their policy. An extension can therefore stop
even if `corroboration_met` is true.

Use the same correlation settings and playbooks on POPs that share a
database. A group stores one pass. POPs with different policies can
replace each other's pass. The POP that lost its pass must qualify again.
If confidence has decayed, its rule may stop getting extensions and expire.

### Policy decisions and migration 032

Migration 032 adds a nullable `policy_decision` column to `mitigations`. It
takes a brief exclusive table lock without rewriting existing rows. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).

[Mitigation detail](../reference/api.md#get-mitigation) now reports the
original detector decision. Older and manual mitigations have no record.
Clients must allow a missing decision and a missing correlation explanation.
An extension does not fill in missing history.

For new correlated detector rules, `correlation` describes the group at
admission, including in WebSocket messages. Older rows can show the last
known group values instead. See [mitigation detail](../reference/api.md#get-mitigation).

### Operations incidents and migration 031

Migration 031 creates the `operations_incidents` table and its indexes. It
alters no existing table and rewrites no rows. See
[PostgreSQL migrations 029 to 039](#postgresql-migrations-029-to-039).
The active controller records open operations incidents there. Health detail,
the WebSocket feed and the dashboard show them. Existing alert destinations get
no new events; set `operations: true` on a destination to
[send it operational incidents](alerting.md#send-operational-incidents).

Two incident causes never clear on their own:

- `speaker_observation` after a backend change to a speaker without peer
  observation. The new speaker gives no positive evidence, so the cause stays
  open.
- Any open incident under a POP name you renamed. No controller evaluates the
  old POP again.

Do this only for those two causes. The controller resolves every other
incident after recovery. Closing an incident whose cause is still live hides
it until the controller reopens it.

To close every open incident for `<pop>` (for a renamed POP, `<pop>` is the old
POP name), stop all controllers sharing the database and run:

```sql
UPDATE operations_incidents SET resolved_at = now(), updated_at = now()
WHERE pop = '<pop>' AND resolved_at IS NULL;
```

On schema 41 and later, filter by `kind = 'controller'` (or `'detector'`) to
close only one class:

```sql
UPDATE operations_incidents SET resolved_at = now(), updated_at = now()
WHERE pop = '<pop>' AND kind = 'controller' AND resolved_at IS NULL;
```

Start the controllers again. A cause that is still present opens a new
incident after the first reconciliation pass. Closing a row this way sends no
`operations.recovered` alert, so also close any PagerDuty incident or Opsgenie
alert it opened.

### Check configuration symlinks

Startup, reload and `prefixd --check` now refuse dangling configuration
symlinks. Mount the target volume or repair the link before restarting.
Remove an optional link only if you intend to use the inline settings.
Reload now requires all three startup files: `prefixd.yaml`, `inventory.yaml`
and `playbooks.yaml`. When changing one file, leave the other two in place.
Only `alerting.yaml` and `correlation.yaml` are optional.

### Withdrawal answers

Trust `not_saved` only when the status and `code` confirm the refusal.
For example, `503 withdrawal_unknown` cannot confirm that nothing was saved.
The dashboard and CLI treat contradictory answers as unknown. A
`fence_lost` code alone cannot distinguish an unsaved diversion request
from one pending completion.

0.30.0 could return a bare status even after saving a withdrawal. Read the
new `withdrawal` marker before retrying. Use `code` for the cause, including
`mitigation_not_active`, `conflict_wrong_pop`, `fence_lost`, `standby` and
`storage_unavailable`. A `500 mutation_outcome_unknown` with
`"withdrawal": "unknown"` requires a state check too.

Operator withdrawals now report whether completion was confirmed. A `200` is
the terminal mitigation response and the only answer that means done. A `202`
means the intent was saved but completion is unconfirmed; its top-level fields
give the original `operation_id`, `requested_at`, `actor` and `reason`, and the
last known `status`, which can be out of date. A `503` with
`"withdrawal": "unknown"` and code `withdrawal_unknown` means the initial
withdrawal COMMIT reply was lost; check the mitigation's `withdrawal_pending`,
terminal status and audit before retrying, and never recreate the rule. Errors
with `"withdrawal": "not_saved"` mean this attempt saved nothing and sent no
delete; they do not prove the rule is still installed or that no earlier
request exists. A repeat request while a withdrawal is pending returns `202`
with the original ID, actor and reason and sends no second speaker RPC from
that request. Stored-data decode failures still return `500`; storage outages
return `503` with `not_saved`. See
[Withdraw Mitigation](../reference/api.md#withdraw-mitigation).

Diversion withdrawals report the same outcome in every error response through
`withdrawal`: `not_saved` before any durable write, `unknown` when the initial
save's outcome is unconfirmed, and `pending` when withdrawal intent is saved
but completion is unconfirmed. `fence_lost` and `conflict_scrubber_state` can
arrive in either the `not_saved` or `pending` case. Treat a missing marker as unknown. See
[manual scrubber diversion](../reference/api.md#manual-scrubber-diversion).

The new CLI exits 0
only for `200` and exits 1 for both `202` and `503` unknown, with text that
tells them apart.

Scripts must treat only `200` as done and check every bulk result, not just
`failed == 0`. Bulk withdrawal keeps HTTP `200` and its existing count fields,
but their meanings changed:

- `failed` now counts only `not_saved` items. It previously counted every
  per-item error.
- New `pending` and `unknown` counts carry saved-but-unconfirmed and unknown
  outcomes.
- Per-item `status` is now `withdrawn`, `pending`, `not_saved` or `unknown`
  instead of `error` for failures. Pending items carry `mitigation_status`,
  `operation_id`, `requested_at`, `actor` and `reason`; failure items carry
  `error` and a stable `code` (`mitigation_not_active` for a non-active mitigation,
  `withdrawal_unknown` for an unknown outcome). See
  [Bulk Withdraw Mitigations](../reference/api.md#bulk-withdraw-mitigations).

Preview refusals for global, VPN destination and source-only requests keep
`failed_check` and `reason`. `prefixdctl mitigations create` prints them and
does not send the creation request after a refused or unavailable preview.

### Update lease state monitors

Do not cap the displayed countdown at `lease_seconds`. On adoption, the
controller rounds the speaker's remaining time up to whole seconds, which
can exceed the configured duration. A renewal with no reply can shorten
the estimate. See [injection lease](../reference/speaker-backends.md#injection-lease).

Health `speaker.lease.state` and `prefixd_injection_lease_state{state}` add
`estimate_lapsed` and `unknown`. `expired` is now narrower: it means a
complete owner read from the speaker confirmed the held lease generation is
no longer live. An elapsed local estimate no longer reports `expired`. No
database schema change is required; the lease state enum only gains the two
values.

At the earlier of a full lease since confirmed live proof or the sampled
remote deadline, a bounded, single-flight owner read checks the speaker off
the request path and retries unresolved reads at a bounded cadence. It runs
only for an active controller or a renewing standby; a standby stopped at its
TTL bound stays `standby` and performs no owner reads. It never blocks
renewal, restart detection, health, doctor or scrape. A matching positive
answer updates only the displayed remote countdown, measured from the
monotonic request start plus the reported remaining milliseconds and rounded
up; it does not refresh local proof, `renew_until`, renewal attempt history
or `renewal_overdue`, and it never writes, re-adds, renews or changes the
renewal schedule or TTL bound. A matching zero, complete absence or a
different generation confirms only the old held generation is dead. A lost
generation after a restart or refused renewal still invalidates immediately
and re-adds under the fence while retaining the old pair for confirmation.
Dry-run `not_renewing`, stopped `standby`, disabled and GoBGP behavior are
unchanged. No speaker upgrade or routing change is required.

| Evidence | `speaker.lease.state` / `remaining_seconds` | `prefixdctl doctor` lease check |
| --- | --- | --- |
| Current positive evidence | `live` / positive countdown | pass `live` only if renewal is healthy |
| Renewal failed, positive time remains | `renewal_failing` / positive countdown | fail `renewal_failing` |
| Estimate elapsed, confirmation pending | `estimate_lapsed` / null | fail `renewal_overdue` after two missed intervals; otherwise unobserved `estimate_lapsed` |
| Complete read confirms held generation dead | `expired` / `0` | fail `expired` |
| Read failed, timed out, malformed or unsupported | `unknown` / null | fail `read_failed` or `timeout`; unobserved `unsupported` |
| Evidence no longer applies after handoff or generation loss | `unknown` / null | fail `stale` |
| Transit or the earliest unresolved renewal cap consumed the positive sample | `unknown` / null | fail `consumed` |

In a doctor report, confirmed `expired` takes precedence over
`renewal_stopped`, `renewal_overdue` and `missing_generation`; those failures
precede uncertain evidence. A zero or missing local countdown never passes or
fails as `expired`. Failures (exit 10) take precedence over incomplete evidence (exit 11).

- **Health reasons.** Health adds the `lease_estimate_lapsed` and
  `lease_unknown` degraded reasons, alongside `lease_renewal_failing` and the
  now-confirmed `lease_expired`. The same known-empty suppression applies: a
  successful inventory with no owned leased intent (`has_leased_intent:
  false`) suppresses lease warnings. `renewal_overdue` is still true only for
  a held `live` or `renewal_failing` lease and reads `false` for the new
  states. The independent `prefixd_injection_lease_renewal_overdue` gauge and
  `PrefixdLeasedMitigationsAtRisk` alert are unchanged and still fire while
  confirmation is pending, failed or unknown.
- **Update state filters.** Monitors or parsers that page only on
  `state="expired"` or health reason `lease_expired` should also match
  `estimate_lapsed` and `unknown` (or their health reasons) and the
  independent overdue gauge. Treat `expired` as confirmed death of the old
  pair, not as an elapsed deadline.
- **Metrics.** `prefixd_injection_lease_state{state}` reports one state at
  1 and the other seven at 0, including `estimate_lapsed` and `unknown`
  among the eight states. It is built from one snapshot per scrape,
  matching health detail at that scrape, so overlapping scrapes cannot leave
  it non-one-hot and a stalled renewal task cannot freeze `live`.
- **Dashboard.** The dashboard shows warnings for `estimate_lapsed` and
  `unknown`, keeps `expired` as confirmed expiry, and treats the new health
  reasons as degraded.

See [health detail](../reference/api.md#health-detail-authenticated),
[metrics](../reference/api.md#metrics),
[doctor](../reference/cli.md#doctor),
[injection lease](../reference/speaker-backends.md#injection-lease) and
[availability alerts](grafana.md#availability-alerts).

### Update monitoring

Review routing and thresholds in the [Prometheus rules](../../grafana/prometheus-alerts.yml)
for missing targets and fence data, stalled drains, overdue withdrawals,
speaker observations, reconciliation, BGP, quotas, delivery failures, token
expiry and automation pauses. Each controller exports `prefixd_build_info`;
check quota gauges on the active controller. A zero series at startup for
`prefixd_alerts_sent_total{status="error"}`, `prefixd_alerts_dropped_total`
or `prefixd_event_rule_quota_rejections_total` does not indicate an event.
Storage errors on manual creation no longer count as guardrail refusals.
Match source-only refusals on `InvalidSourceOnly` instead of `unknown`.

Update database log filters. For errors that can include submitted values,
look for SQLSTATE and any available table, column and constraint names.
Connection, missing object, syntax, timeout, permission, wrong password,
unknown database and `P0001` errors keep the driver text. A decode failure
can name a column without showing its value. For an unknown detector action,
match the classification instead of the submitted text.

GoBGP RPC errors now show the operation and the gRPC code, not the speaker's
message. `export_evidence.error` can name `BatchListPathExportDispositions` or
`BatchListFlowSpecExportDispositions`; such an error applies to every rule of
that read.

For a refused rustbgpd Unix socket, the `cause` field and the
`RPC failed: Unavailable:` message now name the path, failed check and mode
or UID instead of a fixed phrase. See
[Unix socket owner checks](../reference/speaker-backends.md#unix-socket-owner-checks).

Prepare health checks before upgrading the controller.
A failed database read returns `active_mitigations: null` rather than zero.
Treat `speaker.scrubbers_unavailable: true` as unknown, not disabled.
Handle `503` without a health report when the five-second request deadline
expires, including during authentication. This is not a liveness failure.
See [health detail](../reference/api.md#health-detail-authenticated).

If you parse [shutdown logs](../reference/configuration.md#shutdown), treat a
missing `active_mitigations` field as unknown. The controller omits the count
when the database read fails or the drain is too short to take a sample.

If you alert on export logs, match the one `export observation summary`
warning per reconciliation pass instead of `export read failed; export
unknown` or `last complete export observation has no committed Established
peer`, which the controller no longer logs for each rule. The summary carries
counts by kind and reason, not a rule's `prefix` or `error`. In
`GET /v1/mitigations/{id}`, read the prefix from the top-level `dst_prefix`
and the read error from `export_evidence.error`. Health detail
`speaker.*_exports` counts read errors and `prefixdctl doctor` reports
reasons, but neither returns the error text. See
[export evidence](../reference/speaker-backends.md#export-evidence).

For multi-POP monitoring, assign one `fence_domain` scrape label per deployment,
POP and speaker target, shared by its active and standby controllers. See
[availability alerts](grafana.md#availability-alerts) before replacing the rules.
Upgrade the controllers first. Then copy the new alert rules and operations
dashboard into place and reload Prometheus. The new controller-based
operational alerts stay silent against an old controller without the new gauges.

### Check the running schema version

`prefixdctl status` and authenticated
[health detail](../reference/api.md#health-detail-authenticated) report
the applied and expected migration versions. Startup applies missing
migrations and refuses a database newer than the binary. A running process
can still see a different version after another controller migrates the
shared database or an operator restores an older backup.

Stop all controllers sharing a database before migrating it. Do not leave an
older controller running to watch for `schema_mismatch`: 0.30.0 cannot report
it and ignores automation pauses. If you see `schema_mismatch`, check the
deployment and restored database versions. On `schema_unavailable`, confirm
migration history and database access before continuing. Neither condition changes readiness or transfers
ownership to a standby.

### Review router session health

Detailed health now reports `degraded` with a stable `reasons` list when an
active enforced controller has active non-dry-run mitigations for this
controller's POP and any enabled router peer is not Established; previously a
peer that read correctly while down did not affect health. The
`router_session_down` check counts only this controller's POP, while
`active_mitigations` stays global across POPs. One down peer among several is
enough. Disabled
peers do not count, and configured-but-never-up peers are ordinary
non-Established rows. The response adds `router_sessions` (counts and a capped
sorted list of down peers with their state/description) from the existing
fresh bounded peer read; `unknown`, `error` and `no_peers` are distinct and
counters are absent for `unknown`/`error`. With no active non-dry-run
mitigations, status stays healthy but the dashboard and `prefixdctl status`
show "No router session established". Standby and dry-run status rules are
unchanged; `/v1/health` and `/v1/ready` are unchanged. Export evidence is marked
historical/stale when a listed peer leaves Established after the read (with a
two-second rounding/clock allowance toward continuity), and health may stay
degraded until the next pass. Existing documented peer alert examples already
use `for: 1m`; no new paging alert is added here. See
[health detail](../reference/api.md#health-detail-authenticated).

<a id="move-rustbgpd-to-0900"></a>
<a id="move-rustbgpd-to-0901"></a>
<a id="move-rustbgpd-to-0902"></a>

### Move rustbgpd to 0.90.3

For remote HTTPS connections, check the [proxy ping limits](../reference/speaker-backends.md#remote-mtls)
before upgrading prefixd, even if the speaker version stays the same. Allow
idle HTTP/2 pings at the interval for the configured lease. A proxy that
closes connections for `too_many_pings` can interrupt lease renewal.

Compose now ships rustbgpd 0.90.3. **The minimum stays 0.88.0**, and prefixd
still accepts 0.90.0, 0.90.1 and 0.90.2. No prefixd release shipped 0.89.1,
0.90.1 or 0.90.2; the qualified releases are 0.88.0 and 0.90.3.

**Who needs it:** deployments with `graceful_restart` on for any neighbor.
rustbgpd turns it on unless the neighbor sets `graceful_restart = false`, as
the shipped example does. After a planned restart, rustbgpd 0.88.0 can leave a
removed FlowSpec rule or blackhole at a router until the wait after the restart
ends: up to `gr_restart_time` (120 seconds by default), or until the
`gr_eor_grace_time` window ends. This happens if the router was slow to read or
reconnecting when prefixd withdrew the rule or its lease expired. 0.90.3
withdraws deleted or expired injected FlowSpec rules and blackholes during a
planned restart hold, including when the router was slow to read or had
reconnected, and tries to send outstanding FlowSpec withdrawals at shutdown. It
sets no deadline for removal. A removed blackhole can still stay at a router
until End-of-RIB if its prefix has another route that is not advertised to that
router, and a shutdown can still miss a withdrawal: it tries for up to five
seconds to queue withdrawals. 0.90.1 also fixed three
cases after a planned restart: a client with both IPv4 and IPv6 and very large
tables could keep a withdrawn route; the withdrawal of a blackhole that was
deleted, or whose lease expired, could fail to reach a router until the wait
ended if a policy reload ran first; and with `[flowspec] validation = "rfc9117"`
a restart helper could drop FlowSpec rules before they were sent again.
0.90.2 fixed two more: after an export policy change during the wait, a deleted
blackhole could stay at a router until the wait ended if rustbgpd had no space
left to record what it had sent there, or if a learned route had taken the
blackhole's place. 0.90.3 fixes another: a Graceful Restart router could keep a
deleted blackhole or FlowSpec rule until End-of-RIB if its session ended before
it had read an End-of-RIB that rustbgpd had already queued for it.
Check the router's stale routes after
a withdrawal and after a restart. With Graceful Restart off everywhere, move when
it suits you.

**Planned restarts, including the one for this upgrade:** since 0.90.0,
rustbgpd waits up to 30 seconds after daemon start for configured Graceful
Restart neighbors that do not return before it sends End-of-RIB toward Graceful
Restart helpers. Before, it went out within about a second. If a neighbor
returns but sends no End-of-RIB, the wait lasts to the end of the restart-marker
window. Meanwhile helpers can keep routes that were withdrawn during the
restart, and traffic for them can be lost. Before you restart, set
`admin_down = true` or `graceful_restart = false` on neighbors you know are
away, or delete them.

**The stop during this upgrade is done by the old version.** Plain Graceful
Restart (RFC 4724) neighbors lose their routes at the stop, because `rbgp
prepare-restart` comes with 0.90.1; notification Graceful Restart (RFC 8538)
neighbors keep them, but on 0.90.0 with more than 64 neighbors a few routes can
be withdrawn from them. Keep the stop shorter than `gr_restart_time`, also with
long-lived graceful restart; a longer stop is a cold start. Move traffic that
must not be interrupted first. On 0.90.0 and older, the stop can also leave a
crash report with `A Tokio 1.x context was found, but it is being shutdown`;
nothing is lost, and it can be deleted, but until then `rbgp doctor` reports a
recent crash.

**Later restarts on 0.90.3:** before a planned stop, run `rbgp
prepare-restart` (with Compose, `dc exec -T rustbgpd rbgp --addr
unix:///run/rustbgpd/grpc.sock prepare-restart`). It lists which neighbors keep
their routes, for how long, and why the others do not, and says when the daemon
must be back. It closes static neighbors with plain Graceful Restart without a
NOTIFICATION so they keep the routes until it is back. It lasts five minutes
unless run again, and `rbgp prepare-restart --cancel` ends it. It does not help
on the way from 0.88.0 or 0.90.0, because the old version does the stop; from
0.90.1 or 0.90.2 it does. A listed neighbor can still drop FlowSpec rules: FRR
10.7.1 did so at the stop in a test, with and without the command, and had them
again once the session was back.

**Graceful Restart rank:** since 0.90.1, ordinary Graceful Restart no longer
lowers a route's best-path rank. A route from a neighbor that never returns can
keep its rank until its advertised Restart Time ends, even when another
neighbor has a working path; with Long-Lived Graceful Restart its routes can
remain a last resort until the LLGR stale timer expires. Clients receive fewer
UPDATEs during a restart. To move traffic sooner, use BFD with the neighbor or
lower `gr_peer_restart_time_max` (default 4095 seconds); leave BFD off where it
stops with the restarting process and routes must be kept.

**Speakers with 10,000 or more unicast routes and Add-Path clients:** Add-Path
clients that take IPv4 and IPv6 unicast can still get their first table in one
long step after a planned restart while one family still waits. `rbgp health`
can fail meanwhile. It ends by itself; do not restart the daemon again. The
[speaker reference](../reference/speaker-backends.md#rustbgpd-configuration)
has details.

**Kernel blackhole routes:** if your config sets or ever set
`install_blackhole_discard = true` (not in the shipped files; default false),
blackhole routes that an older version left in the kernel and no longer tracked
stay after the upgrade. Turning it off does not remove them. List them, compare
them with `rbgp rib blackholes`, and delete the ones that are not wanted.
Another routing daemon, such as FRR, can also install routes with `proto bgp`:
check first that a route is not one of its own.

```sh
ip -4 route show table main type blackhole proto bgp
ip -6 route show table main type blackhole proto bgp
ip -4 route del blackhole PREFIX proto bgp
ip -6 route del blackhole PREFIX dev lo proto bgp metric 1024
```

**Remote gRPC over TCP:** since 0.90.0, rustbgpd sends an HTTP/2 PING after 30
seconds without request data from a client. Without a PING answer within 20
seconds, it ends the connection's calls. An idle client that answers stays
connected; a suspended or cut-off client must reconnect. A TCP connection must
start HTTP/2 within 10 seconds of accept, or of TLS handshake completion, which
matters for port checks and tunnels opened in advance. This applies to loopback
TCP as well; the shipped Unix socket is unaffected. prefixd sends HTTP/2
keepalive pings on HTTPS even when idle (see [proxy ping
limits](../reference/speaker-backends.md#remote-mtls)), and plaintext HTTP is
loopback-only, so no change is needed.

**Before you start**

- **With `[policy] rpol_files` set:** before anything else, settle a pending
  confirmed change. Check for one with the `dc` helper from
  [Stage the images](#stage-the-images):
  `dc exec -T rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock config status`.
  On bare metal, run `rbgp config status`, `rbgp config confirm ID` and
  `rbgp config abort ID` directly. With Compose, run the same `dc exec` command
  with `config confirm ID` or `config abort ID`. Confirm to keep it. Otherwise
  restart the current version once with the policy and dataset files unchanged;
  that restores the earlier config. On versions before 0.90.0, an abort can fail
  and leave the trial config running.
- Upgrade prefixd first and check it. 0.90.3 is tested with this release, not
  with 0.30.0.
- Choose a quiet window. A speaker restart drops the BGP sessions and every
  injected rule. The running controller adds its own rules again: with injection
  leases on, as shipped, within a few seconds after the speaker is back;
  otherwise on its next poll (`timers.reconciliation_interval_seconds`, 30 by
  default). Rules that another tool added do not come back.
- Withdraw active [scrubber diversions](#scrubber-diversion-and-downgrade). A
  speaker restart ends them.
- Read the
  [0.90.3 upgrade notes](https://github.com/lance0/rustbgpd/releases/tag/v0.90.3),
  the
  [0.90.2 upgrade notes](https://github.com/lance0/rustbgpd/releases/tag/v0.90.2),
  the
  [0.90.1 upgrade notes](https://github.com/lance0/rustbgpd/releases/tag/v0.90.1),
  the
  [0.90.0 upgrade notes](https://github.com/lance0/rustbgpd/releases/tag/v0.90.0)
  and the
  [0.89.0 upgrade notes](https://github.com/lance0/rustbgpd/releases/tag/v0.89.0)
  if your speaker does more than the shipped configuration. 0.90.0 and later
  refuse a SIGHUP that combines a TCP-AO rotation or a listener MD5 or GTSM
  edit with an import policy change and a change of an inbound prefix limit,
  `max_prefix_action`, `discard_path_attributes`,
  `accept_origin_validation_state` or `next_hop_ownership`; reload the
  authentication edit separately. If the speaker is also an EVPN VTEP, 0.90.2
  and later no longer install Type 5 routes with an ESI: set
  `overlay_index_mode = "interface_less"` on the senders first. In the speaker's
  own config, `"esi"` makes the `--check --strict` below fail; change it there
  too. Three 0.89.0 changes can affect a prefixd speaker:
  - `metric = 0` in `[[fib_tables]]` is refused.
  - On IPv4 sessions with Extended Next Hop, blackholes now carry the speaker's
    IPv4 address as next hop, not `local_ipv6_nexthop`. Check any router policy
    that matches the old one.
  - rustbgpd's own host-network container now runs as UID 999 instead of root.
    prefixd accepts a Unix socket only from its own UID, so run prefixd as
    UID 999 too. The shipped Compose files already do.

**Compose**

1. If `.env` sets `PREFIXD_RUSTBGPD_IMAGE`, remove that line. Otherwise it keeps
   the old speaker. `dc` and `ctl` are the helpers from
   [Stage the images](#stage-the-images).

   ```bash
   dc config --images | grep rustbgpd:
   ```

   Expect `rustbgpd:0.90.3` with its digest.
2. Pull the image and check your configuration:

   ```bash
   dc pull rustbgpd &&
   dc run --rm --no-deps -T rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml
   ```

   Expect `config OK`. Fix what it names before you go on. If an override file
   gives the speaker a fixed address, as `docker-compose.lab.yml` does, this
   stops with `Address already in use`. Then check without a network, with
   `IMAGE` as step 1 printed it:

   ```bash
   docker run --rm --network none \
     -v "$PWD/configs/rustbgpd.toml:/etc/rustbgpd/config.toml:ro" \
     IMAGE rustbgpd --check --strict /etc/rustbgpd/config.toml
   ```

3. Replace only the speaker and leave the controller running:

   ```bash
   dc up -d --no-deps --no-build --wait rustbgpd &&
   dc exec -T rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock health
   ```

   Expect `Version: 0.90.3`.
4. After one reconciliation interval, compare `ctl speaker list-routes` and the
   rules on each router with what you had before. That list covers FlowSpec only;
   check blackholes on the routers separately.

**Bare metal:** run `rustbgpd --check` from 0.90.3 as the daemon's user, install
the new version, restart `rustbgpd`, and after one reconciliation interval
compare `prefixdctl speaker list-routes` and the rules on each router with what
you had before. The check now also fails on an unsafe gRPC socket directory.

**Going back to 0.90.0:** 0.90.0 is still accepted. Set
`PREFIXD_RUSTBGPD_IMAGE` in `.env` to
`ghcr.io/lance0/rustbgpd:0.90.0@sha256:59982e146b0df660442ba9402ab3276355321cba4e27d357d74ca8448c82f741`,
repeat steps 2 to 4 of Compose above, and expect `Version: 0.90.0`. The 0.90.0 limits above apply again.

**Going back to 0.88.0:** go back from 0.90.3 to 0.88.0 in this order. Step 1, step 4 and
the locator check in step 3 concern confirmed config transactions. Skip them if
none was ever applied, but still stop the speaker in step 3. The shipped Compose
mounts the config read-only, so rustbgpd cannot save one there. Runtime files
live in the `rustbgpd-runtime` volume, mounted at `/run/rustbgpd`.

1. If `config status` shows a pending transaction, confirm or abort it with
   `config confirm ID` or `config abort ID`, run as described under **Before you
   start** above. The config cannot change while one is pending.
2. Remove `retain_pre_policy` from every neighbor and peer group, and remove
   `max_prefixes_linkstate` and `max_prefixes_linkstate_vpn` if you added them.
   0.88.0 refuses all three keys. If you remove them with a confirmed
   transaction, confirm that one too: an abort puts the keys back. A config
   saved by 0.90.3 has `retain_pre_policy` only if you set it, but
   `rbgp config effective` always prints it.
3. Stop the daemon; with Compose, stop only that service with
   `dc stop rustbgpd`. If `<config file>.commit-confirm-locator.json` still
   exists next to the config file, do not delete it. Start 0.90.3 again
   (`dc start rustbgpd` with Compose) so that it finishes the undo, then repeat
   these steps. If it refuses to start because a policy or dataset file changed
   or is gone, put the earlier file back first.
4. Delete `commit-confirm-v3-prior.toml` and `commit-confirm-v3-metadata.json`
   from `runtime_state_dir` if they are there. Otherwise 0.88.0 can refuse
   every confirmed apply. Files that end in `.cleanup` can stay. With Compose,
   the running controller container mounts the volume as UID 999:

   ```bash
   dc exec -T prefixd-rustbgpd rm -f /run/rustbgpd/commit-confirm-v3-prior.toml /run/rustbgpd/commit-confirm-v3-metadata.json
   ```

   On bare metal, delete both files from `runtime_state_dir`.
5. **Compose:** with the speaker stopped, set `PREFIXD_RUSTBGPD_IMAGE` in
   `.env` to the 0.88.0 image below and check it with this command. Then repeat
   steps 2 to 4 of Compose above:

   ```bash
   dc config --images | grep rustbgpd:
   ```

   Expect `rustbgpd:0.88.0` with its digest, then `Version: 0.88.0`. prefixd
   keeps running, reports failed reconciliations while the speaker is stopped,
   and reconnects by itself. **Bare metal:** run `rustbgpd --check` from 0.88.0 as the
   daemon's user, install 0.88.0, start `rustbgpd`, expect `Version: 0.88.0`
   from `rbgp health`, and compare `prefixdctl speaker list-routes` and the
   rules on each router.

Known limits after you go back to 0.88.0: with `[policy] rpol_files` set, an
abort or timeout of most confirmed transactions fails, and only a restart
restores the earlier config. That restart needs the earlier policy and dataset
files. A `rbgp config rollback` to an entry that contains `retain_pre_policy` is
refused. The 0.88.0 Graceful Restart defect above applies again.

```text
ghcr.io/lance0/rustbgpd:0.88.0@sha256:2b89d0e71678d4d951f3aeca89b5de1ade7b6eba7b631a6d257dcf8121376231
```

**FRR and blackholes:** with Graceful Restart on the session, FRR 10.7.1 kept a
blackhole while the speaker was away and dropped FlowSpec rules at once. It
removed the blackhole at End-of-RIB, until prefixd added it again. With
`soft-reconfiguration inbound` on the session, FRR
ignores the withdrawal of a stale unicast route after a restart and keeps the
route until End-of-RIB. rustbgpd's tests saw this with FRR 10.7.1. 0.90.3 does
not change it. Leave that setting off if a removed blackhole must leave the
router promptly across a speaker restart. FlowSpec rules are not affected.

### Check speaker support and blackhole playbooks

Keep rustbgpd at 0.88.0 or later throughout the controller's lifetime, including
on reconnect. Stop prefixd before pointing it at another speaker or changing to a
version that this guide does not name. The controller checks the
minimum at startup and no longer probes VPN support on each operation.

If you monitor `speaker.vpn_families` or the `blackhole_lease` capability,
treat them as backend support only. Check `speaker.lease` for the actual
lease state. With leases configured, startup requires a successful lease
listing. A lease row without a generation stops startup with `missing lease
generation`, even if the row has zero time left. An enforced controller, standby
included, seeds its renewal bound from the POP's active rows that the startup
lease check already reads; if that read fails, startup fails with the storage
error before any renewal, like the other startup checks. Dry-run controllers do
not seed renewal and never renew.
Update log filters to match `injection lease recovered` and
`injection lease recovery failed`.

VPN FlowSpec preview can now pass while rustbgpd is unreachable. Previously
a failed scope probe stopped creation before saving intent. Now an enforced
request that passes admission can return `202` with a mitigation ID and
`announcement_outcome: "unconfirmed"`. Reconciliation can announce the rule
when the speaker returns if the intent is still eligible. Treat `202` as
accepted. Check the saved mitigation and speaker inventory instead of
resubmitting. If the response was lost, look up the intent before retrying.

Check enforced blackhole playbooks before upgrading:

- `bgp.rustbgpd.leased_flowspec: true` does not lease blackholes. With
  `blackhole.leased: false` and empty `blackhole.detector_sources`, startup,
  saves and reloads refuse a blackhole step, even after FlowSpec lease recovery.
  A running 0.30.0 could accept such a save, so run the new `prefixd --check`
  before you stop it. The check finds this without a speaker. Enable blackhole
  leasing or explicitly allow the unleased detector sources.
- With `blackhole.leased: true` and rustbgpd, a blackhole step can now pass
  startup validation with an empty source list. Lease recovery must still
  succeed. An empty list authorizes no detector.
- With blackholes enabled, leasing off for blackholes and a nonempty source
  list, startup now warns even if FlowSpec is leased. Expect
  `speaker.detector_unleased: true` and `prefixd_blackhole_detector_unleased`
  equal to `1`. These routes can outlive their TTL while prefixd is down.

### Schema 029 is one-way

Migration 029 adds two small tables, `automation_controls` and
`automation_paused_events`. It reads `speaker_pop_bindings` and takes no lock on
`events` or `mitigations`, so it does not wait for running traffic.

0.30.0 knows only schema 028 and refuses to start on schema 029.
`prefixdctl rollback` handles only 028 to 027: on a 029 database it stops with
`unsupported rollback schema; expected source 028 and target 027` and changes
nothing. The only way back is a restore of the backup from before the upgrade.

A 0.30.0 controller that was already running keeps running on schema 029 and
knows no pause. If it takes over the fence, its detectors act again. Upgrade or
stop every older controller on the database before you rely on a pause.

A restore loses more than the new tables:

- **An active pause.** The old version has no pause, so detectors act again at
  their first event.
- **Paused event IDs.** An event that was recorded as `paused` after the backup
  is unknown again, so its resend creates a rule.
- **API tokens** that were created or revoked after the backup. A revoked token
  works again.

To go back to 0.30.0, keep this order. With leased rules, 0.30.0 does not start
while the speaker holds a rule under its injection owner that the restored
database does not know, such as a rule created after the backup.

1. Isolate every detector **outside prefixd**: stop its delivery and its queued
   retries, or block it at the proxy or firewall. Stop changes by operators too.
2. While the new controller still runs, list the rules created since the upgrade
   and save the output:

   ```sql
   SELECT mitigation_id, victim_ip, created_at, expires_at, action_type,
          action_params_json, match_json
   FROM mitigations
   WHERE status IN ('active', 'escalated') AND created_at >
         (SELECT applied_at FROM schema_migrations WHERE version = 29);
   ```

   Withdraw each of them, then let pending withdrawals and held unbans finish.
   **They do not come back:** the backup does not know them, so step 7 creates
   them by hand. Withdraw GoBGP and unleased rules too, or 0.30.0 leaves them on
   the speaker past their TTL. If the new controller does not run, only save the
   list.

   The query fits the final backup, taken with all controllers stopped. For
   another backup, compare `created_at` with a time just before its `pg_dump`
   started. Too early is harmless: the backup brings the rule back until its
   TTL. Too late misses a rule: step 6 fails, or an unleased rule stays on the
   speaker.
3. Restore the backup into a separate database and check that its schema is 28.
   Keep the migrated database: only it knows the pause, what the pause held back
   and the revoked tokens.
4. Prepare the configuration files from before the upgrade and run the 0.30.0
   `prefixd --check` on them. It refuses new playbook fields and alert events,
   but it does not test blackhole support. **With an enforced blackhole step,
   0.30.0 starts only if `blackhole.detector_sources` is not empty**, even if it
   accepted the step while it ran. `blackhole.leased: true` alone is not enough.
   If the list is empty, do one of these in the copy:
   - Remove the step. 0.30.0 refused every detector there anyway. Check which
     playbook matches instead.
   - List only the detectors that may blackhole, and set `blackhole.leased: true`
     with rustbgpd. Without it, their blackholes are unleased and outlive their
     TTL while prefixd is down.
5. Stop **all** controllers on the migrated database, standby ones too, and keep
   them stopped: a standby still renews the lease, and the fence does not see a
   controller on another database. Then put the prepared configuration in place.
6. Start one 0.30.0 controller on the restored database at once. Within the
   remaining lease, the rules that it knows stay. If a rule is unknown, it exits:

   ```text
   Error: configuration error: the speaker holds FlowSpec rules under injection owner <owner> that this controller's ledger neither desires nor is withdrawing (for <prefixes>); another controller with POP <pop> may be using this speaker. Stop it, or let its lease expire
   ```

   For a leased blackhole it says `holds routes`. Stop it, and make sure that no
   other controller runs. A refused start does not renew the lease. Wait until
   the rustbgpd log shows `injection lease expired; withdrew the owner's routes`,
   by default about 60 seconds after the last renewal. This removes **all**
   leased rules of that owner. Start 0.30.0 again at once; it announces the
   restored rules whose TTL has not passed. Do not change the owner or turn the
   lease off.
7. Compare rules, deadlines and pending withdrawals on the speaker with the
   migrated database, blackholes too. 0.30.0 announces rules again that were
   withdrawn after the backup, and a rule that was renewed or extended since ends
   at its old deadline. Withdraw what should not be there, and create the rules
   from step 2 that are still needed.
8. Revoke every token again that was revoked after the backup, and create the
   missing ones.
9. Allow the detectors again, one by one.

This order was tried on 2026-12-24 with Compose, rustbgpd 0.88.0 and PostgreSQL
16.16, without a router. When step 2 was left out, as after a crash, 0.30.0
refused to start, the lease ended 60 seconds after the last renewal, and the
known FlowSpec rules were gone for about 35 seconds. The second start brought
them back.

If you later start the new controller on the migrated database again, it also
refuses to start while the speaker holds a leased rule that only 0.30.0 knows.
Withdraw that rule in 0.30.0 first, or let the lease end. Never delete a rule on
the speaker by hand while a controller runs.

Detectors and scripts that read the ban status see a new value, `paused`. Treat
it as received and not acted on; do not resend it. An older `prefixdctl` and
dashboard ignore the new health field. An older dashboard shows the new outcome
as "Outcome not recorded".

## Earlier releases

Upgrading from 0.29.1? Follow [v0.29.1 → 0.30.0](#v0291--0300). It requires
rustbgpd v0.88.0; upgrade the speaker first. Migration 028 is one-way and needs
every controller on the database stopped, and the controller refuses
`timers.quiet_period_after_withdraw_seconds`.

Upgrading from 0.29.0? Follow [v0.29.0 → 0.29.1](#v0290--0291). It fixes a crash,
so upgrade soon. There is no migration.

Upgrading from 0.28.0? Go [straight to 0.29.1](#v0280--0291). Skip 0.29.0.
Migration 027 still requires one maintenance window with every controller on
the database stopped. Without SSO, follow steps 1 to 4.

Upgrading from 0.27.0? Follow [v0.27.0 → 0.28.0](#v0270--0280) first.
It orders the configuration, database and detector changes for one maintenance
window. The shared bearer token is removed, so stage the detector scripts and
token-file paths before the window, then create tokens after migration.

Upgrading a v0.26.0 deployment? Follow
[v0.26.0 → 0.27.0](#v0260--0270); it gives the order of the steps from the
sections below. From v0.25.0, follow [v0.25.0 → 0.26.0](#v0250--0260) first;
from v0.24.0, [v0.24.0 → 0.25.0](#v0240--0250) before that; from v0.23.1,
[v0.23.1 → 0.24.0](#v0231--0240) before that.
From v0.23.0, follow [v0.23.0 → 0.23.1](#v0230--0231) first; from v0.22.1,
[v0.22.1 → 0.23.0](#v0221--0230) before that; from v0.22.0,
[v0.22.0 → 0.22.1](#v0220--0221) before that; from v0.21.0,
[v0.21.0 → 0.22.0](#v0210--0220) before that; from v0.20.0,
[v0.20.0 → 0.21.0](#v0200--0210) before that; and from v0.19.1,
[v0.19.1 → 0.20.0](#v0191--0200) before that.

## Schema version 27

Migration 027 runs at startup on every deployment, whether or not you
configure SSO. It adds the tables for optional [directory sign-in](oidc.md) and
drops the foreign key from `notification_preferences` to `operators`, so
preferences can belong to a local or a directory account. The `operators` table
does not change. Existing accounts, preferences, local sessions and API tokens
are kept. The migration briefly locks `notification_preferences` and
`operators`, within the usual migration lock timeout.

**Upgrade with every controller stopped.** This upgrade is one-way, and a rolling
upgrade is not safe. An older controller cannot read the new session tables, and
its account deletion does not protect the last local Admin or remove the
account's notification preferences. Follow the ordered
[v0.28.0 → 0.29.1](#v0280--0291) procedure: it checks for breaking changes
first, then stops every controller, takes the final backup and starts the new
release.

**Plan for the lease.** Count the whole stop against the remaining lease, from the
first controller's shutdown until each new controller first extends its lease. That
includes the backup, install, migration and startup. If it takes longer than the
remaining lease, rustbgpd withdraws the leased rules until a controller adds them
again. Unleased rules, including every GoBGP rule, can outlive their TTL during the
stop. [Controller restart](#controller-restart) explains how much lease can remain.

To roll back, follow [rollback and downgrade](#6-rollback-and-downgrade) with
the final backup taken after every controller stopped. Restoring it brings back
access removed after it was taken, and removes any directory accounts and their
audit IDs. **Do not use an earlier backup.** It can also bring back mitigations
that were withdrawn after it was taken. Restore the whole database, because a
deleted directory account's protection depends on the `oidc_sign_in_order`
sequence as well as its tables. If you restore or copy the tables without it,
an old sign-in could work again.

## Listener, API and startup changes

These changes apply to every deployment, with or without SSO:

- With no CA certificates, mitigation and local sign-in still work, and so does
  `prefixdctl` with an `http://` API. Startup and `--check` refuse to run only if
  rustbgpd uses `https://`, or scrubbers are enabled and their readiness client
  cannot be built. See
  [what stops without CA certificates](deployment.md#what-stops-without-ca-certificates).
- A request body has 30 seconds in total to arrive, starting when the controller
  first reads it. After that, the request gets `408` and nothing is accepted. Give
  any custom detector a retry for `408` that sends the same event ID. Reinstall the
  bundled FastNetMon script to get this.
- **Match your proxy timeout to the dashboard API deadlines.** The dashboard
  now ends API requests after 60 seconds by default, 60 seconds plus 3 seconds
  per bulk-withdrawal target, up to 290 seconds, and 70 seconds for alert
  destination tests. The shipped nginx configuration gives `/api/prefixd/` and
  `/v1/` a 600-second read timeout. If you keep your own nginx or proxy
  configuration, add the `/api/prefixd/` location with a 600-second read
  timeout; otherwise large bulk withdrawals are cut off after the proxy's
  60-second default and shown as unknown. Splitting the WebSocket route is
  optional for your own configuration. See
  [HTTPS via nginx](deployment.md#https-via-nginx-recommended-for-production).
- A new connection must send its first complete request head within 10 seconds
  of the TLS handshake, or of connecting over plain HTTP. An HTTP/1 connection
  that idles 120 seconds between requests, or takes that long to send a request
  head, is closed. A probe or script that opens a connection and waits before
  sending must change. A client with an unbounded connection pool, such as a
  Python `requests.Session`, needs a pool idle timeout under 120 seconds, or a
  retry only where a resend is safe. See
  [connection timeouts](../reference/configuration.md#connection-timeouts) and
  [retrying after a connection error](../reference/api.md#retrying-after-a-connection-error).
- Over HTTP/1, a response sent before the request body was fully read now includes
  `Connection: close`, and the connection closes. Clients must open a new one. This
  includes early errors and requests with unread bodies, including empty chunked
  bodies sent to routes that never read them. See
  [connection reuse](../reference/api.md#connection-reuse).
- Compose gives the controller 65 seconds to stop, up from 35. After the
  30-second drain, the listener gives open connections up to 30 seconds over
  plain HTTP as well as HTTPS. If you raised `shutdown.drain_timeout_seconds`
  or set your own `stop_grace_period` or systemd `TimeoutStopSec`, make the
  stop timeout longer than the drain plus 30 seconds. See
  [shutdown](../reference/configuration.md#shutdown).
- A request with no credential now gets `401` before its body, query or path values
  are checked. If any of those are also invalid, it no longer gets that error.
  Password sign-in and webhook routes still read the body first.
- Creating an operator or API token, or changing a password, returns `401` if the
  session ended before the change was saved.
- `DELETE /v1/operators/{id}` returns `409` for the last local Admin, even when two
  deletes run at once.
- Every password sign-in now gets a new session ID, including when it replaces an
  existing session.
- The controller now retries expired-session cleanup after a database error.
  Before, one error stopped it until the next restart.
- The dashboard's proxy error log now has only `Proxy request failed:` and a known
  error code. Update any log rule that matches `Proxy error:`.
- `POST /v1/signals/fastnetmon` reads a payload with `alert_scope: "hostgroup"`
  as a FastNetMon Advanced total-hostgroup alert, and refuses any scope other
  than `host` or `hostgroup` with `400`. Before, such a payload with an `ip`
  became a host event under `fastnetmon-hostgroup`. Send host alerts with
  `alert_scope: "host"` or without it. See
  [carpet bombing and prefix events](detectors/fastnetmon.md#carpet-bombing-and-prefix-events).

## TLS 1.3 on the native HTTPS listener

The native HTTPS listener (`http.tls`) now accepts only TLS 1.3, with key
exchange limited to X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024 and P-384.
Plain X25519 and P-256 key exchange are refused. It negotiates post-quantum key
exchange with any client that prefers it; other TLS 1.3 clients use P-384. See
[native TLS policy](../reference/configuration.md#native-tls-policy). Before
upgrading, find every client that connects to it directly: detector scripts
such as the FastNetMon notify script, `prefixdctl`, monitoring probes and
automation. Each needs TLS 1.3 and either ML-KEM or P-384, for example curl or
another client linked against OpenSSL 1.1.1 or later with its default groups.
TLS 1.2 clients fail the handshake, and so do clients limited to X25519 and
P-256. Replace P-256 listener, CA and client certificates with P-384 ECDSA or
RSA-3072 ones; prefixd still accepts P-256 certificates. To find
them after the upgrade, enable
`RUST_LOG=info,prefixd::api::https=debug` and look for `TLS handshake failed`.
This also brings back the [library warnings](../reference/configuration.md#observability)
that are hidden by default, so restore the previous value afterwards.
A reverse proxy that terminates TLS keeps its own policy; this change affects
only the proxy's own connection to prefixd if that uses the native listener.

## TLS 1.3 on the rustbgpd client

With an `https://` `bgp.rustbgpd.endpoint`, prefixd now connects with TLS 1.3
only, using the same key exchange groups as prefixd's HTTPS listener. A direct
connection negotiates X25519MLKEM768 with rustbgpd v0.88.0. The v0.88.0
listener still accepts P-384 from clients without ML-KEM. A classical-only
TLS-terminating proxy must support P-384. A
proxy, load balancer or TLS terminator between prefixd and rustbgpd that
offers only TLS 1.2, or only X25519 and P-256, fails the handshake, and the
controller does not start. Before upgrading, check from the controller host:

```bash
openssl s_client -tls1_3 -groups P-384 -connect speaker.example:50051 </dev/null
```

Use the host and port from the endpoint. The output must include
`Server Temp Key: ECDH, secp384r1` and `New, TLSv1.3`. A TLS 1.2-only endpoint
fails with `alert protocol version`, and one without P-384 with `alert
handshake failure`. Unix socket and loopback `http://` endpoints are
unaffected. Also check that `ca_cert_path` and the client certificate file each
hold at least one valid PEM certificate; a file without one now fails
`prefixd --check` and startup with `invalid rustbgpd TLS configuration`. See
[outbound connections](../reference/configuration.md#outbound-connections).

## The rustbgpd client trusts only `ca_cert_path`

With an `https://` `bgp.rustbgpd.endpoint` and `ca_cert_path` set, prefixd now
trusts only the CAs in that file and no longer loads the system CA store. A
speaker whose certificate chains to a public CA, or any CA other than the ones
in `ca_cert_path`, no longer connects, and the controller does not start.
Before upgrading, check from the controller host:

```bash
openssl s_client -verify_return_error -CAfile /etc/prefixd/credentials/server-ca.pem -no-CApath -connect speaker.example:50051 </dev/null
```

Use your `ca_cert_path` and the host and port from the endpoint.
`-no-CApath` stops OpenSSL 1.1.1 from also trusting the system CA directory,
so the check trusts only the file, as prefixd does. The output
must include `Verify return code: 0 (ok)`; a speaker that requires a client
certificate may close the connection after that line. If verification fails
with `unable to get local issuer certificate`, either point `ca_cert_path` at
the CA that issued the speaker's certificate, or unset `ca_cert_path` to trust
the system CA store. If the controller fails to start anyway, its error names
the cause: `rustbgpd connection to <host:port> failed: TLS handshake failed:
unknown CA: ...` means this check, `name mismatch` means the certificate does
not cover the endpoint host, and `no common protocol version` or `the server
refused the handshake` points to the TLS 1.3 check above. See
[connection errors](../reference/speaker-backends.md#connection-errors) for
every cause. Without `ca_cert_path`, nothing changes. With it set, the
controller no longer needs any system CA certificate for this connection. A
replaced CA file takes effect when the controller restarts. See
[remote mTLS](../reference/speaker-backends.md#remote-mtls).

## sqlx 0.9 and Rust 1.94

prefixd now uses sqlx 0.9.1, which requires Rust 1.94. Source builds need
Rust 1.94.0 or later; run `rustup update stable` before building. Containers
need no Rust change, because the controller image already builds with a newer
pinned toolchain. The connection changes below still apply to them. The schema does not change, no migration runs, and existing
dashboard sessions stay signed in.

sqlx 0.9.1 also changes how it reads the libpq environment and `.pgpass`.
These apply to every connection method, including a plain `postgres://` URL in
`storage.connection_string` or `DATABASE_URL`, because sqlx reads the `PG*`
environment variables first and lets the URL override them:

- **`.pgpass` passwords are unescaped.** When the connection has no password,
  from the URL or `PGPASSWORD`, sqlx reads the file `PGPASSFILE` names, or
  `~/.pgpass`, and matches it against the host name. sqlx 0.8 took the password
  field literally. sqlx 0.9.1 reads `\:` as `:` and `\\` as `\`, as libpq does,
  and drops a backslash before any other character. A password that contains a
  backslash and was written for sqlx 0.8 changes; one written for libpq already
  works.
- **An IP address in `PGHOSTADDR` is now the address prefixd connects to.**
  sqlx 0.8 used `PGHOSTADDR` only as the host when the URL had none, so a URL
  host replaced it. sqlx 0.9.1 follows libpq: an IP address in `PGHOSTADDR` is
  dialed in place of the URL host or `PGHOST`, even when the URL names a host.
  The host name from the URL or `PGHOST` is still the name the TLS handshake
  verifies, and the name looked up in `.pgpass`. For example, with the URL host
  `db.example.net` and `PGHOSTADDR=203.0.113.10`, prefixd now connects to
  `203.0.113.10` and verifies the certificate for `db.example.net`.
- **A `PGHOSTADDR` that is not an IP address is silently ignored.** sqlx 0.8
  connected to it when the URL had no host. sqlx 0.9.1 then connects to
  `PGHOST`, or, if that is unset, to a local Unix socket or `localhost`, with no
  error. A `hostaddr` URL parameter that is not an IP address fails at startup
  instead.
- **IPv6 literal hosts are handled throughout,** such as
  `postgres://prefixd:password@[2001:db8::10]:5432/prefixd`, including the
  name passed to the TLS handshake.

Before upgrading, check the controller's environment, such as the systemd unit,
the Compose `environment` and any wrapper script, for `PGHOSTADDR`, `PGHOST`
and `PGPASSFILE`. Remove a `PGHOSTADDR` you did not mean to dial, and move a
host name in it to `PGHOST` or the URL. If the controller can read a `.pgpass`
file, check its password fields for backslashes and write them as libpq
expects. The shipped Compose files set none of these variables.

An `infinity` or out-of-range timestamp in a row still fails the request or
command with a database error. The message now reads `Postgres TIMESTAMP out of
range` instead of `outside the supported finite range`; update any log rule that
matches the old text.

Secrets that sqlx can log while reading `.pgpass` or connection URL parameters
stay out of the log, as before. See
[observability](../reference/configuration.md#observability).

## Dashboard session lifetime

A password session now ends after 7 days without a request, or 30 days after
its sign-in, whichever comes first. Earlier releases ended it 7 days after
sign-in even while it was in use, because a request did not extend it. Neither
limit is configurable.

Every signed-in request counts, including the dashboard's own periodic
refreshes, so a dashboard left open on screen stays signed in until the 30-day
limit. Sign out of a shared or unattended screen. A directory (SSO) session
still ends at its grant deadline, `http.auth.oidc.max_session_seconds` after
sign-in.

No configuration change is needed, and the schema does not change. A session
signed in before the upgrade keeps its 7-day expiry, because it has no recorded
sign-in time, and gets the new limits at its next sign-in. A script that signs in with
curl should save cookies as well as send them (`-c` and `-b` on the same file),
so it keeps the session's refreshed cookie.

## Interrupted detector bans

Migration 026 adds a nullable internal admission POP to `events` without
rewriting existing rows. New detector bans retain their admitted mitigation IDs
atomically and can resume an interrupted attempt with the same event ID on the
original POP. Another POP returns a scope-conflict `409` without a recorded
outcome; use different IDs for separate intended admissions on different POPs.
The schema version becomes 26. Stop every older controller before migration
and keep it off the upgraded database; v0.27.0 has no
newer-schema guard. Follow the
[database downgrade procedure](#database-schema-version-and-downgrade).

An older incomplete or failed attempt may have extended a mitigation before
its outcome was recorded, then lost that association to a later extension.
Its retry now returns `409` with `historical ban admission outcome is unknown`.
Inspect the original event, current mitigation and audit history before
authorizing a new admission with a new event ID. The upgrade does not fabricate
an outcome or replay historical events. Completed outcomes retain ordinary
deduplication.

A current ban with no admitted IDs remains retryable while an earlier withdrawal is
pending. Alertmanager and generic webhook notifications return `503` for
retryable failures such as unavailable storage. An `internal_error` item
alone now returns `200`: alert on `failed` and check the controller log.
Resending cannot repair an unreadable stored event. A resend
deduplicates successful items and retries unapplied ones when event IDs are
stable. Configure `fields.source_id` on generic webhooks for that guarantee;
a ban without an ID is evaluated as a new event on every resend.

Install `jq` on each FastNetMon host before reinstalling the bundled script.
It refuses to send without `curl` and `jq`. It no longer treats every same-ID
`409` after a connection error or `503` as delivery success: it requires a
successful curl completion and a valid JSON response with a recorded admitted
outcome and complete mitigation UUIDs, and logs `INTENT_RECORDED`.
Refused or interrupted outcomes remain errors. This log proves historical local
intent only; inspect mitigation and export evidence for current enforcement.

## Check for a release

<!-- The advisory check reads level-three headings of the form “vX.Y.Z → X.Y.Z”.
Keep old anchors, but start a superseded procedure's first paragraph with “Skip ”. -->

In **Settings → System**, choose **Check for updates**, or run
[`prefixdctl update check`](../reference/cli.md). Both compare the controller's
reported version with the latest stable release on GitHub. They do not check
the dashboard, CLI or speaker version. A matching number does not prove that
you run a release build: `main` and the `latest` image tag follow development.

Only the browser or CLI contacts GitHub, and only when you ask. It reads the
public release metadata from `api.github.com` and, for a newer release, the
current guide from `raw.githubusercontent.com`. It sends neither controller
credentials nor version numbers to those sites. The browser does send the
dashboard origin (scheme, host and port). Use the CLI if you prefer not to
share it. If those requests are blocked, compare your version with the
[release notes](https://github.com/lance0/prefixd/releases)
and use a local copy of this guide.

Follow the linked procedure for your starting version. If there are several
steps, finish and verify the first before continuing. If the check cannot
find a documented path, review the intervening releases manually. Never
assume a direct jump or a rolling upgrade is safe. For example, going from
[0.28.0 to 0.29.1](#v0280--0291) requires a coordinated stop for migration
027; [0.29.0 to 0.29.1](#v0290--0291) does not.

The check neither verifies release signatures nor installs anything. Before
restarting, back up the database, drain diversions and check whether leased
rules could lapse while the controller is down.

## Verify before upgrading

### First download of prefixdctl

The first download still trusts this guide and the
[download script](../../scripts/first-download.sh) it links to. Save that
script from the same trusted checkout, not from the unverified release.
On Linux x86_64 or arm64, use a directory only you can write to whose path
has no colon or newline. Install `curl`, `jq`, GNU coreutils and `tar` with
gzip. The script uses cosign 3.1.6 on `PATH` or, if absent, its pinned image
through local Docker. A different cosign version stops the check. It needs
direct HTTPS access to GitHub, GHCR and Sigstore; proxy variables are ignored.
The Docker verifier uses the default local socket; for rootless Docker,
another context or SELinux enforcing mode, install cosign 3.1.6 on the host.
See [Verify an upgrade](../reference/cli.md#verify-an-upgrade).

```sh
sh /path/to/first-download.sh v0.32.0
```

Replace `v0.32.0` with the exact target tag. The script checks the release
signature, workflow, version and architecture-specific archive digest before
extracting `./prefixdctl`. It never runs the download or replaces an existing
`prefixdctl`. Use a new directory or move the previous binary aside first.

### Check the upgrade

`update verify` first shipped in 0.31.0. Builds through 0.31.1 require host
cosign even if the download used Docker. Current builds also support the
pinned image. For the full release check, see
[Verify a signed release](#verify-a-signed-release).

From your Compose checkout, run the check before editing `.env`, pulling
images, staging replacement Compose files or stopping services. Run the newly
downloaded file by its full path, because a bare `prefixdctl` may be an older
copy on `PATH`. For example, to check the first signed release:

```bash
/path/to/prefixdctl --token-file .prefixd/cli.token update verify \
  --to v0.30.0 --from-version 0.29.1
```

Expect `manual only` (exit 7) for this path. The target signature and tag can
verify even though 0.29.1 has no signed source manifest. Check any unknown
or drifted host facts separately. The plan prints the signed image digests
and links each step, including preflight and the final backup, to the guide
section for that step; it changes nothing. **Stop** on `refused` (also 7),
`incomplete verification` (8) or an error. See the
[CLI reference](../reference/cli.md#verify-an-upgrade) for offline trust files
and JSON output.

For [0.29.1 → 0.30.0](#v0291--0300), upgrade rustbgpd to 0.88.0 first
if you use it. Migration 028 runs before the speaker check. Stop every
controller sharing the database and verify the final backup before starting
0.30.0. Do not roll back by starting 0.29.1 against schema 28. The CLI
does not replace the release asset and registry checks below.

## Verify a signed release

Releases that publish `prefixd-release-manifest.json` also publish
`prefixd-release-manifest.sigstore.json`. The manifest binds the version, tag
and source commit to the controller and dashboard image index digests, the
supported platforms, the tarball and SBOM digests, the rustbgpd minimum and
each qualified upgrade path.

Run the check from a trusted checkout (not a script downloaded alongside the
candidate release). Unlike `prefixdctl update verify`, the release script
calls host cosign directly. It requires **Python 3.11 or newer**,
**`gh`** (GitHub CLI), **`cosign` 3.1.6** (see the official
[Sigstore cosign installation guide](https://docs.sigstore.dev/cosign/system_config/installation/)),
and **Docker Buildx** (plus `jq` if you extract the verified image digests from
the manifest). Verify the signature and the exact `X.Y.Z` image digests before
installing anything:

```bash
set -eu
tag=${1:?provide the target release tag}
installed=${2:?provide the installed version without v}
version=${tag#v}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download "$tag" --repo lance0/prefixd --dir "$work"
commit=$(gh api "repos/lance0/prefixd/commits/refs/tags/$tag" --jq .sha)
scripts/release-manifest.py verify-release \
  --manifest "$work/prefixd-release-manifest.json" \
  --bundle "$work/prefixd-release-manifest.sigstore.json" \
  --tag "$tag" --version "$version" --commit "$commit" \
  --assets "$work" --check-registry --from-version "$installed"
```

For a fresh install with no prior version, omit `--from-version "$installed"`.
The command must print `signature ok`, `registry ok` for both images, and
`release manifest verified for <tag> at <commit>`, exiting `0`. If any tool is
missing (for example `could not run cosign: No such file or directory`), install
the missing tool and rerun; never bypass verification.

The check refuses a missing manifest, a signature from another repository or
workflow, a tag that resolves to another commit, a changed image digest, a
platform mismatch and a missing migration fact. Install from the manifest's
image digests, not from a version tag. Do not install
from `latest`, `main`, a short commit tag, a `staging-` tag or the moving `X.Y`
alias. See
[Release manifest](../reference/release-manifest.md) for the schema, trust
root and rotation.

Releases through v0.29.1 predate the manifest. They are not treated as signed,
and there is no unsigned fallback for them; follow the instructions that
shipped with that release.

## General Principles

**Linux architecture.** Releases through v0.29.1 are amd64 only. For newer
[images](deployment.md#image-publication-and-selection), Docker selects
linux/amd64 or linux/arm64 from the same tag. For a binary install, verify
`SHA256SUMS` and use `prefixd-linux-amd64.tar.gz` on `x86_64` or
`prefixd-linux-arm64.tar.gz` on `aarch64`. Keep a rollback build that runs
on the host. CI tests the rustbgpd Compose quickstart on arm64, not router
interop.

`guardrails.max_lifetime_seconds` is optional and defaults to no total cap.
If configured, its nonzero value bounds ordinary FlowSpec expiry from the saved
row's original creation across new admissions, detector refreshes and operator
extensions. Apply it on controller restart. Existing expiry is not shortened;
over-cap increases are refused and unchanged horizons remain no-ops. Review
detector TTLs before enabling it. This does not cap blackholes or add a remote
speaker deadline. An older controller ignores this setting, so downgrading removes
the protection; drain affected rules or accept that policy change explicitly.

- **Database migrations run automatically** on startup, and only the versions
  the database has not recorded. A release that adds a migration is one-way,
  and its notes state whether a rolling replacement is safe. See
  [database schema version and downgrade](#database-schema-version-and-downgrade).
  Legacy speaker state also requires the explicit ownership adoption below
  before the upgraded daemon starts.
- Review configuration and ownership changes before upgrading; new defaults do
  not establish downgrade compatibility.
- PostgreSQL retains mitigation intent. Reconciliation checks eligible intent
  after restart; stored Active status does not prove router enforcement.
- A leased restart re-adds every leased rule. Through 0.29.0 each one logs
  `lease re-add` and, in enforced mode, raises the repair counter, even if the
  speaker had lost or changed it, so neither shows a loss across the restart. To
  find a lapsed lease on those releases, see
  [lease re-adds and repairs](#lease-re-adds-and-repairs).
- The independent speaker can retain rules while prefixd is stopped. Application
  TTL cleanup pauses until the controller resumes.
- **Upgrade without changing `mode`.** Start the upgraded binary in the mode the
  old one ran, and switch modes only in a later restart; see
  [mitigation origin mode](#mitigation-origin-mode).
- **Always back up the database** before upgrading.

## Detector events without destination ports

UDP/TCP detector police rules no longer substitute a service's `allowed_ports`
when the event contains no destination ports. New rules match the victim and
protocol without a destination-port component. This includes bans from the
bundled FastNetMon script and covers floods to ports outside the service list.
It also rate-limits legitimate traffic of that protocol to the victim.

Review police rates before upgrading. If portless policing is unacceptable,
set the playbook's `require_top_ports: true` and use a detector that reports
destination ports; portless events then match no playbook. UDP/TCP detector
discard without destination ports is refused, so it cannot silently become a
protocol-wide discard. Prefix TCP police still requires ports. Explicit
manual rules, ICMP, blackholes and multi-rule source-port matches are unchanged.

Stored rules retain their original matches until expiry or withdrawal. Review
and withdraw an ineffective old service-port rule when replacing it; installing
the new binary does not rewrite active rules. Reported event ports still
intersect `allowed_ports`, and a nonempty event list with no allowed match is
refused. See [allowed ports](../reference/configuration.md#allowed-ports).

## Password hashes in earlier debug logs

Earlier releases wrote operator password hashes in login diagnostics when
`debug` logging was enabled. This release redacts those values. Treat retained
copies of those logs as credentials: restrict access and reset affected
operators' passwords using an Admin session. Changing a password also invalidates
that operator's existing sessions. Upgrading does not remove old log copies.

## Leased mitigation outage alert

Update and reload the bundled `grafana/prometheus-alerts.yml` in Prometheus,
and route `PrefixdLeasedMitigationsAtRisk` to the on-call operator. The rule
uses two new controller metrics and needs the upgraded controller. Keep the
scrape job named `prefixd`, with a stable `instance` per target and the shipped
15-second scrape and evaluation intervals. The alert distinguishes leased
intent from unleased rules and warns about failed scrapes or overdue renewal;
it does not prove router enforcement. See [availability alerts](grafana.md#availability-alerts)
for its one-hour outage lookback and notification timing limits.

## Library warnings from clients

Through 0.29.0, a client that could connect directly to the controller's
listener could fill the log without credentials. The HTTP/2 library logged a
warning for each unrequested PING reply, and the TLS library for each malformed
handshake. With the shipped Compose stack, clients connect to nginx instead,
which does not pass these on.

From 0.29.1, the default filter hides these warnings, but **`RUST_LOG` replaces
the default**. The earlier Compose file and systemd unit set it, so update your
copy:

- **Compose:** use the new `docker-compose.yml`, or change `RUST_LOG` in yours,
  then recreate the controller.
- **systemd:** install the new
  [`prefixd.service`](../../dist/systemd/prefixd.service), run
  `sudo systemctl daemon-reload` and restart prefixd. Check any drop-in and
  `/etc/default/prefixd` for a `RUST_LOG` of their own.
- **Otherwise:** unset `RUST_LOG`, or use the filter in
  [observability](../reference/configuration.md#observability). A custom
  `log_level` with per-target directives needs the same targets.

## Lease re-adds and repairs

After a controller restart against rustbgpd, prefixd sends every leased rule and
blackhole route again. In dry-run mode it only logs them: it sends nothing and
leaves both counters below alone. Through 0.29.0 each one raised
`prefixd_reconciliation_repairs_total` and logged `reason` `lease re-add`,
whether the speaker still held it, had lost it or held a different one, so
neither shows a loss across a restart. On those releases, look for
`speaker provides the injection lease` in the log of each start: a `generation`
field of `None` with leased rules active means the lease had lapsed and rustbgpd
had withdrawn them. Comparing the speaker's rules before and after
shows only what differs now, not a rule that was lost and sent again.
[Step 3 of the direct upgrade](#3-check-after-the-upgrade) has both checks.

From 0.29.1, prefixd classifies each one by what the speaker held when prefixd
read it, so a rule lost across a controller restart shows as a warning and a
repair:

| Speaker held | Counter | Log |
| --- | --- | --- |
| The same rule, unchanged | `prefixd_lease_readds_total{status}` | Info, `reason` `lease re-add` |
| No such rule | `prefixd_reconciliation_repairs_total{status}` | Warning, `reason` `missing` |
| A different action or attributes | `prefixd_reconciliation_repairs_total{status}` | Warning, `reason` `action_drift`, or `drift` for a blackhole route |

A controller restart while the speaker keeps running and the lease stays live
should leave the repair counter at `0`. Remove any allowance for restarts from
alerts on it. A speaker restart or a lapsed lease loses the rules, so the repair
counter still rises then. Both counters start at `0` with the controller process.

An alert on `prefixd_reconciliation_repairs_total{status="error"}` no longer sees
a failed re-add of a rule the speaker still holds. Add
`prefixd_lease_readds_total{status="error"}` to it; until a later re-add
succeeds, the pass also counts in
`prefixd_reconciliation_runs_total{status="error"}`.

## Rate-limit warnings

Through 0.29.0, every request refused by the
[rate limiter](../reference/api.md#rate-limiting) logged a `rate limit exceeded`
warning. The limiter runs before authentication, so a client without credentials
could fill the disk. From 0.29.1, prefixd logs the first refusal in a request
class at once, then at most one line per class every 60 seconds.

- A `suppressed` field has the number of refusals in that class since its
  previous line that logged nothing. The other fields keep their names, but
  `client` is now only the client of the one request that caused the line.
- `SSO sign-in failed` with `reason` `rate_limited` follows the same limit and
  has the same field. Other sign-in failures still log one line each through
  0.29.1; see [sign-in failure warnings](#sign-in-failure-warnings) for later
  releases.
- Do not count log lines to measure refusals, and do not use them to list or
  block client addresses. Alert on
  `rate(prefixd_http_rate_limited_total[5m])`, which counts every refusal by
  `class`. No metric has the client address; use a firewall or proxy log for it.

The log of an earlier release stays on disk until its container is recreated, or
until a size limit on the container log or the journal removes it. See
[log size](deployment.md#log-size) for limits that cover all services.

## Sign-in failure warnings

Through 0.29.1 only rate-limited SSO warnings were sampled. Now all failures
before ID token validation share one warning every 60 seconds per controller,
stage, reason and standard OAuth error. The warning about unusable signing
keys has a separate window. ID token, role, grant and session failures still
log individually. If saving a new SSO session fails after the callback,
look for `stage=session`, `reason=session_store` instead of `request` and
`http_status`. The success line now waits for that save.

Invalid local credentials now produce `password sign-in failed` at most once
a minute, even at the default log level. `client` is the TCP peer of the
sampled request, often a proxy. Attempted usernames no longer appear at debug
level.

Check alerts that count log lines. `suppressed` counts skipped warnings since
the previous line across all clients. Without another failure the last count
never appears. Neither these warnings nor HTTP `4xx` totals give an exact
count of invalid passwords. See [failed sign-ins](oidc.md#failed-sign-ins).

## Unknown configuration keys

Earlier warnings said the next release would refuse ignored keys. No such
change is scheduled. If you match log messages, use `unknown configuration
key ignored` without the old suffix. Run the check before restarting and
correct or remove ignored keys so your settings take effect:

```bash
prefixd --check --config /etc/prefixd
```

Each line names the file and the full key path:

```text
/etc/prefixd/prefixd.yaml: unknown key `guardrails.max_port`; ignored
```

Startup and reload log the same keys as warnings. Only key paths are reported,
never values. Sections that already reject unknown keys, such as the keys
directly under `bgp`, `blackhole` and `playbooks.yaml`, stop startup in this
release, so a deployment that starts today has none there. See
[unknown keys](../reference/configuration.md#unknown-keys) for the exact list,
and [configuration validation](../reference/configuration.md#validation) for the
Compose one-liner and what the check skips.

## Compose database password

`docker-compose.yml` no longer falls back to the published password
`prefixd_secret`. Every Compose command, `up` and `config` included, refuses
to run until `POSTGRES_PASSWORD` is set, naming the variable.

PostgreSQL keeps the password its data volume was created with. If `.env`
already sets `POSTGRES_PASSWORD`, there is nothing to do; do not add a second
line. Otherwise, before upgrading an existing Compose deployment, add that
password to `.env` in the repository root, readable only by you:

```bash
touch .env && chmod 0600 .env
# The old default, if POSTGRES_PASSWORD was never set; otherwise your value.
printf 'POSTGRES_PASSWORD=%s\n' prefixd_secret >> .env
docker compose --profile rustbgpd config --quiet
```

A `POSTGRES_PASSWORD` exported in your shell overrides `.env` for every
Compose command; keep it unset, or set to the same value. Do not expect
`scripts/compose-bootstrap.sh env <profile>` to set an existing stack's
password: it refuses when a PostgreSQL volume exists, or when it cannot list volumes,
because a new random password would lock the controller out of its database.
A controller that cannot authenticate to PostgreSQL cannot start, and with leased FlowSpec its rules lapse within one
lease while it is down.
To retire `prefixd_secret`, change it in the database with `ALTER ROLE prefixd
PASSWORD ...`, then in `.env`, then recreate the controller.

## Compose release pins and healthchecks

`docker-compose.yml` now defaults the controller, initializer and dashboard
images to the release tag, and `scripts/release-prepare.sh` moves those
defaults with each version. A fresh checkout therefore runs the release, not a
main build.

A deployment that intentionally follows main must keep
`PREFIXD_IMAGE=ghcr.io/lance0/prefixd:main` and
`PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:main` set before any
`pull` or `up`. Without them, the next pull switches to the release pinned in
the checkout. If the running controller already applied a newer schema from a
main build, the release refuses to start because the database is newer than the
binary. Revert the override only after moving to a release that includes that
schema.

Both controller profiles define a `/v1/ready` healthcheck. A standby or
draining controller answers `503`, so `docker compose ps` reports it unhealthy;
Docker does not restart it from that check. Load balancers and detector routing
should use the same endpoint, while `/v1/health` remains liveness.

The healthcheck sends plain HTTP to `127.0.0.1:8080` inside the container. If
you enable `http.tls` (with or without mTLS), or change `http.listen` to another
port or to an address that does not accept loopback connections, the check
always fails and Docker marks a working controller unhealthy. Override the
controller service's `healthcheck` in a Compose override file with a probe that
matches your listener, or turn it off with `healthcheck: {disable: true}`.

No service in `docker-compose.yml` waits for the controller to be healthy, so an
unhealthy controller does not hold back the others. `docker compose up --wait`
does wait for it: on a standby, or with a healthcheck that does not match the
listener, it exits with status 1 after about 80 seconds and leaves the
containers running. Use `up -d` without `--wait` to start a standby.

The nginx, PostgreSQL, Prometheus and Grafana services are pinned by version and
digest. Override them in a Compose override file when a deployment needs another
build.
Use matching version tags or digests for the controller and dashboard in a
controlled deployment.

## Compose container log limits

Since 0.31.0, `docker-compose.yml` sets Docker's `json-file` logging driver
with `max-size: "50m"` and `max-file: "4"` on every service (at most about
200 MB per service, or about 1.6 GB across all 8 services in a profile).

- **Who is affected:** Compose deployments whose Docker daemon uses a logging
  driver other than `json-file` (for example `journald`, `fluentd` or `syslog`).
  Naming `driver: json-file` in `docker-compose.yml` overrides the host daemon's
  default driver when containers are recreated.
- **How to check:** run `docker info --format '{{.LoggingDriver}}'`. If it
  prints `json-file`, no override is needed (and you can retire any custom
  `docker-compose.logging.yml` that only added those limits).
- **How to keep another host logging driver:** before recreating containers,
  add the `docker-compose.logging.yml` override file in
  [Log size](deployment.md#log-size) using `logging: !reset null` (requires
  Docker Compose v2.24.4 or newer) so both `driver: json-file` and its
  `max-size` / `max-file` options are removed (drivers such as `journald`
  refuse `max-size` and fail to start containers). Run the check in
  [Log size](deployment.md#log-size) (it needs `jq`); it must print no
  service names (`!reset null` and your own `!override` both pass).

Existing containers receive the new log configuration only when recreated. The
next plain `docker compose up -d` after updating the checkout recreates every
service, including PostgreSQL and the speaker. BGP sessions drop and the speaker
loses all its rules, leased or not, until prefixd announces them again. Routers
drop them too, unless they keep them for a time as
[Graceful Restart helpers](../reference/speaker-backends.md#controller-stop-and-failure-behavior).
Each recreated container's old logs are cleared. Plan a maintenance window.

## Source-bound ingest tokens

The shared bearer token is removed. Named, hashed, revocable API tokens replace
it ([ADR 034](../adr/034-source-bound-api-tokens.md)), and `credentials` mode
now covers operator sessions and API tokens. There is no bridge release: every
detector and automation needs a new credential when its controller is upgraded.

What changes:

- **Refused configuration.** `http.auth.mode: bearer` and
  `http.auth.bearer_token_env` are refused at startup, on reload and by
  `prefixd --check`:

  ```text
  `http.auth.mode: bearer` was removed in 0.28.0: set `credentials` and use API tokens; see docs/how-to/upgrading.md#source-bound-ingest-tokens
  remove `http.auth.bearer_token_env`: configuration keys removed in 0.28.0 are no longer accepted
  ```

  The speaker credential `bgp.rustbgpd.bearer_token_env` is unrelated and
  unchanged.
- **`PREFIXD_API_TOKEN` is not read.** If it is still set, startup logs a
  warning naming the variable, never its value, and starts normally;
  `prefixd --check` prints the same warning. Refusing would crash-loop the
  controller over a stale variable and drop leased mitigations.
- **The client variable is `PREFIXD_TOKEN`.** prefixdctl warns when only
  `PREFIXD_API_TOKEN` is set, and refuses a token together with a session
  cookie.
- **Tokens have scopes.** An `ingest` token reaches only the ingest routes and
  cannot read; `operator` and `admin` tokens reach what those roles reach,
  except identity management. See
  [API tokens](../reference/api.md#api-tokens).
- **Token checks need the database.** Every token request reads its current
  record so revocation takes effect on the next request. If the database is
  unavailable, `/v1/health/detail` and other protected routes return `503`
  (`credential store unavailable; retry`), with or without a session cookie.
  Treat this as an availability failure, not an invalid credential. In
  credentials mode, detailed health requires authentication; `/v1/health`
  remains public liveness and does not report database health.
- **Identity management needs a session.** Token management, operator create
  and delete, and password set or reset need a signed-in session; tokens,
  mTLS clients and `none` mode get 403. Automation that managed operators with
  the shared token, mTLS or `none` mode moves to `prefixdctl operators` on the
  local database or an Admin session. In `none` mode the dashboard's
  **Users** tab lists accounts without offering changes. In `mtls` mode the
  dashboard is unavailable, so manage accounts there with `prefixdctl operators`.
  **API tokens** is shown only to an Admin session.
- **Mitigate now is a manual mitigation.** The dashboard no longer posts
  events. Its Mitigate now action opens the manual FlowSpec rule form,
  prefilled from the playbook for the chosen attack vector, and creates the
  rule with `POST /v1/mitigations` as the signed-in operator, audited under
  that operator's username. The rule passes manual admission, not correlation,
  and no longer counts as a `dashboard` source. The shipped `correlation.yaml`
  drops its `dashboard` source.
- **Actor IDs.** Mitigations, acknowledgements, safelist entries and audit rows
  created with an operator or admin token record `token:<name>`, where the
  shared token recorded `bearer-token`. Update audit filters and dashboards
  that match `bearer-token`.
- **Bearer replaces the session.** A request with `Authorization: Bearer` is
  authenticated only by its token; its session cookie is ignored. Other schemes,
  such as proxy `Basic` auth, leave the session in charge.
- **Ingest is bound to the credential's source.** `/v1/events`, the batch
  route, every `/v1/signals/*` adapter and the corroborator accept an ingest
  token only for the source it is bound to, and an Admin (session, admin token,
  mTLS client or `none` mode) for any source. Operator sessions and operator
  tokens get 403 on every ingest route. A mismatched source gets 403 and writes
  no event, mitigation or audit row; one mismatched item refuses a whole batch.
  The FastNetMon adapter binds host alerts to `fastnetmon` and hostgroup alerts
  to `fastnetmon-hostgroup`, Alertmanager to `alertmanager`, a webhook adapter
  to its name. The blackhole and prefix allowlists, `min_sources`, source
  weights and corroborating mode all read the bound source.
- **Unban by victim.** A detector `unban` names the victim. prefixd withdraws
  the live mitigations for that victim on its POP that the bound source
  created, compared in canonical form, and answers `no_active_mitigation` when
  there are none. The unban's `event_id` no longer selects anything, and the
  statuses `not_found` and `ignored_no_event_id` are gone. Another source's
  mitigation for the same victim and manual mitigations are never touched. An
  unban with a vector other than `unknown` withdraws only that vector's
  mitigations, with UDP floods and amplification as one family; `unknown`,
  which FastNetMon unbans send, withdraws them all. The unban is stored with
  its POP, accepted targets and every immutable withdrawal intent in one
  transaction before any delete, and gets `503`, touching nothing, if it fails. A resend of an unban event ID the source
  already sent on that POP reuses those targets, so a replay cannot withdraw
  a later ban's mitigation; a resend naming another victim gets `409`. With
  correlation, only the source whose event met the threshold withdraws the
  mitigation by unban. The first delete that fails, whatever the error, stops
  the unban with `503` and the rest of its intents pending; a resend reuses
  them. A storage failure on the unban path is also `503`. A
  `mode: corroborating` source's unban is refused on every route, as its bans
  are, and stores nothing. Unbans with nothing to withdraw record the new event outcome
  `no_active_mitigation` rather than `withdrawn`, so event filters that
  counted them as `withdrawn` must add it. Alertmanager and webhook adapters report each unban as
  `withdrawn` or `no_active_mitigation` and answer `503` when one failed, so
  the sender resends; `withdrawn_noop` is gone.
- **Detector actor IDs.** Audit rows for detector-created mitigations, their
  refusals and detector unban withdrawals name the credential: `token:<name>`
  for an ingest token and `webhook:<adapter>` for an HMAC adapter, with the
  bound source in `details.source`. An Admin who posts an event is recorded as
  that Admin (`anonymous` in `none` mode, `mtls-client` under mTLS), not as
  the source it claimed. Filters that matched a source name in `actor_id`
  match `details.source` instead.
- **Webhook adapters.** In `correlation.yaml`, refused at startup, on reload
  and through `PUT /v1/config/correlation`:
  - `auth.type: none` outside `http.auth.mode: none`;
  - an HMAC adapter named in `blackhole.detector_sources` or
    `guardrails.detector_prefix_sources` without `fields.source_id`, so a
    replayed signed ban is a duplicate;
  - an HMAC adapter that maps `fields.action` without `fields.source_id`, so
    a replayed signed unban reuses its original targets. Map an ID field the
    detector sends, or stop mapping `fields.action`;
  - an HMAC `auth.secret_env` outside the `PREFIXD_WEBHOOK_` namespace, unset,
    or shorter than 32 bytes. Rename each secret variable, for example
    `RADWARE_WEBHOOK_SECRET` to `PREFIXD_WEBHOOK_RADWARE_SECRET`, in the
    controller environment and in `correlation.yaml` together.
- **Adapter names and replays.** A webhook adapter's name must match
  `^[a-z0-9][a-z0-9-]{0,63}$`, since it is the adapter's source. An adapter
  named in either allowlist refuses, with `400`, a payload in which any ban
  has no event ID, so a replayed signed ban cannot recreate a mitigation. An
  HMAC adapter refuses an unban with no event ID as that item's `error` and
  runs the rest of the payload. A disabled adapter skips the credential
  refusals until it is enabled.
- **Allowlist names.** `blackhole.detector_sources` and
  `guardrails.detector_prefix_sources` entries must match the token source
  pattern `^[a-z0-9][a-z0-9_-]{0,63}$`, so every allowlisted source is one a
  credential can carry.
- **Migration 024** adds a nullable `detector_source` column to
  `withdrawal_requests`, so a detector unban's withdrawal keeps its source for
  the audit and the `detector_unban` metric even when reconciliation completes
  it. It rewrites no row, and `withdrawal_requests` is small, so its lock is
  brief. Like 023, it adds no rollback constraint of its own.
- **Migration 025** adds nullable `unban_pop` and `unban_target_ids` columns
  to `events`: a detector unban's replay record, written with the unban. It
  rewrites no row and holds its lock only for the catalog change. Unbans
  stored before it have no record, so a resend of one selects afresh. It adds
  no rollback constraint of its own.
- **The bundled FastNetMon script** is an ingest client. Reinstall it on every
  FastNetMon host; see [FastNetMon](detectors/fastnetmon.md). It requires
  `PREFIXD_API`, which no longer defaults to `http://localhost:8080`: set it in
  `/etc/default/prefixd` to the controller's ingress, or the script logs an
  error and posts nothing. It reads its token from `PREFIXD_TOKEN_FILE` (or `PREFIXD_TOKEN`), passes it to curl on
  stdin, and unbans by victim. `PREFIXD_OPERATOR`, `UNBAN_QUERY_RETRIES`,
  `UNBAN_QUERY_DELAY_SECONDS`, `WITHDRAW_ATTEMPTS` and
  `WITHDRAW_DELAY_SECONDS` are no longer read, and `BAN_POST_ATTEMPTS` and
  `BAN_POST_DELAY_SECONDS` are now `EVENT_POST_ATTEMPTS` and
  `EVENT_POST_DELAY_SECONDS`, which cover ban and unban. New:
  `EVENT_CONNECT_TIMEOUT_SECONDS` (5) and `EVENT_MAX_TIME_SECONDS` (15) bound
  each attempt. It needs bash, curl and jq. It refuses to run without a
  token unless `PREFIXD_AUTH_MODE=none` says the controller has no
  authentication. A retried `409` confirms historical local intent only when
  curl completed and the valid response identifies this event and a recorded
  admitted outcome with mitigation UUIDs.

### Operator usernames

Migration 022 adds a `CHECK` to `operators.username`: the name matches
`^[A-Za-z0-9_-]{1,64}$`, the rule the API and `prefixdctl operators create`
now share, and is not `prefixdctl`, `anonymous` or `mtls-client` in any case.
prefixd records those names as actors for the local CLI, `none` mode and mTLS
clients, so an operator holding one would be indistinguishable from them in
the audit log and in `created_by`, and a username cannot look like a `token:`
actor. Before adding the check, the migration counts the usernames that fail
it. If any exist, it fails with

```text
N operator username(s) fall outside [A-Za-z0-9_-], 1 to 64 characters, or use a reserved name (prefixdctl, anonymous, mtls-client); rename them before upgrading (docs/how-to/upgrading.md#operator-usernames)
```

and rolls back; the controller does not start and no username is rewritten.
Run this query before the upgrade and rename every operator it returns:

```sql
SELECT username FROM operators WHERE username !~ '^[A-Za-z0-9_-]{1,64}$' OR lower(username) IN ('prefixdctl', 'anonymous', 'mtls-client');
```

Rename with `UPDATE operators SET username = 'new_name' WHERE username = 'old name';`.
The operator signs in with the new name; audit rows keep the old one.

### Bearer headers from identity proxies

A Bearer header replaces the session: prefixd removes the `Cookie` header of
any request carrying `Authorization: Bearer` before it loads the session. An
identity proxy in front of the dashboard that injects its own Bearer header
therefore breaks sign-in: the dashboard signs in, then every request gets 401
because the proxy's token is not a prefixd API token. Common sources are
oauth2-proxy `--set-authorization-header`, nginx `auth_request` with
`proxy_set_header Authorization`, and Traefik forward-auth with
`authResponseHeaders: [Authorization]`. Do not forward such a header to
prefixd. A proxy that adds `Authorization: Basic` beside a client's token also
fails: two `Authorization` headers get 401 (`send exactly one Authorization
header`). A logout sent with a Bearer header ends no session, because the
cookie was removed.

### Operator roles

Migration 022 also adds `CHECK (role IN ('admin', 'operator', 'viewer'))` to
`operators`. Earlier releases read any other stored role as `operator`; this
release refuses such an operator instead. The migration fails with

```text
N operator(s) have a role other than admin, operator or viewer; correct them before upgrading (docs/how-to/upgrading.md#operator-roles)
```

when a row would violate the check. Run this query before the upgrade and set
each returned operator's role to `admin`, `operator` or `viewer`:

```sql
SELECT username, role FROM operators WHERE role NOT IN ('admin', 'operator', 'viewer');
```

### One-way release

Migration 022 also adds the `api_tokens` table. It touches no mitigation,
event, pending operation or audit row.

- **No rolling replacement.** The first upgraded controller migrates the
  database for every controller sharing it, so controllers on one database
  upgrade together: one maintenance window per database, not per POP. An old
  controller accepts only the shared token, or no bearer credential at all in
  `credentials` mode, and the new one accepts only database tokens, so
  detectors switch credentials when the active controller changes.
- **Rollback is a restore.** Restore the pre-upgrade backup, which also discards
  every token minted since. A 0.27.0 or older controller has no schema check:
  started against the migrated database, it would read `PREFIXD_API_TOKEN`
  again and reopen the source spoof this release closes. A downgrade is a
  security regression, not only a schema question.
- **Tokens are global to the database.** Bind each detector token to its POP
  with `--pop`, unless the detector really serves every POP on that database.

### Migration steps

Use the complete [v0.27.0 → 0.28.0 procedure](#v0270--0280), which includes
the schema, configuration, detector and speaker checks. Token creation needs
the `api_tokens` table from migration 022; `prefixdctl tokens create` does not
apply migrations. Prepare names, sources, POP bindings and private file paths
before the window, then mint the credentials after the new controller migrates.

Rotation afterward needs no window: create a token under a new name, update the
client, confirm its last use advances, then revoke the old token. If a token leaked, revoke it first, then review `GET /v1/audit` for actor `token:<name>` to find what it did, including configuration changes such as alerting destinations, playbooks and correlation settings, and undo them. Deleting or
demoting an operator does not revoke the tokens they created; list them with
`prefixdctl tokens list --created-by <username>` and revoke or rotate each one.

## Alertmanager firing identity

Before upgrading from 0.27.0, drain or let expire active Alertmanager
mitigations. Historical bans used the fingerprint alone; new firing and
resolved notifications use the fingerprint plus `startsAt`, and do not pair
with fingerprint-only events. After the upgrade, let Alertmanager resend its
still-firing alerts or send a fresh notification through its normal receiver.

The native webhook requires a nonblank `fingerprint` and valid RFC3339
`startsAt` on both firing and resolved alerts. Standard Alertmanager webhooks
include them; update custom payload builders before the maintenance window.
Keep the same `startsAt` for every resend and resolution of one firing.
Timestamp offsets are normalized to UTC without dropping fractional precision.
A later firing must have a new `startsAt`.

A resolve only selects source-owned rules whose last creating or extending
event belongs to its firing. A newer firing or another source's extension
supersedes the old episode; the old resolve leaves that rule active. Its current
episode can resolve it, or an operator can withdraw it before TTL expiry.
Generic events and FastNetMon still unban by victim. See the
[Alertmanager API](../reference/api.md#alertmanager-webhook).

A historical unban can have saved target IDs without a saved withdrawal intent
if its intent write failed before this upgrade. Replaying one whose target is
still active now returns `409` and requires operator review. Inspect the current
mitigation, then use the normal confirmed operator withdrawal if it should end;
do not assume the old resolve still describes the current rule. Existing pending
intents retain their original operation, actor, rule and target.

## Canonical victims

This release stores every victim address in one spelling: IPv6 lowercase and
zero-compressed (RFC 5952), and, for a detector event, an IPv4-mapped IPv6 host
as its IPv4 address. Every ingest route and every signal adapter apply it, and
manual mitigations store the same spelling. Earlier releases stored a host as
the detector sent it, so FastNetMon's zero-padded IPv6
(`2001:0db8:0113::0010`) never correlated with, or was found by a search for,
the canonical `2001:db8:113::10`.

Alert payloads, WebSocket messages, audit details and API responses now carry
the canonical victim. Update SIEM rules, alert routing and scripts that match
a detector's raw spelling to match the canonical form.

An IPv4-mapped address names IPv4 traffic in IPv6 form. A detector event's
mapped host is converted; anything else that would act on the mapped form is
refused with 400, naming the IPv4 form to use:

- manual FlowSpec creation and preview, and manual blackholes;
- a detector prefix event, which would be an IPv6 rule matching no IPv4
  traffic;
- the safelist API and `safelist.prefixes`, where a mapped entry never
  protected the IPv4 host, and inventory prefixes and assets, where it never
  owned one.

Fix any mapped entry in `prefixd.yaml` or `inventory.yaml` before upgrading:
startup and `prefixd --check` refuse it. A safelist entry already in the
database keeps working as before; replace it with the IPv4 form.

Migration 023 rewrites the IPv6 victim of live state to the canonical
spelling: pending, active and escalated mitigations and open signal groups,
which correlation and the detector unban key on. It changes no rule, scope or
withdrawal intent and implies no speaker or router change. It adds no rollback
constraint of its own; the release is one-way because of migration 022.

History keeps the spelling the detector sent: events, audit rows and ended
mitigations are evidence and are not rewritten. Lookups by address compare
addresses instead of text, so the `victim_ip` filter, IP history and incident
reports find every spelling of one address, including an IPv4-mapped one for
its IPv4 address. Migration 023 adds a `prefixd_victim_inet` function, indexes
`events` and `mitigations` by it, and drops `idx_events_victim_ingested`,
which nothing reads any more.

### Event index build time

Migration 023 builds the events index while no controller runs, and that time
counts against the leases: with `leased_flowspec: true` and the default
`lease_seconds: 60`, rustbgpd withdraws every leased rule and blackhole once a
lease lapses. Build time depends on event count, cache state, storage and other
database work. Time it on a restored copy instead of assuming it fits in a
lease. Check the size of the event history first:

```sql
SELECT pg_size_pretty(pg_relation_size('events')), count(*) FROM events;
```

On a large history, build the index before the window while the old
controller runs. The build does not block ingest. Create the function first,
exactly as migration 023 does:

```sql
CREATE OR REPLACE FUNCTION prefixd_victim_inet(victim TEXT) RETURNS inet
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL RESTRICTED
SET search_path = pg_catalog AS $$
BEGIN
    RETURN victim::inet;
EXCEPTION WHEN invalid_text_representation THEN
    RETURN NULL;
END
$$;
```

Then build the index without blocking writes. `CREATE INDEX CONCURRENTLY`
cannot run inside a transaction block, so run it on its own:

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_events_victim_inet
    ON events (prefixd_victim_inet(victim_ip), ingested_at);
```

Confirm the index is valid and has the expected definition before relying on it
to shorten the window:

```sql
SELECT i.indisvalid, pg_get_indexdef(i.indexrelid)
FROM pg_index i
WHERE i.indexrelid = to_regclass('idx_events_victim_inet');
```

Expect one row, `indisvalid = true`, and the function expression plus
`ingested_at` shown above. `IF NOT EXISTS` checks only the name; it does not
repair an invalid or different index. If a concurrent build fails, inspect the
error, drop its invalid index with
`DROP INDEX CONCURRENTLY idx_events_victim_inet`, then rebuild and check it.
Migration 023 replaces the same function definition and skips the existing
index. It still rewrites live victim text, drops the old event index and builds
the smaller mitigation index during the window. An older controller is
unaffected by the prepared function and index.

Run these statements only before migration 023. The index build runs without
parallel workers, whatever `max_parallel_maintenance_workers` says.
[Migration 043](#address-lookups-and-migration-043) later replaces the function;
creating it again as above on a newer database would undo that. Never mark this
version `PARALLEL SAFE`: PostgreSQL 16 refuses its exception handler in a parallel
query.

### Live rows the migration leaves

Migration 023 leaves three kinds of live row as stored:

- An open signal group whose canonical key already has an open group keeps
  its old spelling until its window closes, because only one open group may
  exist per victim and vector.
- A live mitigation for an IPv4-mapped victim keeps its victim text and the
  IPv6 rule it was created with, which matches no IPv4 traffic, until it
  expires or is withdrawn. Lookups by address find it; new detector events for
  that address create an IPv4 rule.
- A victim with a deprecated IPv4-compatible address (`::c000:201`) keeps its
  text, because PostgreSQL prints it `::192.0.2.1` where prefixd prints
  `::c000:201`.

## rustbgpd v0.83

The v0.83 upgrade raised prefixd's minimum to rustbgpd v0.83.0, for global and
VPN FlowSpec alike, and prefixd v0.27.0 through v0.29.1 pinned v0.83.0 in
Compose. For prefixd 0.30.0 and rustbgpd v0.88.0, follow
[v0.29.1 → 0.30.0](#v0291--0300) instead.

Those releases required upgrading rustbgpd to v0.83.0 before prefixd: the
controller refused to start against v0.82.x or older (see
[rustbgpd minimum version](#rustbgpd-minimum-version)). That bump required no
prefixd database migration and kept the same POP, endpoint, credentials and
mode.

rustbgpd v0.83.0 removed the gRPC listener `access_mode` key, so a config that
still set it failed to load. The shipped `configs/rustbgpd.toml` did not set
it. Speaker configs that did followed the
[v0.83.0 release notes](https://github.com/lance0/rustbgpd/releases/tag/v0.83.0):
delete `access_mode = "read_write"`, keep any `max_tier`, and run
`rustbgpd --check` on the new config before restarting.

On those releases, Compose recreated only the speaker while the old controller
kept running. That pulled only the digest-pinned speaker image; the controller
and dashboard were replaced afterward, with pinned images, as in
[v0.26.0 → 0.27.0](#v0260--0270):

```bash
docker compose --profile rustbgpd pull rustbgpd
docker compose --profile rustbgpd up -d --no-deps --no-build rustbgpd
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock health
```

`rbgp health` printed the running daemon's `Version:`, which had to read
0.83.0, and a pinned `PREFIXD_RUSTBGPD_IMAGE` override had to name a v0.83.0
image. The speaker restart dropped its process-local injections, so rustbgpd
announced none of prefixd's FlowSpec rules until the running controller's next
reconciliation re-added them, up to `timers.reconciliation_interval_seconds`
(30 by default) later. Operators waited for a `repairing local announcement`
log line for each active rule, and checked that the speaker listed them, before
replacing the controller:

```bash
docker compose logs --since 5m prefixd-rustbgpd | grep 'repairing local announcement'
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock flowspec -a ipv4_flowspec
```

Lease state and receiving routers were verified afterward as well.

## rustbgpd v0.81

The v0.81 upgrade raised prefixd's minimum to rustbgpd v0.81.0. The v0.24.0
Compose file pinned v0.81.0 and v0.25.0 pinned v0.82.0. Upgrade rustbgpd to at least v0.81.0
first (v0.82.0 when you configure any VPN scope): the new controller refuses
to start against v0.80.x and refuses configured VPN scopes unless their family
probe succeeds (see [rustbgpd minimum version](#rustbgpd-minimum-version)).
This change requires no prefixd database migration. Keep the same POP,
endpoint, credentials and mode, and follow the
[v0.81.0](https://github.com/lance0/rustbgpd/releases/tag/v0.81.0) and
[v0.82.0](https://github.com/lance0/rustbgpd/releases/tag/v0.82.0) speaker
release notes before recreating the speaker. Reconciliation must restore its
process-local injections after the restart; verify exact rules, lease state and
receiving routers afterward.

v0.81.0 allows local FlowSpec and RTBH injections to compete during Graceful
Restart selection deferral, while received candidates and End-of-RIB can remain
held. Policy and admission still apply. This changes the v0.80 hold behavior
described below; it provides no router recovery deadline.
`MarkReplayComplete` still ends only the End-of-RIB grace window.

prefixd uses the direct target-IP and guarded FlowSpec APIs only for
[scrubber diversion](#scrubber-diversion-and-downgrade), which is disabled by
default. Local inventory reads refuse IPv6 extended communities and malformed
guarded rules in prefixd's own owner namespace; another owner's guarded rule is
excluded and never deleted. See
[speaker backends](../reference/speaker-backends.md#rustbgpd-configuration).

## rustbgpd v0.80

The v0.80 upgrade raised prefixd's minimum to rustbgpd v0.80.0 and pinned the
immutable v0.80.1 image. Upgrade the speaker before prefixd: the controller refuses
to start against v0.79.0 (see [rustbgpd minimum version](#rustbgpd-minimum-version)).
Existing GoBGP selection is unchanged. There is no prefixd database migration
or target transfer for this speaker version change. Keep the same POP,
endpoint, credentials and operation mode. Follow rustbgpd's
[v0.80.0](https://github.com/lance0/rustbgpd/releases/tag/v0.80.0) and
[v0.80.1](https://github.com/lance0/rustbgpd/releases/tag/v0.80.1) release
notes for its own configuration and restart requirements, then verify
readiness, reconciliation and the receiving routers after recreating the
speaker.

This restart loses process-local injection until reconciliation replays desired
state. Allow for the configured reconciliation interval and verify exact rules
and expiry; a healthy peer alone does not prove recovery. Back up speaker state
and configuration before changing its version, and review rustbgpd's downgrade
requirements before reverting it. Do not roll back below v0.80.0.

Replayed routes may also be held from selection after a speaker restart until
its Graceful Restart peers send End-of-RIB or the restart window
(`gr_restart_time`, 120 seconds by default) expires; `MarkReplayComplete` does
not end that hold. Remove or disable Graceful Restart on configured neighbors
that never come up. The shipped example sets
`graceful_restart = false` on its placeholder neighbor. See
[speaker backends](../reference/speaker-backends.md#rustbgpd-configuration).
As of v0.81.0, the hold no longer applies to prefixd's injections.

Health, peer metrics and blackhole export evidence now distinguish scoped IPv6
link-local neighbors (`fe80::1%eth0`). Interface-only peers use `interface:eth0`
as their metric name and, until discovery, their observed address. Review any
alerts that select exact peer labels. A malformed or unbound Established peer
fails observation rather than being reported healthy.

A paged blackhole export read that rustbgpd aborts because the route, its
Established peers or their export settings changed between pages restarts once
from the first page; a second abort is an observation error, never a partial
or empty result.

New v0.80 FlowSpec/batch export reads and replay-complete signaling are not yet
used. Do not list prefixd in `global.gr_eor_replay_owners`. The optional
timer-only End-of-RIB grace window must be qualified against the actual replay
budget; it is not an end-to-end enforcement guarantee.

## Speaker ownership upgrade

Migration 014 adds immutable `speaker_targets`, one-to-one `speaker_pop_bindings`,
and a target reference on withdrawal requests. Startup validates the configured
POP and speaker target before connecting to the speaker. A POP with no mitigation,
withdrawal or announcement history binds automatically; events and safelist rows
alone do not require adoption.

For an existing deployment, back up PostgreSQL and stop the controller. Keep its
**original POP, backend and speaker endpoint** configured, then run the new binary
once:

```bash
prefixd --config /etc/prefixd --adopt-legacy-speaker
```

Choose the command for your installation, then start the controller normally.
The one-shot command applies migrations, records the original target assignment,
attaches previously unbound withdrawal requests, writes an adoption audit and
exits. It never connects to the speaker or starts the API or reconciliation loop.
It preserves each request's rule, actor, reason, timestamps, operation ID,
completion state and enforced/dry-run mode. Adoption does not acknowledge an
announcement or prove that the configured target is the original speaker; the
operator must verify that identity. Repeating it with the same configuration is
safe and does not duplicate the adoption audit.

`--adopt-legacy-speaker` cannot force an existing binding to a different target,
take another POP's target, or repair mismatched pending request ownership. Normal
startup also rejects unadopted legacy requests, even when all mitigations have
expired. Do not delete history or clear target IDs to make startup pass.

The identity includes the normalized backend, HTTP(S) or absolute Unix-socket endpoint and fixed `GLOBAL`
routing namespace. `sidecar` and `gobgp`, bare and explicit HTTP addresses, host
case, equivalent IPv6 spelling and default ports normalize consistently. Token
environment names/values, CA paths, timeouts and controller operation mode are
excluded. Endpoints containing userinfo, a query or fragment are rejected.
HTTP(S) path prefixes are rejected; a root slash is normalized. Rotating credentials therefore preserves ownership; changing the endpoint does
not. Config reload continues to leave the running POP, BGP settings and mode
unchanged. Restarting with a different target fails before any speaker connection.

Run one controller per POP and use each physical speaker target exclusively.
The binding does not recognize DNS aliases or prevent another tool from changing
the speaker. The [controller fence](#controller-fence-and-rolling-deploys) keeps
a second controller that shares the database in standby, but it cannot see a
controller using another database. Endpoint descriptors stay out of
health/settings responses, WebSocket messages and ownership errors.

### Drained target transfer

Changing the target is a separate maintenance operation. Back up the database.
While the original controller and speaker are still available, stop detector
input, withdraw all active intent and drain pending cleanup. Verify directly on
the original speaker that no owned rules remain, then **stop the controller**.
Do not run two controllers during this procedure. The database checks below cannot
prove remote deletion. The controller fence is keyed on the POP and target, so it
cannot fence a controller still running against the original target.

Inspect the existing binding with an administrative database connection:

```sql
SELECT b.pop, b.target_id, t.backend, t.endpoint, t.routing_namespace
FROM speaker_pop_bindings b JOIN speaker_targets t USING (target_id);
```

For a transfer that keeps the same POP, edit the values in this block: the POP,
expected old target UUID, normalized new backend/endpoint and operator name.
Use `gobgp` for either GoBGP mode spelling and an explicit HTTP(S) URL with the
trailing `/` for an endpoint without a path. Use the same address in the new
configuration. The block is one transaction and takes the same registration lock
as startup. It rejects live mitigations, pending cleanup, unadopted
legacy requests, legacy announcement rows that are not withdrawn and another
POP's assigned target.

<!-- speaker-transfer-sql -->
```sql
DO $$
DECLARE
    transfer_pop TEXT := 'iad1';
    expected_old UUID := '00000000-0000-0000-0000-000000000001';
    new_backend TEXT := 'gobgp';
    new_endpoint TEXT := 'http://new-speaker.example:50051/';
    operator_name TEXT := 'jsmith';
    new_target UUID;
BEGIN
    LOCK TABLE speaker_pop_bindings IN SHARE ROW EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM speaker_pop_bindings
                   WHERE pop = transfer_pop AND target_id = expected_old) THEN
        RAISE EXCEPTION 'original speaker binding changed or is missing';
    END IF;
    IF EXISTS (SELECT 1 FROM mitigations WHERE pop = transfer_pop
               AND status IN ('active', 'escalated'))
       OR EXISTS (SELECT 1 FROM withdrawal_requests WHERE pop = transfer_pop
                  AND (completed_at IS NULL OR target_id IS NULL))
       OR EXISTS (SELECT 1 FROM flowspec_announcements WHERE pop = transfer_pop
                  AND status <> 'withdrawn') THEN
        RAISE EXCEPTION 'speaker state must be fully drained and adopted first';
    END IF;
    INSERT INTO speaker_targets (target_id, backend, endpoint, routing_namespace)
    VALUES (gen_random_uuid(), new_backend, new_endpoint, 'GLOBAL')
    ON CONFLICT (backend, endpoint, routing_namespace) DO NOTHING;
    SELECT target_id INTO STRICT new_target FROM speaker_targets
    WHERE backend = new_backend AND endpoint = new_endpoint
      AND routing_namespace = 'GLOBAL';
    IF EXISTS (SELECT 1 FROM speaker_pop_bindings
               WHERE target_id = new_target AND pop <> transfer_pop) THEN
        RAISE EXCEPTION 'new speaker target belongs to another POP';
    END IF;
    UPDATE speaker_pop_bindings SET target_id = new_target
    WHERE pop = transfer_pop AND target_id = expected_old;
    INSERT INTO audit_log
        (audit_id, timestamp, actor_type, actor_id, action, target_type, target_id, details_json)
    VALUES
        (gen_random_uuid(), now(), 'operator', operator_name, 'transfer_speaker_target',
         'speaker_target', new_target::text,
         json_build_object('pop', transfer_pop, 'old_target_id', expected_old,
                           'new_target_id', new_target)::text);
END;
$$;
```
<!-- /speaker-transfer-sql -->

Set the stopped controller's configuration to the new target and start normally;
no adoption flag is needed. Verify startup, the selected speaker and the first
reconciliation pass before resuming detector input. The original target identity
and completed withdrawal rows remain unchanged. Completed history may reference
the old target; a pending request referencing a different target always blocks
startup and execution. Do not rewrite old target rows, rebind completed requests,
or delete audit/history to perform a transfer. Changing the POP itself needs a
separately reviewed state migration; this procedure keeps its identity intact.

## Speaker capability metadata

Health detail now includes additive `speaker.backend` and
`speaker.capabilities.{rule_reader,peer_observer}` metadata. Keep accepting the
legacy `gobgp` and `bgp_sessions` fields; the component name does not select the
backend. Treat `gobgp.status: unsupported` as unavailable optional observation,
`error` as a failed supported read, and `connected` with an empty peer map as a
successful read with no peers. Updated CLI/dashboard clients accept responses
from older daemons that omit `speaker`.

All selectable adapters still support both observations. Normal builds include
rustbgpd and GoBGP; set `bgp.backend` explicitly. An unset backend
[resolves from the configured endpoint](../reference/configuration.md#bgp).
External Rust implementations must implement `FlowSpecWriter` and
`FlowSpecAnnouncer`, then opt into `FlowSpecReader` and `PeerObserver` through the
facade accessors where supported. Import those traits for concrete adapter calls.
A production write-only backend remains gated on a durable announcement ledger.

## rustbgpd minimum version

prefixd requires rustbgpd 0.88.0 or later. At startup it reads the version
that rustbgpd's `GetHealth` reports and exits if the daemon is older or reports
no readable version. Migrations, speaker-target registration and legacy origin
tagging have already run; the check still precedes any speaker intent read or
write:

```text
rustbgpd 0.87.0 is older than the minimum 0.88.0; upgrade the speaker first
```

Upgrade rustbgpd before prefixd, following the ordered speaker steps in
[v0.29.1 → 0.30.0](#v0291--0300). Compose ships 0.90.4; see
[Move rustbgpd to 0.90.4](#move-rustbgpd-to-0904). A rustbgpd restart drops its
injected rules; the running controller re-adds desired rules on its next reconciliation poll.
Don't roll rustbgpd back below 0.88.0 under a newer prefixd: the next start
refuses. GoBGP is unaffected.

## Controller health and lease warnings

Detailed health reports `degraded` when an injection lease is
`renewal_failing`, `estimate_lapsed`, `unknown`, confirmed `expired`, or has
overdue renewal, even if the database and speaker probes succeed. A
successful read confirming no owned leased intent suppresses only these lease
warnings, avoiding an idle controller's historical expired generation.
`standby` still takes precedence when this controller loses its fence.
Monitors that read `GET /v1/health/detail` should treat `degraded` and
`standby` as operational warnings; public liveness and readiness keep their
existing meanings.

The response includes the controller's `mode` and nullable
`speaker.lease.remaining_seconds`, `renewal_overdue`, and nullable
`has_leased_intent` (local desired intent, not remote route inventory). The
countdown is positive and rounded up for `live` and `renewal_failing`, `0`
only for confirmed `expired`, and null for `estimate_lapsed`, `unknown` and
the states with no held lease. It is not an installation or forwarding
guarantee. `renewal_overdue` detects an old live observation even when the
renewal task stalls; it does not declare the remote lease expired.

- **Don't assume `remaining_seconds` is at most `lease_seconds`.** After a
  restart it starts from the remaining milliseconds rustbgpd reports for the
  adopted generation, measured from the adoption request start, and the
  previous run may have used a different configuration. A renewal attempt can
  shorten the estimate even if its reply is lost. A positive confirmation read
  updates only the displayed remote countdown and schedules another check; it
  does not refresh local proof, `renew_until`, attempt history or
  `renewal_overdue`. Only a successful renewal or leased add refreshes local
  proof. `last_renewal_at` records attempts, including failures.
- **Update state filters.** At local lapse or the sampled deadline, `state`
  becomes `estimate_lapsed` with null `remaining_seconds` until a bounded,
  single-flight owner read resolves it. Only a complete read confirming the
  old generation is dead makes it `expired` with zero; failed, malformed,
  stale or unsupported evidence makes it `unknown`. `renewal_overdue` reads
  `false` in all three, so match `lease_estimate_lapsed`, `lease_unknown` and
  `lease_expired` or alert on `prefixd_injection_lease_renewal_overdue`, which
  stays independent. See
  [update lease state monitors](#update-lease-state-monitors).

The dashboard shows one warning for standby, dry-run, or a lease condition,
in that order. Failed and stale health reads show their own warning and do
not keep an old countdown. Deploy the matching dashboard to show these
warnings; no configuration or database migration is required.

## Controller fence and rolling deploys

For a permanent standby, database promotion and recovery from a dump, follow
[Failover, backup and restore](failover-and-backup.md).

Each controller derives a stable owner, `prefixd.<pop>.<hash>`, from its POP and
registered speaker target, and holds a PostgreSQL session advisory lock keyed on
it ([ADR 042](../adr/042-controller-fence.md)). The lock lives on one
dedicated connection outside the pool, named `prefixd-controller-fence` in
`pg_stat_activity`. The controller tries it after target registration and before
connecting to the speaker.

- **Standby.** A controller without the lock runs no scheduler, expiry,
  reconciliation, announcement or withdrawal. `POST`, `PUT` and `DELETE`
  requests on authenticated API routes return `503`; reads still work.
  `GET /v1/health` stays `ok`, `GET /v1/ready` returns `503`,
  `GET /v1/health/detail` reports `"status": "standby"` and
  `prefixd_controller_fence_active` is `0`. It retries the lock every 5
  seconds. A held injection lease still renews unfenced within its stored TTL
  bound, and reports `standby` if it stops at that bound; see
  [ADR 042](../adr/042-controller-fence.md).
- **Ready record.** The controller that holds the lock writes its owner, version
  and the time to `controller_ready` on the lock connection before it acts as the
  active controller, at its start and at each takeover.
- **Routing.** Load balancers and detector routing must use `GET /v1/ready`,
  which returns `200` only on the controller holding the fence and not
  draining. `GET /v1/health` stays liveness and is `200` on a standby or
  draining controller, so routing by it would send detector events to a
  controller that refuses them. Set the readiness check interval shorter than
  `shutdown.drain_timeout_seconds`.
- **One-shot maintenance.** `--adopt-legacy-speaker` and
  `--retire-dry-run-intent` take the same lock once and refuse with "another
  controller holds the fence for owner …; stop it first" while a controller
  holds it. Stop the controller, run the command, then start the controller.
- **Restarts and rolling deploys.** Process exit closes the fence session and
  releases the lock; the old process keeps it through its shutdown drain, but
  `GET /v1/ready` returns `503` with `"draining"` from the moment the shutdown
  signal arrives. A replacement started while the old process runs waits in
  standby, takes over within one poll interval of the old process exiting, and
  reconciles at once. A release that adds a database migration can rule this
  out; see
  [database schema version and downgrade](#database-schema-version-and-downgrade).
- **Lock loss.** The holder checks its fence session every 2 seconds with a
  2-second timeout. After a failed check or a PostgreSQL restart it stops
  starting speaker mutations, enters standby and reacquires on a new
  connection. A FlowSpec or blackhole call in flight is canceled and not
  retried. The announcement stays unconfirmed, or the withdrawal stays pending
  with its original rule, actor, reason and operation ID. Work that started
  before the loss does not resume if the same controller takes the lock back:
  it reads the current state again. A canceled call can still reach the speaker,
  so the next pass compares and corrects. A process that lost the lock without
  seeing it can keep issuing RPCs for up to about 4 seconds plus one RPC
  deadline.
- **Leased routes in standby.** A standby still renews the injection lease
  and reads active intent on the reconciliation interval to bound that
  renewal by the leased TTLs, so a failover keeps live leased routes live. A
  standby that cannot read the database stops renewing at its bound and
  reports `speaker.lease.state` as `standby`
  ([leased TTLs](../adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)).
- **Crashed hosts.** PostgreSQL holds a crashed host's lock until it ends that
  session. The fence session sets server-side TCP keepalives (10 seconds idle,
  then three probes 5 seconds apart) to bound the delay; do not block them
  between the controller and PostgreSQL.
- **Connection.** The connection must be direct or through a session-mode
  pooler. See [deployment](deployment.md#controller-fence-connection).

The fence does not replace the single-writer rule. It sees only controllers
that share one database, it is keyed on the POP and target so changing either
changes the lock, and it does not stop other tools writing to the speaker. Keep
one active controller per POP and speaker target, and follow the
[drained target transfer](#drained-target-transfer) before changing the POP or
target.

## Pending withdrawals and rollback

Migration 013 adds durable withdrawal requests. The request is saved before the
first speaker attempt. A failed or uncertain deletion remains pending for the
active controller to retry against the same speaker without waiting for the
mitigation TTL; dry run, standby and rows of another POP are not retried by this
controller. Restarting the controller preserves the original operation, actor
and reason. Requests also retain whether they require a real speaker deletion.
Switching to dry-run leaves enforced-mode requests pending; returning to
enforced mode makes them eligible for retry. Requests originally made in dry-run
remain local simulations. Existing queue rows conservatively require a real
deletion.

Run one active controller per POP/speaker target. The in-process lifecycle mutex
releases between scheduler rules so operator requests can proceed between
repairs. Across processes, the
[controller fence](#controller-fence-and-rolling-deploys) keeps a second
controller that shares the database in standby.

Before changing the POP, backend, speaker endpoint or controller ownership, or
downgrading to a binary that does not understand this queue, drain pending
requests on the original target. With the controller running, inspect the queue
through its API instead of SQL: `GET /v1/mitigations?status=withdrawing` (or
`prefixdctl mitigations list --status withdrawing`) lists each mitigation with a
pending withdrawal and its `withdrawal_pending` object (`requested_at` and
operation ID to every role; actor and reason need Operator), and
`GET /v1/health/detail` (or `prefixdctl status`) reports the current POP's
pending count and oldest age. A failed ledger read is an API error and
`withdrawal_backlog.status: unknown` in health, never an empty queue; the
unknown backlog alone does not degrade overall health. When the controller is
stopped or unavailable, or you need a database-only per-POP count, check
PostgreSQL:

```sql
SELECT pop, count(*) AS pending
FROM withdrawal_requests
WHERE completed_at IS NULL
GROUP BY pop;
```

No rows means there are no pending requests. Keep the current controller and
original target available until cleanup succeeds, then verify that speaker's
local intent before proceeding. Do not delete queue rows to bypass cleanup.
An older binary ignores the queue and could reannounce a requested deletion;
a different target cannot confirm cleanup on the original speaker.

Before switching an enforced deployment to dry-run, withdraw its active rules
and drain pending cleanup on the original speaker. A mitigation records the mode
that admitted it, not whether the speaker accepted it; dry-run cannot infer or
remove that speaker state. Verify the original speaker's local intent before
changing modes.

Legacy rows can share a canonical rule despite different IPv6 spelling. A live
owner prevents deletion by an expired sibling. Once all owners have expired,
ordinary idempotent TTL cleanup retires each row. New manual creation rejects
an owned canonical scope before RPC; detector events extend exactly one owner
and reject ambiguous ownership without consuming their external event ID.

## Manual destination CIDRs and downgrade

Manual FlowSpec discard and police requests can use destination CIDRs after an
operator relaxes the existing [prefix bounds](../reference/configuration.md#guardrails).
Defaults and detector/playbook destinations remain host-only. No database
migration or new speaker version is required for this target form.

Before upgrading, check the existing `guardrails.dst_prefix_minlen` and
`dst_prefix_minlen_v6` values. Earlier controllers ignored bounds below the host
length; this one admits manual CIDRs down to them. If you do not want CIDRs,
set them to `32` and `128` before starting the new controller.

The new controller refuses to load or reload an inventory with an unparseable
customer prefix or asset IP; a failed reload keeps the previous inventory.
Check every customer prefix and asset IP in `inventory.yaml` before upgrading. Reconciliation treats an invalid
inventory as a repair error and keeps live CIDR rules rather than withdrawing
them.

Prefix bounds apply to new admission. Tightening them does not withdraw saved
CIDR intent; repair still checks current whole-prefix ownership and safelist
overlap. To return to host-only operation or downgrade to a controller without
these checks, pause subnet creation, withdraw every live non-host destination
with the current controller and drain pending withdrawals first. Verify removal
from the original speaker before stopping the controller. A database terminal
status or local speaker read-back does not establish router cleanup.

## Detector prefix events and downgrade

Detector prefix events are off by default. Enabling
`guardrails.allow_detector_prefix` and `guardrails.detector_prefix_sources`
lets an event whose `source` label is allowlisted submit one canonical CIDR; a `scope: prefix`
playbook is then eligible. Older controllers ignore both keys and the playbook
scope, but they reject the CIDR as an invalid IP, so they do not install a host
rule from it. prefixd 0.26 and older ignore `scope` and treat a prefix playbook
as a host playbook, selecting the first playbook that matches a vector. Upgrade
the controller first, and list each vector's prefix playbooks after its host
playbooks, so that an older controller reading the same file still selects the
host playbook. Detector-created prefix rules count toward
`quotas.max_active_prefix_per_customer`; manual CIDRs do not.

Prefix rules use the existing destination bounds. Tightening the bounds does
not withdraw saved intent. Before downgrading to a controller without detector
prefix support, pause prefix creation and withdraw every live non-host
destination, including manual CIDRs, with the current controller. Drain their
pending withdrawals on the original speaker target and verify removal before
stopping the controller. No database migration is required.

A `udp_amplification` prefix playbook needs a controller with reflector
source-port prefix rules. prefixd 0.27 and 0.28 refuse it at load, and a
failed reload keeps the previous playbooks. prefixd 0.26 and older ignore
`scope` and load it as a host `udp_amplification` playbook, which then applies
to host events. Before downgrading to either, remove that playbook from
`playbooks.yaml` and withdraw its live rules with the current controller as
above.

## Source-prefix matches and downgrade

prefixd 0.23.0 adds optional `src_prefix` to manual FlowSpec matches. No
migration is required. The flag `guardrails.allow_src_prefix_match` was reserved
before this change; it now admits source CIDRs when true. Leave it false until
the receiving routers are qualified. Existing source-free rules retain their
stored JSON and rule identities.

Before downgrading to a controller without source-prefix support, pause manual
creation and withdraw every live source-prefix rule using the current binary:

```sql
SELECT mitigation_id, pop, victim_ip
FROM mitigations
WHERE status IN ('active', 'escalated')
  AND match_json::jsonb ->> 'src_prefix' IS NOT NULL;
```

Drain their pending withdrawals on the original speaker target; this query must
return no rows:

```sql
SELECT pop, count(*) AS pending
FROM withdrawal_requests
WHERE completed_at IS NULL
  AND rule_json::jsonb -> 'nlri' ->> 'src_prefix' IS NOT NULL
GROUP BY pop;
```

Verify the speaker has no remaining local source-prefix intent, including leased
state, before following [rollback](#rollback). Do not delete database rows to
bypass cleanup. Earlier strict readers refuse the new key, while older readers
may ignore it and withdraw a wider rule instead. Completed rows can also fail
history reads on strict older binaries; retain a backup and verify the rollback
binary against a restored copy before switching. Do not rewrite audit history or
pending operation JSON.

## Amplification matches and downgrade

Releases after 0.20.0 can install FlowSpec rules with source-port,
non-first-fragment and packet-length matches
([ADR 028](../adr/028-amplification-matches.md)), from `udp_amplification`
playbooks or manual `POST /v1/mitigations` requests. Their saved rule and
pending withdrawal JSON carries `src_ports`, `fragment` or `packet_length`.

0.20.0 and earlier silently ignore those keys. Such a binary would withdraw a
pending amplification rule using the wider key without them. The speaker
answers that the wider rule is absent, the older binary records the withdrawal
as done, and the real rule stays on the speaker with no owner. Never run 0.20.0
or earlier while any of these rules or their withdrawals are outstanding.

Before downgrading to 0.20.0 or earlier:

1. Pause detectors and remove `udp_amplification` playbooks and `rules` steps,
   so no new amplification rule is created.
2. Withdraw every live amplification rule on the current release. This lists
   them:

   ```sql
   SELECT mitigation_id, pop, victim_ip
   FROM mitigations
   WHERE status IN ('active', 'escalated')
     AND match_json::jsonb ?| array['src_ports', 'fragment', 'packet_length'];
   ```

3. Drain their withdrawals on the original speaker target with the current
   release still running. This must return no rows:

   ```sql
   SELECT pop, count(*) AS pending
   FROM withdrawal_requests
   WHERE completed_at IS NULL
     AND rule_json::jsonb -> 'nlri' ?| array['src_ports', 'fragment', 'packet_length']
   GROUP BY pop;
   ```

4. Verify the speaker's local FlowSpec intent holds no rule with a source
   port, fragment or packet-length component, then follow the general
   [rollback](#rollback) steps. Do not delete rows to bypass cleanup.

Withdrawn and expired rows are safe for the speaker. Manual amplification
rules use the `unknown` vector, which older releases decode, so step 2 selects
rules by match rather than by vector. Older releases refuse to decode rows with
the `udp_amplification` vector, so pages that include them fail closed there.

## TCP flags matches and downgrade

Releases after 0.25.0 add an optional `tcp_flags` match to manual FlowSpec
rules. No migration is required. `guardrails.allow_tcp_flags_match` was
reserved before this change; it now admits TCP flags matches when true. Leave
it false until the receiving routers are qualified. Rules without TCP flags
retain their stored JSON and rule identities.

0.25.0 and earlier refuse the `tcp_flags` key, so they cannot load such rows or
their pending withdrawals. Before downgrading, pause manual creation, withdraw
every live TCP flags rule with the current release, and drain the withdrawals on
the original speaker target. Both queries must return no rows:

```sql
SELECT mitigation_id, pop, victim_ip
FROM mitigations
WHERE status IN ('active', 'escalated')
  AND match_json::jsonb ? 'tcp_flags';

SELECT pop, count(*) AS pending
FROM withdrawal_requests
WHERE completed_at IS NULL
  AND rule_json::jsonb -> 'nlri' ? 'tcp_flags'
GROUP BY pop;
```

Older `prefixdctl` binaries are also affected while any rule carries TCP
flags. `prefixdctl speaker list-routes` fails to parse the inventory once any
route has `tcp_flags`, and `prefixdctl mitigations list` and `get` show such rules
without their flags, so they look wider than they are. Use a current
`prefixdctl` until no TCP flags rules remain.

Verify the speaker's local FlowSpec intent holds no rule with a TCP flags
component, then follow [rollback](#rollback). Do not delete rows to bypass
cleanup. Completed rows can also fail history reads on the older binary; retain
a backup and verify the rollback binary against a restored copy first.

## Scrubber diversion and downgrade

Manual [scrubber diversion](scrubber-diversion.md) is disabled by default.
Global IP-target diversion requires rustbgpd v0.88.0, prefixd's minimum
speaker; VPN-scoped diversion, including redirect-to-VRF, also requires a
successful family probe. An older daemon refuses the guarded RPCs; prefixd
never retries them through ordinary leased or unleased methods. Migration 019
adds the `scrubber_diversions` table and its admission-revision sequence. It
creates no rows and changes no existing mitigation; with scrubbers disabled,
the upgrade needs no further action.

To enable diversion, configure profiles, their readiness credentials and any
monitor CA as the [how-to](scrubber-diversion.md) describes, then restart.
Profiles start unarmed after every restart; an administrator re-arms each one
after fresh readiness. Profile settings change only on restart.

Outstanding diversion is any row in `pending`, `active` or `withdrawing`:

```sql
SELECT pop, profile_id, status, count(*) AS outstanding
FROM scrubber_diversions
WHERE status IN ('pending', 'active', 'withdrawing')
GROUP BY pop, profile_id, status;
```

Before disabling scrubbers, changing the operation mode, removing or changing a
profile, changing the POP or speaker target, downgrading rustbgpd, or downgrading
prefixd to a release without this feature, withdraw every enforced diversion
with the current controller. Wait until the query returns no
rows, then verify router removal separately. This controller refuses to start
while outstanding intent conflicts with its configuration. An older controller
ignores the table: it neither renews nor withdraws diversions and does not
exclude their victims from new mitigations. Speaker leases still expire within
rustbgpd's 120-second window cap after the last renewal, but lease expiry is
not router cleanup. Keep the rows for audit; do not delete them to bypass the
drain.

### Scoped scrubber profiles use one family

Releases after 0.26.0 refuse to start when a scrubber profile with a VPN
`scope` lists a destination of the other address family, sets the other
family's target, or has no `redirect_route_target` and no target of the scope's
family. They also refuse a
`redirect_route_target` equal to one of the scope's `route_targets`. 0.26.0
accepted these profiles at startup. Settings reload does not reapply scrubber
profiles, so an invalid edit only blocks that reload until the next restart.

Before upgrading, check each profile with `scope:`. Split a dual-stack scoped
profile into one profile per family, each with its own `id` and `revision`,
the matching scope (for example `TRANSIT` and `TRANSIT6`), and only that
family's target and destinations. Because this changes the profile, first
withdraw its outstanding diversions with the 0.26.0 controller, as described
above. Global profiles without `scope` are unchanged.

### Downgrading with scrubber return legs

Releases after 0.25.0 add the optional profile `return_leg`
([ADR 030 R7](../adr/030-scrubber-diversion.md#r7-migration-and-compatibility)).
No migration is required: a pair's return leg, its frozen profile fields and
its export evidence live in `snapshot_json`. Rows and profiles without a return
leg keep their stored JSON, wire bytes and rule identities. The return leg
works on rustbgpd v0.81.0 and v0.82.0 without a speaker contract change.

0.25.0 and earlier refuse a configuration containing `return_leg`. Their
startup check also reads every outstanding diversion, and they cannot decode a
row whose snapshot has a `return_rule` or a `profile.return_leg`. That includes
UDP and other inbound-only rows admitted under a profile with a return leg.
While any such row is outstanding at its POP, the older controller refuses to
start, so ordinary mitigations stop expiring too. The only recovery is to roll
forward to the current release and drain those rows. Before downgrading
prefixd:

1. With the current controller, withdraw every outstanding diversion on a
   profile with `return_leg`, and wait for `withdrawn`. For a pair, that means
   confirmed local absence of both legs. This query must return no rows:

   ```sql
   SELECT id, pop, profile_id, status
   FROM scrubber_diversions
   WHERE status IN ('pending', 'active', 'withdrawing')
     AND (snapshot_json::jsonb ? 'return_rule'
          OR snapshot_json::jsonb -> 'profile' ? 'return_leg');
   ```

2. Remove `return_leg` from the configuration with a new profile `revision`,
   and restart the current controller to confirm it accepts the configuration.
3. Verify router removal on the inbound and return routers separately.

Withdrawn rows stay in the table for audit. An older controller's
outstanding-row queries skip them, but its detail endpoint cannot decode a
withdrawn row that has `return_rule` or `profile.return_leg`.

## Configuration placeholders

prefixd has never expanded `${VAR}` placeholders, although earlier shipped
examples showed them. A placeholder was used literally: an alert secret such as
`routing_key: "${PAGERDUTY_ROUTING_KEY}"` was sent to the destination as that
text. Releases after 0.26.0 refuse any `prefixd.yaml` or `alerting.yaml` string
value written entirely as `${...}`; a value that only contains `${` loads as
written. Startup fails, reload keeps the running
configuration, and `PUT /v1/config/alerting` returns `400`; each names the key
but not the value.

Before upgrading, search both files for `${`. Only uncommented values matter:
v0.26.0's shipped `configs/prefixd.yaml` has four in commented alerting
examples, and comments are not loaded. With Compose, `alerting.yaml` lives in
the controller's configuration volume; the second command reports a missing
file if there is none. Each prints the line number and the last placeholder on
the line, not the rest of the line, which can hold a secret:

```bash
grep -n '^[^#]*\${' configs/prefixd.yaml | sed -E 's/^([0-9]+):.*(\$\{[A-Za-z0-9_]*\}?).*/\1: \2/'
docker compose exec prefixd-rustbgpd grep -n '^[^#]*\${' /etc/prefixd/alerting.yaml |
  sed -E 's/^([0-9]+):.*(\$\{[A-Za-z0-9_]*\}?).*/\1: \2/'
```

No output means nothing to change. Otherwise:

- For an alert secret, replace it with its `*_env` key, for example
  `routing_key_env: PAGERDUTY_ROUTING_KEY`, and set that variable in the
  controller's environment. The shipped Compose stack does not forward other
  `.env` entries to the controller; add the variable to the controller service's
  `environment:` in `docker-compose.override.yml`. A new or changed variable
  takes effect on restart, not reload. The alerting editor cannot add `*_env`
  keys; edit `alerting.yaml` on the controller host. See
  [alert destination secrets](../reference/configuration.md#alert-destination-secrets).
- For `storage.connection_string: "${DATABASE_URL}"`, delete the key and keep
  `DATABASE_URL` set. `DATABASE_URL` already took precedence, so the
  connection does not change.
- For any other key, write the value itself.

A destination whose `*_env` variable is unset or empty also stops startup and
reload, naming the key and the variable.

Older binaries do not read `*_env` keys or accept a missing `storage` section.
They refuse a destination without its inline secret, and they ignore
`secret_env`, sending generic webhooks unsigned. Before a downgrade, restore
literal secrets and `storage.connection_string`.

## Unknown playbook keys

Releases after 0.26.0 refuse unknown keys at every level of `playbooks.yaml`
and in `PUT /v1/config/playbooks`. Earlier releases ignored them, so these keys
never took effect. Before upgrading, edit `playbooks.yaml`:

- Rename `correlation_override:` to `correlation:`. ADR 022 and the 0.18.0
  changelog used the wrong name, and earlier releases ignored the per-playbook
  override written that way.
- Delete `match.protocol`, and `match.source` unless the release you install
  [supports it](#check-playbook-order-and-matchers). Earlier playbooks never
  honored them, so a playbook scoped to one detector or protocol applied to
  every event of its vector.
- Delete `default_playbook`. Events of an unknown vector use the playbook that
  matches `vector: unknown`.
- Delete any other key not in the
  [configuration reference](../reference/configuration.md#playbooksyaml).

An unknown key stops startup with an error that names the file and the key. A
reload that meets one keeps the running playbooks and logs the key, and `PUT`
returns `400` naming it. Older binaries ignore these keys, so a cleaned file
also works after a downgrade.

## Mitigation origin mode

Migration 015 adds `origin_mode` to mitigations. Each new mitigation records the
mode that admitted it, `dry-run` or `enforced`. The value describes intent, not
speaker acceptance, and the migration writes no announcement records.

Rows created before the migration have no recorded origin. On the first start
after it, prefixd tags this POP's active and escalated rows with the
configured `mode` and writes one system `tag_origin_mode` audit entry with the
count. Pending, withdrawn, expired and rejected rows keep an unknown origin, and tagging
doesn't change a row's revision, so pending withdrawals still complete. The tag
assumes those rows were created in the mode you start with. That's why you
upgrade without changing `mode`. If you can't, withdraw live rehearsal
mitigations with the old binary first.

A dry-run mitigation is never desired speaker state:

- Reconciliation never announces it, in either mode.
- Its withdrawal or TTL expiry completes locally, with no speaker deletion.
- In enforced mode, a detector event for its rule returns `409` instead of
  extending the simulation. The event isn't stored, so the detector can retry it.

Enforced startup refuses to run while this POP has an unexpired dry-run
mitigation without a pending withdrawal. The error names the count and the flag.
Keep the configuration, stop the controller and run the new binary once:

```bash
prefixd --config /etc/prefixd --retire-dry-run-intent
```

The one-shot command applies migrations, then saves and completes a local-only
withdrawal for each such mitigation, with the system actor
`retire-dry-run-intent` and a fixed reason. Each one writes the usual `withdraw`
audit entry. It exits without connecting to the speaker or starting the API or
reconciliation loop. Repeating it retires nothing new. Then start normally.
Expired dry-run rows and pending dry-run withdrawals don't block startup; the
scheduler completes them locally.

With Compose, `unless-stopped` can leave a refused controller in `Restarting`.
Follow the [profile-specific recovery steps](../cookbook/dry-run-rollout.md#5-switch-to-enforced)
to stop only the selected controller and run the one-shot with the same
configuration while PostgreSQL and the original speaker remain running.

prefixd reads `mode` only at startup. `POST /v1/config/reload` doesn't change
it, so every mode switch passes through this check.

With [leased FlowSpec](../reference/configuration.md#leased-flowspec) or
[leased blackholes](../reference/configuration.md#leased-blackholes), a
dry-run controller never renews the injection lease, because renewal is a
speaker mutation. Switching an enforced leased controller to dry-run
therefore lets its leased FlowSpec rules and blackholes lapse at the speaker
within `blackhole.lease_seconds`, while the enforced rows stay in the database.
Withdraw them first, then switch the mode.

Downgrading below this release removes the protection: an older binary ignores
`origin_mode`, and in enforced mode its reconciliation announces unexpired
dry-run mitigations. Retire dry-run intent before you downgrade. Rows an older
binary creates have no origin and are tagged at the next start.

This queue covers withdrawals. Durable create/replace intent and target/process
generation fencing remain separate work; it is not a complete announcement
ledger or an active-active controller protocol.

## Secure session cookies

Session cookies are now `Secure` by default unless `auth.mode` is `none`,
including behind a TLS-terminating proxy. Previously only native `http.tls` set
the flag. Browsers do not send a Secure cookie over plain HTTP, so a deployment
reached over `http://` that keeps an older configuration shows this symptom:
`POST /v1/auth/login` returns 200, then `/v1/auth/me` returns 401 and the
dashboard loops back to sign-in.

Fix it in one of two ways:

- Serve the dashboard and API over HTTPS, for example
  [through nginx](deployment.md#https-via-nginx-recommended-for-production).
- Set `http.secure_cookies: false` and restart the controller. The shipped
  Compose configurations already do this for the plain-HTTP quickstart.

The controller logs the effective value at startup as `secure_cookies` on the
`session cookies` event.

## Per-class rate limits

`http.rate_limit.events_per_second` and `burst` used to size one bucket for the
whole listener. They now size one bucket per request class (`ingest`, `signals`,
`mutation`, `read`, `auth`) and per client address; see
[rate limiting](../reference/api.md#rate-limiting). The keys and defaults are
unchanged, but total admitted load can reach the number of classes times the
number of clients times the old cap. If you set a low cap to protect PostgreSQL
or the speaker, re-evaluate it before upgrading.

The client is the TCP peer address. In the default Compose stack every detector
and CLI request arrives from nginx and every browser session from the dashboard
container, so those groups each share one bucket per class; see the
[configuration note](../reference/configuration.md#rate-limiting).

## Withdrawal reasons are required

Releases after 0.26.0 require a reason on every operator withdrawal, so the
audit trail records why the operator acted. This applies to
`POST /v1/mitigations/{id}/withdraw`, `POST /v1/mitigations/withdraw` and
`POST /v1/diversions/{id}/withdraw`. Diversion withdrawal no longer records
`operator withdrawal by <user>` when the reason is missing. Each endpoint
responds:

| Request | Status |
| --- | --- |
| `reason` is empty or whitespace only, or over 1,024 UTF-8 bytes | `400`, JSON `{"error": "invalid request: reason must contain text and be at most 1024 UTF-8 bytes"}` |
| JSON body without `reason`, such as `{}` | `422` |
| No body and no `Content-Type: application/json` | `415` |
| Empty body with `Content-Type: application/json` | `400` |

Update scripts and clients to send the header and a nonblank reason. Diversion
withdrawal needs an administrator session cookie, as in
[scrubber diversion](scrubber-diversion.md#preview-confirm-and-withdraw); the
mitigation endpoints take the same body with an operator API token:

```bash
curl -X POST "$PREFIXD_API/v1/diversions/$ID/withdraw" \
  -H "Cookie: $PREFIXD_SESSION_COOKIE" \
  -H 'Content-Type: application/json' \
  -d '{"reason":"Attack ended; verified at the edge"}'
```

`prefixdctl mitigations withdraw` and `prefixdctl diversions withdraw` refuse a
blank `--reason`, and `diversions withdraw` now requires one. An older
`prefixdctl diversions withdraw ID` run without `--reason` sends `{}` and gets
`422` from an upgraded controller; upgrade the CLI or pass `--reason`. Detector
unbans withdraw inside the controller and are unaffected, and the bundled
FastNetMon script already sends a reason.

## Multi-step playbooks

The controller runs only the first step of a playbook. Releases after 0.27.0
ship `configs/playbooks.yaml` with one step per playbook, and startup, reload
and `PUT /v1/config/playbooks` log a warning for each playbook with more than
one step. Mitigation behavior is unchanged: a later step never ran.

Compose installs copy the shipped playbooks into the `prefixd-config` volume
only when the file is missing, so an existing volume keeps the file an earlier
release installed. Its `udp_flood_police_first`, `syn_flood_police` and
`ack_flood_police` playbooks each carry a second `discard` step, and the
upgraded controller logs three warnings on every start and reload. To clear
them, delete step 2 of each playbook in the dashboard playbook editor, or in
`/etc/prefixd/playbooks.yaml` followed by a reload. Keep the first step as it
is; it is the one that runs.

---


## Bare Metal Upgrade

[Verify the release](#verify-a-signed-release) and run the new `prefixd
--check` with the service environment and configuration. Follow the same
[lease and backup checks](#controller-restart) without the Compose wrapper:
stop inputs and all writers (`sudo systemctl stop prefixd` on each host),
then take and test the final PostgreSQL backup. Keep the speaker running.

Install the verified daemon and start it with `sudo systemctl start prefixd`.
Check migrations, authenticated health, reconciliation and receiving routers
before [switching clients](#update-the-clients) and resuming inputs.

---

## Database schema version and downgrade

A start applies only the migrations the database has not recorded, each in its
own transaction under a PostgreSQL advisory lock, so a second controller waits
instead of racing the first through the same DDL. `schema_migrations` is
therefore a positive statement of the schema version, and the controller acts on
it: when the database records a migration newer than the binary knows, startup
refuses with

```text
database schema is newer than this binary: it records migration 21, this binary
knows up to 20; start a release that includes that migration, or restore the
pre-upgrade database backup
```

Do not rename, delete or rewrite `schema_migrations` rows to get past it. An
older binary reads the newer schema as its own: it ignores cleanup state it does
not understand and can reannounce a requested deletion, as
[pending withdrawals and rollback](#pending-withdrawals-and-rollback) describes.

The refusal only protects binaries that carry it. A 0.27.0 or older controller
has no check and runs against whatever schema it finds, so it is not a downgrade
boundary for those releases.

Version skew matters only across a release that adds a migration. The release
after 0.27.0 adds migration 021, which only narrows the unique scope index
`idx_mitigations_active_scope` to `active` and `escalated` rows. It cannot fail
on existing data, and 0.27.0 runs unchanged against it. The same release adds
migration 022, the API token table, which rules out a rolling replacement and
starting 0.27.0 again: see [one-way release](#one-way-release). Migration 023
rewrites only the victim text of live rows
([canonical victims](#canonical-victims)).
For any other release that adds a migration:

- The first upgraded controller to start migrates the database, even in
  standby, and older controllers on that database, including the active one,
  then run against a schema they do not know. That release's upgrade notes
  state whether a rolling replacement is still safe; if they do not say it is,
  stop every older controller first, and keep the stop short when leased
  FlowSpec is on, because nothing renews the lease while no controller runs.
- The release is one-way. Rolling it back means restoring the pre-upgrade
  backup, below, not starting the previous binary against the migrated
  database.

The controller allows 300 seconds to acquire the migration advisory lock.
Each migration then has a 2-second timeout **per lock acquisition**, not per
file. A lock timeout rolls back that attempt. With one blocked lock per
attempt, five attempts can spend 10 seconds waiting plus just under 7.5
seconds in backoff. Multiple locks and execution time can add more. A fifth
timeout stops startup with the migration's version and name. A long
transaction holding a lock on a table
that the migration's file under `migrations/` alters is the usual cause. This
query lists the sessions holding table locks, oldest transaction first, and
works after the start has failed:

```sql
SELECT a.pid, a.xact_start, a.state, l.relation::regclass, l.mode, a.query
FROM pg_locks l
JOIN pg_stat_activity a USING (pid)
WHERE l.locktype = 'relation' AND l.granted
ORDER BY a.xact_start;
```

While a start is still retrying, `pg_blocking_pids` names the blocker directly:

```sql
SELECT pid, pg_blocking_pids(pid), state, query
FROM pg_stat_activity
WHERE wait_event_type = 'Lock';
```

Let the blocking transaction finish or end it, then start again.

A database whose `schema_migrations` is absent or empty predates version
tracking. The controller replays migrations 1-3, whose statements are all
`IF NOT EXISTS` and leave existing tables, indexes and rows alone, then applies
and records the rest. Stored events, mitigations, pending withdrawals and audit
history are not rewritten.

A controlled downgrade restores a backup; it never runs an older binary against
the migrated database. For the 0.30.0 → 0.29.1 schema pair (028 → 027), restore
into a **separate** database and use [rollback 0.30.0 to
0.29.1](#rollback-0300-to-0291). For other releases:

1. With the newer release still running, pause inputs and drain pending cleanup
   on the original target, following the sections above for the parts of the
   schema that changed.
2. Stop the controller.
3. Restore the database backup taken immediately before the upgrade into a
   fresh database.
4. Start the older binary against the restored copy, and verify that speaker
   state matches the restored intent before connecting it.

Keep the backup and the newer binary until the downgrade is verified. A restore
does not undo speaker mutations.

---

## Rollback

Keep the previous binaries/images and configuration before upgrading. A downgrade
needs explicit compatibility with the current schema, desired intent, durable
withdrawal queue and speaker ownership rules. An additive migration or
`IF NOT EXISTS` does not establish that compatibility: an old binary can ignore
new cleanup state and reannounce a requested deletion.

Pause inputs, drain pending cleanup on the original target, verify local and
receiving-peer state, and stop the controller before any supported downgrade.
Keep history and immutable target references when changing backend or endpoint.

A database restore does not undo speaker mutations. It can resurrect older
Active rows or lose pending withdrawals. The [restore drill](#one-way-restore-drill)
shows a completed withdrawal lost when the same rule returns Active.
Treat database disaster recovery as a
separate coordinated restoration of controller and speaker state, with an
explicitly reviewed version/state recovery plan; do not restore a backup as the
routine undo step for a speaker switch.

### One-way restore drill

For later releases that add migrations, rehearse a restore, not an in-place
downgrade. Run `python3 scripts/test-restore-live.py v0.30.0` for the first
such release after 0.30.0. For subsequent migrations pass the previous
release tag. Repeat with `--postgres-major 18` to exercise the other Compose
pin. The script builds that tag and the candidate commit, uses a
private PostgreSQL container and runs controllers in dry-run mode with the
in-process speaker. It prints the directory containing the logs.

1. Start the older release with its own configuration on an empty database.
   Create a working token and an active dry-run mitigation. Stop all writers.
   Take a complete backup before upgrading and record its digest and schema.
2. Start the candidate with its own configuration. Verify readiness and the
   latest schema. Withdraw the original mitigation, submit a new detector ban
   and confirm a retry conflicts. Revoke the original token and verify rejection.
   Pause automation and submit another ban. Check that it was recorded as
   `paused` without creating a rule. A missing pause table fails the drill
   if the candidate ships the pause migration. Earlier development runs report
   `pause=SKIPPED` and cannot qualify a pause release.
3. Restart the candidate and check that the changes persist. Stop it.
   **Only in this disposable drill**, verify that the older binary refuses
   the upgraded database specifically because its schema is newer.
4. Restore the backup into a fresh database with `pg_restore --exit-on-error`.
   Check the original schema and start the older release there. Verify
   readiness and authenticated health. Before replaying anything, verify that
   the withdrawn mitigation is Active again under its original ID. The revoked
   token works again, the pause is gone and replaying both post-backup event
   IDs creates rules, including the ban previously held by the pause.

In recovery, keep detectors and management clients isolated and follow the
release-specific recovery procedure, such as
[Schema 029 is one-way](#schema-029-is-one-way). The drill does not authorize
reconnection.

### Rollback 0.30.0 to 0.29.1

> Historical procedure for this release pair only. Later one-way migrations
> use the [restore drill](#one-way-restore-drill), not `prefixdctl rollback`.

The live rollback test covered rustbgpd 0.88.0 and GoBGP 4.10.0.
The test ran the controller binaries on the host with a local scrubber readiness stub and no dashboard.
After `--commit`, neither speaker reannounced the withdrawn rule to the test peer.
In separate runs without `--commit`, both speakers announced it again.
This checks the control plane, not router enforcement. The access checks
rejected a stale callback but did not test a fresh directory sign-in.

`prefixdctl rollback` prepares a **restored copy** of the final 0.29.1 (schema
027) backup for startup after 0.30.0 (schema 028). It compares the restored copy
with the stopped 0.30.0 database, then either previews the changes, applies them
atomically to the restored copy, or verifies the result after startup. It never
restores a backup, drops a database, runs migrations or a controller, rewrites
configuration or calls a speaker. You restore the backup yourself into a
separate database; only the 0.29.1 controller does the routing work.

This procedure handles only the direct 028 → 027 pair. Older pairs keep the
procedures in their release sections. Keep the stopped source **S** and the
restored target **T** until verification finishes. Never point a controller at S
after stopping it, and never let a controller, dashboard or management client
reach T before commit.

#### Before upgrading to 0.30.0

- Stop every 0.29.1 controller and writer that shares the database, then take
  the **final** whole-database backup, including both sequences. This is the
  dump rollback restores; a rehearsal, hot dump or earlier dump is not a
  substitute. Record its provenance, time and digest independently, test a full
  restore into an isolated database, and protect the backup as a secret. Keep
  the old 0.29.1 binary, images, configuration, and credentials stored outside
  PostgreSQL.
- Confirm the old configuration uses the same POPs, speaker targets, mode, VPN
  snapshots, ownership and scrubber profiles. Prepare a maintenance role with
  full database visibility, lock and read permissions, target DML and ownership
  of both target sequences. Use direct, session-pinned connections with
  protected transport; transaction pooling and read replicas are unsuitable.

#### While 0.30.0 is still running

- Confirm that a local Admin from the backup can still sign in on S. Rollback
  requires at least one usable Admin with the same UUID on both databases.
  A new account with the same username does not qualify. Review access and
  configuration changes outside PostgreSQL separately.

- Stop detector delivery, queued retries and other writers, leaving only
  isolated operator access for draining. Withdraw every post-backup live
  mitigation, let pending withdrawals and held unbans finish, and drain every
  enforced scrubber diversion, including both legs. Do not drain surviving
  ordinary protections just to make counts match. Resolve speaker faults on
  0.30.0; never delete withdrawal rows or edit mitigation rows to get past a
  blocker.
- Source and target speaker bindings and the safelist must agree. Resolve a
  changed protection on the owning release under review or abandon the
  rollback; never remove protections to force a match.
- Stop every 0.30.0 controller and standby across all POPs, automatic restarts,
  CLI writers, cleanup and maintenance jobs. S must remain stopped and unchanged
  while comparing and committing.

#### Restore and preview on isolated databases

Restore the final 0.29.1 backup into a fresh database T, on the same cluster,
another disk or another host, using stop-on-error (`pg_restore` or
`psql -X -v ON_ERROR_STOP=1`). Confirm the complete restore of both sequences
and schema 027, and keep T unreachable by controllers and management clients.
Never overwrite S; preserve it with its audit and withdrawal history.

Set both URLs through your secret store, never command-line arguments:

```bash
export PREFIXD_ROLLBACK_SOURCE_URL='postgresql://…/stopped-028-source'
export DATABASE_URL='postgresql://…/restored-027-target'
```

Use the **new 0.30.0** `prefixdctl` for every rollback invocation. It needs no
API token and makes no HTTP, speaker or migration call:

```bash
prefixdctl rollback
prefixdctl --format json rollback
```

The preview takes bounded locks on both databases, tries the migration advisory
lock and every registered POP's controller fence, and rolls both transactions
back. It makes no durable change and allocates no sequence value. A held fence
blocks immediately; a table writer can cause a lock timeout. Compare the
reported activity times (activity, not
backup time), IDs, counts and omissions with the backup record. Exit 0 means no
blockers were found, **not** permission to start 0.29.1; exit 1 means a blocker
or runtime failure; exit 2 means invalid usage. With any blocker, nothing was
written. After any restart of a controller or writer, stop everything again and
repeat the preview.

Common blockers and remedies:

- A live source mitigation absent from the restored live intent, pending source
  withdrawals, a live source unban deferral, or undrained source diversions:
  resume S in isolation and finish those on 0.30.0, then stop S and compare
  again. A hold deadline alone is not a deferral.
- Changed bindings or safelist, inconsistent history or diversion identity,
  unsupported verifier, or no usable local Admin: verify the final backup and
  POP/target identity, resolve on the owning release, or restore the correct
  complete backup. For a local-only retirement of enforced restored intent, keep
  S and require separately reviewed ownership recovery; never issue a restored
  TTL delete against a possible foreign owner. Never work around these by
  editing rows, deleting requests or resurrecting an account.
- Schema, layout, visibility, sequence, lock-busy, or clock refusals: check the
  direction, complete restore, permissions, competing sessions and synchronized
  clocks. Do not run migrations or DDL by hand.

**May be withdrawn early** is a warning, not a blocker: surviving rules whose
last detector event changed after the backup, except when the restored event
came from the FastNetMon host adapter, may be ended by an old Alertmanager
resolve or FastNetMon hostgroup unban. The warning does not change the exit
code. T does not have events stored after the backup, so a detector that resends
one is treated as sending it for the first time. Discard queued detector
deliveries from before the rollback instead of replaying them, then let
detectors report current attacks. Watch the listed rules after reopening alert
delivery, and create a manual rule if one is withdrawn while an attack
continues. Never patch `last_event_id` or force-expire a rule to clear the
warning.

#### Commit and enforce the clock gate

```bash
prefixdctl rollback --commit
prefixdctl --format json rollback --commit
```

`--commit` makes a fresh locked comparison; it does not reuse a preview. If
safe, it applies every target change in **one** transaction on T, leaving S
read-only, and inserts one `rollback.apply` audit receipt last. It prints
`rollback applied` with the receipt UUID only after a known successful commit.
Running it again after success prints `already applied; 0 changes` after
checking the receipt and exact postconditions; it changes nothing. There is no
force or partial switch. A failed check or write rolls back everything.

For an already due rule or one retired on S, the command sets expiry to the
earliest of T's existing expiry, creation time and transaction time minus one
hour. Other rules keep the earlier of the two expiries. It never extends a rule
or changes its revision, status or pending request. The old controller finishes
restored pending operations under their original IDs. Otherwise the old audit
records TTL expiry, not the actor who withdrew the rule on S. Keep S for that
history. The receipt records the affected IDs, deadlines, counts, next
sequence values and checksums, not a copy of the rules or credentials.
Verification allows only diversions outstanding at commit to drain. Finished
diversions must stay unchanged. A live mitigation keeps its reason until a
withdrawal completes. Expiry preserves the original reason.

If the connection is lost after COMMIT is sent, the outcome is **unknown**, not
success or failure. The command exits 1 and reports `rollback commit outcome
unknown`. Keep both databases isolated and never start 0.29.1 on an unknown
outcome. Restore connectivity and repeat the same `prefixdctl rollback --commit`.
Under both sets of locks it checks the receipt and postconditions: a committed
rollback reports `already applied; 0 changes`; with no receipt and all blockers
clear it plans and commits again from scratch; a receipt or state that does not
match refuses rather than repairing by guess.

Compare the CLI UTC with both database clocks before startup. The command
displays the latest forced deadline and the target transaction time and refuses
observed absolute skew of an hour or more, or a host clock at or before the
latest forced deadline. Run it from the intended controller host where possible
with synchronized clocks. Before starting **each** 0.29.1 process, independently
check that the host UTC is strictly greater than every forced deadline and
synchronized with the database; equality is not sufficient. If a host is an
hour or more behind, keep it stopped, synchronize it and recheck. CLI success
cannot certify another host's clock.

#### Start 0.29.1 and verify

After a known successful commit and the clock gate, point only the **0.29.1**
controllers at T, using their original mode. Do not run 0.30.0 on T, even as
standby, and do not use a dry-run detour. Keep ingress closed, including
dashboard sign-ins. Wait for active fence acquisition, reconciliation and
scrubber ticks; the old controller drains restored diversions, completes
restored pending requests and processes the forced expiries through its own TTL
path. Check speaker state separately before reopening.

```bash
prefixdctl rollback verify
prefixdctl --format json rollback verify
```

`verify` is a strictly read-only convergence check after a known successful
commit and old startup. At least one registered POP must hold its fence on T.
Every POP with a live rule, unfinished withdrawal or outstanding diversion
must hold its fence. The same applies to any POP with a deadline, pending
operation or diversion to drain in the receipt, even after that work finishes.
Check the controllers for any POPs reported as missing a required fence, then
rerun `verify`. A retired POP can still have a binding. For bindings without
work, `no active controller` is a warning, not a blocker. A held fence on S
still blocks verification.

`verify` observes fences but never takes write locks, writes, repairs,
advances sequences or inserts audit rows. Passing `--commit` before or after
`verify` is a usage error, exit 2. If there's no valid receipt and the commit
outcome is unknown, keep both databases isolated and repeat
`prefixdctl rollback --commit` before startup.

Exit 0 confirms the required fences and database work. It does not mean the
controller has run its first reconciliation pass against the speaker. Exit 1
means verification is pending or failed. A restored diversion takes about two
minutes to drain, so `pending` is normal during that time.
If `verify` also reports an access failure, investigate it now. Waiting for
a fence or a diversion to drain will not fix it.

Check the reported outstanding IDs and POPs, let the old controller
retry, repair speaker connectivity or isolate the discrepancy, and rerun
`verify`; do not repeat `--commit` to clear pending work. Verify checks the
receipt and IDs, terminal states, no unresolved requests or outstanding
diversions, desired rules by POP, no unexpected live IDs, purged sessions,
grants and logins, revoked tokens, surviving operators, directory tombstones
and cutoffs, and sequence floors without consuming a value. It cannot prove a
route was never sent.

#### Check speakers and access before reopening

Database verification is not a speaker receipt. For each POP, compare the
desired rules in both directions, including siblings on the same victim and
foreign rules that must remain untouched, and check exact family, NLRI, action,
owner and peer. With rustbgpd, check retained local intent, the accepted RIB,
`rbgp flowspec advertised` for global and configured VPN IPv4/IPv6 families, and
`rbgp rib --prefix … advertised` for frozen blackhole host routes, plus both
diversion legs and lease recovery. Leased rules can disappear during downtime
(60 seconds by default); unleased rules on either backend can outlive their
TTL. With GoBGP, check the accepted global IPv4/IPv6 FlowSpec RIB and each
peer's Adj-RIB-Out; GoBGP has no VPN, blackhole or lease claim. A failed or
ambiguous delete stays pending, blocks replacement and must converge; never
clear it by hand.

Before the first sign-in, confirm that T has no dashboard sessions, directory
grants or outstanding login attempts. Test in isolation that old cookies,
outstanding callbacks, revoked tokens and superseded passwords fail. A surviving
local account uses its **current password from S**: rollback copies the validated
verifier, not a temporary password. It deletes removed local accounts and
their preferences and never imports new accounts or tokens. Tokens missing or
revoked on S stay unusable, even if they had already expired on T.

A directory deletion or advanced sign-in cutoff on S leaves a tombstone on T
and removes the identity's preferences, even if the user signed in again on S.
A fresh authorized sign-in can restore that identity. Deny access at the IdP
for permanent removal. Test fresh authorized access and unchanged tokens.

Discard queued detector deliveries from before the rollback, even if no rules
were listed as **may be withdrawn early**. Reopen ingress and detector delivery
only after database verification, speaker checks and access checks pass.
Once T has started, do not switch back to S without a separate recovery
decision. Retain the receipt, both backups and the evidence under the incident
retention policy.

---

## Checking Migration Status

After an upgrade, confirm all migrations applied. This CLI command connects
directly to PostgreSQL using `DATABASE_URL`; it does not query the HTTP API:

```bash
# DATABASE_URL must point to this deployment's database.
prefixdctl migrations
```

---

## Version-Specific Notes

### v0.32.0 → 0.33.0

**Bundled rustbgpd installation.** Leave the controller running. Follow
[Upgrade the bundled Compose installation](#upgrade-the-bundled-compose-installation)
with `version=0.33.0`. From the deployment directory, use the verified 0.33.0 command:

```bash
prefixdctl --token-file .prefixd/cli.token update apply 0.33.0 --plan
prefixdctl --token-file .prefixd/cli.token update apply 0.33.0
```

Before confirming, check that incident clients accept `router_session_down`
and optional `detail` as described in [Router session alerts and migration 047](#router-session-alerts-and-migration-047).
The command tests a backup and stops the controller itself.

**Manual upgrade.** Check incident clients as above.
Stop every controller sharing the database, verify a PostgreSQL backup at
schema 46, pull the new controller and dashboard images, start the active
controller to apply migration 047, verify schema **47/47** in
`prefixdctl status`, and then start any standby controllers. rustbgpd 0.90.3
stays accepted (the minimum remains 0.88.0), so the speaker can keep running
during the controller update. To go back, stop every controller and restore the
schema 46 backup following the
[database downgrade procedure](#database-schema-version-and-downgrade).

**After either upgrade**, schedule a quiet window for the speaker. `update apply`
and `update back` leave the running speaker in place. A later `docker compose up -d`
with the new Compose file can replace rustbgpd 0.90.3 with 0.90.4.

[Remove the example router neighbor](#example-router-neighbor) if present.
Before [moving to rustbgpd 0.90.4](#move-rustbgpd-to-0904), run
`rustbgpd --check --strict` with 0.90.4. It refuses blank `[peer_groups]` or
`[policy.neighbor_sets]` names, neighbor `0.0.0.0`, and `slow_peer_isolation = true`
with effective `slow_peer_duration = 0`.
If both removing the example neighbor and moving to rustbgpd 0.90.4 apply, edit
the speaker config before recreating the speaker container so BGP sessions drop
only once. Recreating the speaker ends its BGP sessions and withdraws every
injected rule. While prefixd stays running, active mitigations come back
automatically: leased rules (the shipped default) re-add within seconds once
prefixd detects the restarted speaker's new incarnation, and unleased rules
return on the next reconciliation poll (`timers.reconciliation_interval_seconds`,
30 seconds by default). Rules added by another tool do not come back; withdraw
active [scrubber diversions](#scrubber-diversion-and-downgrade) first.

### v0.31.1 → 0.32.0

**Read first.** These changes need action:
- [PostgreSQL 16 minimum](#postgresql-16-minimum): use PostgreSQL 16 or 18; older servers refuse to start.
- [Length limits for customer IDs and the POP](#length-limits-for-customer-ids-and-the-pop): shorten long customer IDs; `--check` refuses them and long POPs.
- [Inventory ownership by longest prefix](#inventory-ownership-by-longest-prefix): compare overlapping customer networks by hand; `--check` refuses a network or asset listed for two customers.
- [Changed answers when creating mitigations by hand](#changed-answers-when-creating-mitigations-by-hand): handle `503 creation_unknown` by checking for the mitigation, and remove unknown fields from blackhole requests.
- [Unban hold and migration 040](#unban-hold-and-migration-040): with a hold set, do not store `unban_hold_until` as a fixed deadline; update SQL that reads the old column.
- [Attacks sent by customers and migration 042](#attacks-sent-by-customers-and-migration-042): replace copied cleanup SQL (sent attacks kept 90 days) and review `event.outgoing_only` filters and custom vacuum settings.
- [Separate detector incidents and migration 041](#separate-detector-incidents-and-migration-041): update health and webhook clients, and match both incident log messages.
- [Dashboard CSV exports](#dashboard-csv-exports): update any script that splits dashboard CSV exports on commas instead of using a CSV parser.
- [Transit providers and migration 045](#transit-providers-and-migration-045): only with provider blackholes, add `blackhole.upstreams` and check it.
- [FastNetMon SYN and ACK floods in the notify script](#fastnetmon-syn-and-ack-floods-in-the-notify-script): only with `prefixd-fastnetmon.sh`, replace installed copies after the upgrade and check the `ack_flood` playbook.
- [Move rustbgpd to 0.90.3](#move-rustbgpd-to-0903): read before the separate speaker update.

Run the commands below in the deployment directory with Bash. `new` is the new release checkout; set `api` to your trusted local origin if not using `http://localhost`. Continue only after each command succeeds.

```bash
profile=rustbgpd
dc() { docker compose --profile "$profile" "$@"; }
ctl() { dc exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin "prefixd-$profile" prefixdctl "$@" < .prefixd/cli.token; }
rules() { dc exec -T postgres psql -X -U prefixd -d prefixd -v ON_ERROR_STOP=1 -c "SELECT mitigation_id, victim_ip, action_type, customer_id, expires_at, expires_at - now() AS time_left FROM mitigations WHERE status IN ('active','escalated') ORDER BY expires_at"; }
lease() { printf 'Authorization: Bearer %s\n' "$(<.prefixd/cli.token)" | curl -fsS -H @- "${api:-http://localhost}/v1/health/detail" | jq -e '.speaker.lease'; }
```

**GoBGP instead.** GoBGP has FlowSpec only, no blackholes. Set `profile=gobgp`, use `configs/prefixd-gobgp.yaml` in place of `prefixd.yaml`, skip `lease` and step 6, and make these changes in this order:

- **Step 1:** before staging, also `cp -a docker-compose*.yml configs.pre-0.32.0/` to keep the old Compose and override files.
- **Step 2:** after copying the new files, move `ports` and `networks` overrides from `gobgp` to `gobgp-net`, repeat any `logging` override on `gobgp-net`, and check `dc config -q` and `dc config gobgp-net | grep -E 'host_ip|target|published'` before step 3. A leftover `networks` fails step 3; a leftover `ports` fails step 4.
- **Step 4:** run `dc up -d --no-build --wait --wait-timeout 120` instead of the `--no-deps` command. It must create `gobgp-net` and recreates `gobgp`, `dashboard` and the controller; `--no-deps` fails with `cannot share network namespace with service gobgp-net: container missing`. BGP sessions and rules are gone for about 5 seconds plus the routers' reconnect time. `gobgp` starts with an empty RIB, so expect one repair per active FlowSpec rule on the first pass and zero afterward; export-evidence reasons (`*_export_unexported`) do not apply.
- **Step 5:** skip the dashboard (already recreated); run only `dc up -d --no-deps --no-build --force-recreate prometheus`.
- **Step 7:** keep the new Compose file and `gobgp-net` (recommended: no BGP session or rule loss). In the step 7 `docker-compose.restore.yml`, replace `prefixd-rustbgpd` with `prefixd-gobgp`, put `DATABASE_URL` on `prefixd-gobgp`, pin `init` and `prefixd-gobgp` to `ghcr.io/lance0/prefixd:0.31.1`, and keep `dashboard` at `ghcr.io/lance0/prefixd-dashboard:0.31.1`; start `prefixd-gobgp` and `dashboard` with `--no-deps`. To revert the old Compose layout too, see [GoBGP network service](#gobgp-network-service).

1. **Save the old state and run the new checks.** Keep the old controller running. With standbys, finish steps 1 and 2 on every standby host too before step 3, which stops them all. A standby answers `ctl status` (`Status: standby`), `ctl speaker list-routes` and `lease`; run `rules` on the database host. Verify the release and export the new image references to `PREFIXD_IMAGE` and `PREFIXD_DASHBOARD_IMAGE` ([Verify before upgrading](#verify-before-upgrading), [Verify a signed release](#verify-a-signed-release), [Stage the images](#stage-the-images)). Save the configuration:

```bash
cp -a configs configs.pre-0.32.0 && cp -p .env .env.pre-0.32.0 &&
chmod go-rwx configs.pre-0.32.0 .env.pre-0.32.0 && mkdir -p configs.pre-0.32.0/volume
files=$(dc exec -T "prefixd-$profile" ls /etc/prefixd) &&
for f in playbooks.yaml inventory.yaml correlation.yaml alerting.yaml; do
  grep -qx "$f" <<< "$files" || continue
  dc exec -T "prefixd-$profile" cat "/etc/prefixd/$f" > "configs.pre-0.32.0/volume/$f" || { echo "STOP: $f was not saved"; break; }
done
dc run --rm --no-deps -T "prefixd-$profile" --check --config /etc/prefixd
ctl status && ctl speaker list-routes && rules && lease
```

Stop if a file was not saved: step 7 deletes files that have no saved copy. Require `configuration OK` from `--check`; fix each refusal named and repeat. The `icmp_flood_discard` warning is expected. The speaker is still running; record the rules and lease. With rustbgpd, leased rules stay while the lease lasts and unleased rules can outlive their TTL while no controller runs.

2. **Stage the four Compose files and `.env`.** Copy the four files from `$new` without replacing `configs/`, set the new images in `.env`, keep `COMPOSE_PROFILES`, `POSTGRES_PASSWORD` and `PREFIXD_POSTGRES_MAJOR`, and remove `PREFIXD_RUSTBGPD_IMAGE`:

```bash
cp "$new/docker-compose.yml" "$new/docker-compose.postgres.yml" . &&
cp "$new/scripts/postgres-guard.sh" scripts/ &&
cp "$new/grafana/prometheus-alerts.yml" grafana/
sed -i '/^PREFIXD_RUSTBGPD_IMAGE=/d; /^PREFIXD_IMAGE=/d; /^PREFIXD_DASHBOARD_IMAGE=/d' .env
printf '\nPREFIXD_IMAGE=%s\nPREFIXD_DASHBOARD_IMAGE=%s\n' "$PREFIXD_IMAGE" "$PREFIXD_DASHBOARD_IMAGE" >> .env
```

For rustbgpd, do not run a plain `docker compose up -d`: it can recreate the speaker (and on older stacks PostgreSQL). The commands below use `--no-deps`.

3. **Rehearse, stop all controllers and back up schema 39.** Repeat the stop on every host that runs a controller for this database, standby included. **No old controller may run when the new one starts.** An old standby takes over within seconds; the new controller then migrates the database under it and stays in standby, while the old one renews the lease but can no longer list, expire or withdraw rules. Before stopping, while the old controller runs, rehearse the backup and its restore test once with the new Compose files and time it; the 15 s example (stop, backup, test, start) is from a database with 5 events:

```bash
rehearsal=$(mktemp -d "$HOME/prefixd-rehearsal.XXXXXXXX") && echo "$rehearsal" &&
probe="verify_${rehearsal##*.}" &&
start=$(date +%s) &&
dc exec -T postgres pg_dump -U prefixd prefixd > "$rehearsal/final.sql" &&
test -s "$rehearsal/final.sql" &&
dc exec -T postgres createdb -U prefixd "$probe" &&
dc exec -T postgres psql -Xq -v ON_ERROR_STOP=1 -U prefixd -d "$probe" < "$rehearsal/final.sql" &&
dc exec -T postgres psql -X -U prefixd -d "$probe" \
  -c 'SELECT max(version) AS schema, (SELECT count(*) FROM mitigations) AS rows FROM schema_migrations' &&
dc exec -T postgres dropdb -U prefixd "$probe" &&
echo "rehearsal took $(( $(date +%s) - start ))s" && rm -r "$rehearsal"
```

Expect schema **39** and the original mitigation row count. The rehearsal dump is not the backup; a larger `events` table makes migrations 042 and 044 read under `ACCESS EXCLUSIVE` and lengthens the start. Directly before stopping, run `ctl status && rules && lease`: require `Pending withdrawals: 0`, `remaining_seconds` near `lease_seconds`, no overdue renewal, and the shortest `time_left` above the measured time plus `shutdown.drain_timeout_seconds` (5 s shipped; 30 s if unset) plus up to 30 s for in-flight requests. **The rehearsal does not measure the migrations or the start.** Unless you timed both on a restored copy and the total fits the lease with room to spare, upgrade only when no attack is running and no active rule is needed. Then stop and take the final dump; the rehearsal proved restore and timing, so a quick structural check is enough:

```bash
dc stop "prefixd-$profile"
umask 077
backup=$(mktemp -d "$HOME/prefixd-backup.XXXXXXXX") && echo "$backup" &&
start=$(date +%s) &&
dc exec -T postgres pg_dump -U prefixd prefixd > "$backup/final.sql" &&
test -s "$backup/final.sql" &&
dc exec -T postgres psql -X -U prefixd -d prefixd -At -c 'SELECT max(version) FROM schema_migrations' &&
grep -q '^COPY public.schema_migrations ' "$backup/final.sql" &&
grep -q $'^39\t' "$backup/final.sql" &&
grep -q '^-- PostgreSQL database dump complete' "$backup/final.sql" &&
echo "final dump took $(( $(date +%s) - start ))s"
```

Expect **39**. Keep the dump off the database volume. If the final check fails, do not migrate; restart the old controller with `dc start "prefixd-$profile"`.

4. **Start the new controller and expect schema 46.** It applies migrations 040 to 046 once, in one start. A failed start can already have migrated the database; see the way back below.

```bash
dc up -d --no-deps --no-build --wait --wait-timeout 120 "prefixd-$profile"
dc exec -T postgres psql -X -U prefixd -d prefixd -At -c 'SELECT max(version) FROM schema_migrations'
ctl status && ctl speaker list-routes && rules && lease
```

Expect schema **46/46**, the same eligible mitigation IDs, deadlines and speaker routes, and pending withdrawals from the backup finished on the first pass. With rustbgpd, expect a live lease with no overdue renewal; while no router peer is Established, active rules make health `degraded`: expect `flowspec_export_unexported` or `blackhole_export_unexported` and `router_session_down` (and `upstream_blackhole_not_sent` for provider blackholes). Wait for one successful reconciliation pass; expect zero failed passes and zero repairs. In the rustbgpd test, leased FlowSpec routes and an unleased blackhole route stayed on the speaker through the controller stop and start (0 s gap in every answered sample), with the same lease generation. An older binary refuses schema 46 with `database schema is newer than this binary: it records migration 46, this binary knows up to 39`. On each standby host, with its files staged in steps 1 and 2, start the upgraded standby after the active controller is ready, without `--wait` (`dc up -d --no-deps --no-build "prefixd-$profile"`; on GoBGP `dc up -d --no-build`, which creates `gobgp-net`) and check `standby` in `/v1/health/detail` and schema **46/46** in `ctl status`. Compose shows a standby as `unhealthy`, because `/v1/ready` answers `503` there.

5. **Replace the dashboard and Prometheus.** Reload open dashboard tabs afterward. The staged alert rules load when Prometheus is recreated.

```bash
dc up -d --no-deps --no-build dashboard
dc up -d --no-deps --no-build --force-recreate prometheus
```

6. **Move rustbgpd to 0.90.3 at a quiet time, not during an attack.** A speaker restart drops BGP sessions and every injected route. The controller adds rules to the speaker's local table in about a second (0.9 to 1.8 s observed without router peers); receiving routers remain without the rules until their BGP sessions return and converge. Rules added by another tool do not come back; withdraw scrubber diversions first. The shipped Compose file defaults to 0.90.3 once staged; check `.env` has no `PREFIXD_RUSTBGPD_IMAGE`.

```bash
dc config --images | grep rustbgpd:
dc pull rustbgpd
dc run --rm --no-deps -T rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml
dc up -d --no-deps --no-build --wait rustbgpd
dc exec -T rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock health
ctl status && ctl speaker list-routes && rules && lease
```

Expect `rustbgpd:0.90.3` in the image list, `config OK` from the strict check and `Version: 0.90.3` from health. After one reconciliation interval, compare `ctl speaker list-routes` and the rules on each receiving router with before; the local list covers FlowSpec only, so check blackholes separately. Send a test alert for every destination and check login, tokens, health and the audit log.

7. **Go back with the schema 39 backup.** The migrations are one-way. First stop every detector's delivery and its queued retries outside prefixd, or block it at the proxy or firewall, and stop changes by operators; keep this until the old version has reconciled. Otherwise a rule made after the next query stays on the speaker without a record. With the new controller still running, withdraw every live rule created after the backup, then let pending withdrawals finish:

```bash
dc exec -T postgres psql -X -U prefixd -d prefixd -c \
  "SELECT mitigation_id, victim_ip, created_at FROM mitigations WHERE status IN ('active','escalated') AND created_at > (SELECT applied_at FROM schema_migrations WHERE version = 46);" \
  -c "SELECT id, victim, status FROM scrubber_diversions WHERE status IN ('pending','active','withdrawing') AND created_at > (SELECT applied_at FROM schema_migrations WHERE version = 46);"
```

Withdraw each rule the query lists (dashboard, `ctl mitigations withdraw <id> --reason "before restore"`, or API). An Admin must also withdraw each diversion listed, under **Scrubbers** in the dashboard or with an Admin token; wait until each one is `withdrawn`, which can take two minutes. Continue only when both queries return no rows. Stop every controller on every host with `dc stop "prefixd-$profile"` and check that none answers `/v1/ready`: one left running would act on the speaker beside the restored one. Restore the dump into a fresh database on the running server and check schema 39:

```bash
dc exec -T postgres createdb -U prefixd prefixd_restored &&
dc exec -T postgres psql -Xq -v ON_ERROR_STOP=1 -U prefixd -d prefixd_restored < "$backup/final.sql" &&
dc exec -T postgres psql -X -U prefixd -d prefixd_restored -At -c 'SELECT max(version) FROM schema_migrations'
```

Expect **39**. Put back `configs.pre-0.32.0/prefixd.yaml` as `configs/prefixd.yaml` (GoBGP: `prefixd-gobgp.yaml`). With `docker-compose.inventory.yml`, also put back `configs.pre-0.32.0/inventory.yaml` as `configs/inventory.yaml`. Then restore `/etc/prefixd` while the controller is stopped:

```bash
dc run --rm --no-deps -T --entrypoint sh -v "$PWD/configs.pre-0.32.0/volume:/saved:ro" init -ec '
  for f in playbooks.yaml inventory.yaml correlation.yaml alerting.yaml; do
    if [ -f "/saved/$f" ]; then install -o 999 -g 999 -m 600 "/saved/$f" "/etc/prefixd/$f"; else rm -f "/etc/prefixd/$f"; fi
  done'
```

Write the saved 0.31.1 references into `docker-compose.restore.yml`:

```yaml
services:
  init:
    image: ghcr.io/lance0/prefixd:0.31.1
  prefixd-rustbgpd:
    image: ghcr.io/lance0/prefixd:0.31.1
    environment:
      DATABASE_URL: postgres://prefixd:${POSTGRES_PASSWORD}@postgres:5432/prefixd_restored
  dashboard:
    image: ghcr.io/lance0/prefixd-dashboard:0.31.1
```

Include any override files before `docker-compose.restore.yml` in `COMPOSE_FILE` (omit `docker-compose.override.yml` when the deployment has none), then start the old controller and dashboard without touching the migrated database or the speaker. With standbys, restore the configuration and write the same `docker-compose.restore.yml` on every host, start the active controller first, then each standby without `--wait`:

```bash
export COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml:docker-compose.restore.yml
dc up -d --no-deps --no-build --wait --wait-timeout 120 "prefixd-$profile" &&
dc up -d --no-deps --no-build dashboard
```

Expect schema **39/39**, tokens, login, alert configuration and dashboard working, the backup's rules and deadlines, and a pending withdrawal in the backup completed by the old controller; with rustbgpd, expect the old controller adopting the lease. Restoring loses every rule, event and audit entry made after the backup, an active pause set after it (automation is active again), and tokens created or revoked after it (a revoked token works again). Rules withdrawn after the backup can return. If 0.31.1 refuses to start because rustbgpd still holds a leased rule created after the backup, follow [Schema 029 is one-way](#schema-029-is-one-way) step 6. Never edit `schema_migrations` to start an older binary; if restored and live speaker routes cannot be reconciled, stay on 0.32.0 and fix it there.

### v0.31.0 → 0.31.1

This patch replaces the controller, the dashboard, `prefixdctl` and the
bundled Prometheus alert rules:

- **No migration.** Both 0.31.0 and 0.31.1 use schema 39. Controllers that
  share a database can be upgraded one at a time, standbys first; confirm
  health and lease renewal on one controller before replacing the next.
  [Going back to 0.31.0](#going-back-to-0310) needs no database restore.
- **No speaker or database change.** rustbgpd 0.88.0 remains the minimum and
  0.90.0 remains the Compose pin; GoBGP and PostgreSQL stay as they are. Keep
  the POP, `mode` and speaker target as they are.

**Still on 0.30.0?** Follow [v0.30.0 → 0.31.1](#v0300--0311) instead. It applies
migrations 029 to 039 once and requires the coordinated stop and verified backup.

#### Before the 0.31.1 upgrade

1. **Run the new `prefixd --check` while 0.31.0 still runs.** 0.31.1 refuses
   `0` for `http.rate_limit.burst` ([Rate limit burst
   minimum](#rate-limit-burst-minimum)) and
   `timers.reconciliation_interval_seconds` ([Reconciliation interval
   minimum](#reconciliation-interval-minimum)). Raise either setting to at
   least `1` before replacing the controller. It also refuses an IPv6 length
   with a leading zero, such as `2001:db8::/032`, in `safelist.prefixes`. The
   check does not read the database: run the query in [Safelist IPv6 prefix
   lengths](#safelist-ipv6-prefix-lengths) and delete such a row while 0.31.0
   still runs.
2. **Prepare Alertmanager attack labels.** Add `labels.victim_ip` and
   `labels.vector` on attack rules (or relabel them) and move to an
   operator-owned route label. Keep the old route to prefixd beside the new
   one until every alert that fired before the change has resolved. See
   [Alertmanager attack labels](#alertmanager-attack-labels).
3. **Update scripts and health clients:**
   - Hand-built `PUT /v1/config/alerting` scripts that send `"***"` secrets or
     kept `*_env` keys must include `saved_index`. See [Alerting API secret
     merge (`saved_index`)](#alerting-api-secret-merge-saved_index).
   - Scripts that run `prefixdctl operators create` must supply passwords of
     8 to 256 bytes. See [Password length in
     `prefixdctl`](#password-length-in-prefixdctl).
   - Health clients and alert routing must handle `retained`, `historical` and
     `PrefixdBlackholeExportUnknown`. See [Export evidence after
     0.31](#export-evidence-after-031).
4. **Check detectors and playbooks:**
   - Every field path of a generic webhook must select one value. See [Check
     webhook field paths](#check-webhook-field-paths).
   - An `icmp_flood` playbook with `require_top_ports: true` is no longer
     selected, and manual ICMP rules with `dst_ports` are refused. See [ICMP
     rules and destination ports](#icmp-rules-and-destination-ports).
   - More FastNetMon attacks are now `unknown`. Check that a playbook matches
     that vector and that its rate suits a rule for all traffic to the victim.
     See [FastNetMon vector selection after
     0.31](#fastnetmon-vector-selection-after-031).
5. **Plan the restart.** Keep the speaker running so BGP sessions stay up.
   Pause detector inputs and let pending withdrawals finish, and confirm that
   active rule lifetimes and lease remaining time outlast the restart. See
   [Controller restart](#controller-restart).

#### Install 0.31.1 with Compose

Run these in the deployment directory, keeping your configuration, `.env` and
overrides. Verify the release and export the `PREFIXD_IMAGE` and
`PREFIXD_DASHBOARD_IMAGE` digests as in [Stage the images](#stage-the-images).
Only then stage the `grafana/prometheus-alerts.yml` of the verified release.
For GoBGP, use `--profile gobgp` and `prefixd-gobgp` instead of
`prefixd-rustbgpd` and skip the lease check.

Check the mounted configuration with the **new** image while 0.31.0 still
runs:

```bash
dc() { docker compose --profile rustbgpd "$@"; }
ctl() {
  dc exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
    prefixdctl "$@" < .prefixd/cli.token
}
dc run --rm --no-deps -T prefixd-rustbgpd --check --config /etc/prefixd
```

Require `configuration OK`. Then take a verified backup off the database
volume:

```bash
umask 077
backup=$(mktemp -d "$HOME/prefixd-backup.XXXXXXXX") &&
echo "$backup" &&
probe="verify_${backup##*.}" &&
dc exec -T postgres pg_dump -U prefixd prefixd > "$backup/final.sql" &&
test -s "$backup/final.sql" &&
dc exec -T postgres createdb -U prefixd "$probe" &&
dc exec -T postgres psql -Xq -v ON_ERROR_STOP=1 -U prefixd -d "$probe" \
  < "$backup/final.sql" &&
dc exec -T postgres psql -X -U prefixd -d "$probe" \
  -c 'SELECT max(version) AS schema, (SELECT count(*) FROM mitigations) AS rows FROM schema_migrations' &&
dc exec -T postgres dropdb -U prefixd "$probe"
```

Expect schema **39** and the original row count. Keep the dump off the
database volume.

Replace the controller alone, then verify schema 39/39 with no new migration,
status, active routes, lease renewal and reconciliation counters as in
[Controller restart](#controller-restart). **When another controller shares the
database**, omit `--wait --wait-timeout 90` on every host, the active one too:
the other controller can take over during the restart. The replaced one is then
a standby, which never becomes `ready`, so `--wait` would fail. Confirm `ready`
on one controller and `standby` on the others before you replace the next:

```bash
dc up -d --no-deps --no-build --wait --wait-timeout 90 prefixd-rustbgpd &&
ctl migrations && ctl status && ctl speaker list-routes
```

Then replace the dashboard, reload open tabs and install matching standalone
`prefixdctl` ([Update the clients](#update-the-clients)):

```bash
dc up -d --no-deps --no-build dashboard
```

Install the updated alert rules by recreating Prometheus (in Compose a reload
can keep reading the old bind-mounted file):

```bash
dc up -d --no-deps --force-recreate prometheus
```

With a standalone Prometheus, copy `grafana/prometheus-alerts.yml` and reload.
Route `PrefixdBlackholeExportUnknown` alongside
`PrefixdBlackholeNotExported`; see [Export evidence after
0.31](#export-evidence-after-031). Record the new `PREFIXD_IMAGE` and
`PREFIXD_DASHBOARD_IMAGE` digests in `.env`.

On bare metal, follow [Bare Metal Upgrade](#bare-metal-upgrade) without
stopping other POPs or standbys together: upgrade standbys first, then the
active controller, then `prefixdctl`, the dashboard and the alert rules.

#### After the 0.31.1 upgrade

1. **Test every alert destination.** Alert deliveries no longer follow HTTP
   redirects. Press **Send test message** (or call
   `POST /v1/config/alerting/test`) for every destination and replace any URL
   that redirects with its final URL. See [Send a test
   alert](alerting.md#send-a-test-alert).
2. **Install the new FastNetMon notify script** on every Community host; an old
   one keeps sending the old vectors. See [FastNetMon vector selection after
   0.31](#fastnetmon-vector-selection-after-031).
3. **Resume detector inputs** and remove the old Alertmanager route only after
   every alert that fired before the change has resolved
   ([Alertmanager attack labels](#alertmanager-attack-labels)).

#### Going back to 0.31.0

Going back to 0.31.0 needs no database restore: both releases use schema 39.

**First take the old Alertmanager route away from prefixd.** 0.31.0 reads
`labels.instance` and `labels.alertname` as an attack again, so ordinary alerts
on that route can create rules. 0.31.0 also follows alert redirects again and
omits `retained` from health export summaries.

Pause inputs, let pending withdrawals finish, set `PREFIXD_IMAGE` and
`PREFIXD_DASHBOARD_IMAGE` to the 0.31.0 digests and replace the controller,
then the dashboard (do not leave the 0.31.1 dashboard against a 0.31.0
controller; see [Export evidence after 0.31](#export-evidence-after-031)). When
another controller shares the database, omit `--wait --wait-timeout 90`, as in
the upgrade, and confirm `ready` or `standby` before the second command:

```bash
dc up -d --no-deps --no-build --wait --wait-timeout 90 prefixd-rustbgpd
```

```bash
dc up -d --no-deps --no-build dashboard
```

For GoBGP, use `prefixd-gobgp` instead of `prefixd-rustbgpd`. Record the
0.31.0 image digests in `.env` again, reload open dashboard tabs and reinstall
matching `prefixdctl`. On bare metal, reinstall the 0.31.0 binaries and
restart `prefixd`.

### v0.30.0 → 0.31.1

Go directly to 0.31.1; there is no need to install 0.31.0 first. Follow
[v0.30.0 → 0.31.0](#v0300--0310) with the 0.31.1 images and binaries. Also do
what is listed [before](#before-the-0311-upgrade) and
[after](#after-the-0311-upgrade) the 0.31.1 upgrade, with 0.30.0 as the running
release. With Compose, recreate Prometheus once after the controller, so that it
reads the staged alert rules:
`docker compose up -d --no-deps --force-recreate prometheus`. Migrations 029 to 039 are one-way: going back to 0.30.0 needs the final
backup.

### v0.30.0 → 0.31.0

Follow the [upgrade checklist](#upgrade-checklist) in order; it links to every
step. Keep the speaker running and stop every controller that shares the
database: migrations 029 to 039 are [one-way](#schema-029-is-one-way), and going
back needs the final backup. rustbgpd v0.88.0 remains the minimum. Compose now
pins v0.90.0: [move the speaker](#move-rustbgpd-to-0900) afterward, as a
separate step.
See [changes in 0.31.0](#changes-in-0310) for the details by topic.

### v0.29.1 → 0.30.0

This release requires rustbgpd v0.88.0. Migration 028 runs before the version
check. Starting 0.30.0 against an older speaker applies migration 028 and then
exits, and 0.29.1 refuses the migrated database. Recovery is to upgrade the
speaker to 0.88.0 and start 0.30.0 again, not to go back. Until then no
controller runs, so leased rules lapse and unleased rules outlive their TTL.

#### Verify v0.30.0 before changing anything

Run this before pulling or replacing any container, in the shell you will use
for the upgrade. It requires **Python 3.11+**, **`gh`**, **`cosign` 3.1.6**
([Sigstore cosign installation guide](https://docs.sigstore.dev/cosign/system_config/installation/)),
**Docker Buildx**, and **`jq`**. A `v0.29.1` checkout does not have the
verification script, so the block clones `v0.30.0` into a temporary directory.
Your deployment checkout is not touched:

```bash
work=$(mktemp -d)
(
  set -eu
  tag=v0.30.0
  gh release download "$tag" --repo lance0/prefixd --dir "$work"
  commit=$(gh api "repos/lance0/prefixd/commits/refs/tags/$tag" --jq .sha)
  cosign verify-blob \
    --bundle "$work/prefixd-release-manifest.sigstore.json" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/lance0/prefixd/.github/workflows/release.yml@refs/heads/main \
    --certificate-github-workflow-trigger workflow_run \
    --certificate-github-workflow-sha "$commit" \
    "$work/prefixd-release-manifest.json"
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" \
    https://github.com/lance0/prefixd.git "$work/src"
  test "$(git -C "$work/src" rev-parse HEAD)" = "$commit"
  python3 "$work/src/scripts/release-manifest.py" verify-release \
    --manifest "$work/prefixd-release-manifest.json" \
    --bundle "$work/prefixd-release-manifest.sigstore.json" \
    --tag "$tag" --version "${tag#v}" --commit "$commit" \
    --assets "$work" --check-registry --from-version 0.29.1
)
```

The `cosign` command does not depend on the release's own code. It proves that
prefixd's release workflow on `main` signed this manifest, which holds the image
digests, at the commit the tag names. The script comes from the release it
checks, so its result is not independent proof: a compromised release could ship
a script that always passes. It catches a damaged download, a registry digest
that differs from the manifest and an upgrade path the manifest does not list.

Expect `Verified OK` from `cosign`, then `signature ok`, `registry ok` for
`ghcr.io/lance0/prefixd:0.30.0` and `ghcr.io/lance0/prefixd-dashboard:0.30.0`, and
`release manifest verified for v0.30.0 at ...`. If this fails, stop — do not
fall back to an unsigned tag or `SHA256SUMS`. Once it succeeds, read the
verified digest references from `$work/prefixd-release-manifest.json` into shell
variables for the steps below, then remove `$work`:

```bash
NEW_PREFIXD_IMAGE=$(jq -er '.images.controller | .repository + "@" + .index_digest' "$work/prefixd-release-manifest.json")
NEW_DASHBOARD_IMAGE=$(jq -er '.images.dashboard | .repository + "@" + .index_digest' "$work/prefixd-release-manifest.json")
printf 'controller: %s\ndashboard:  %s\n' "$NEW_PREFIXD_IMAGE" "$NEW_DASHBOARD_IMAGE"
rm -rf "$work"
```

Both lines must show `repository@sha256:...`. If either is empty, stop and
re-run verification.

#### Upgrade the speaker

GoBGP deployments skip this section: the pinned GoBGP image digest in
`docker-compose.yml` is unchanged between `v0.29.1` and `v0.30.0`. Do not
recreate `gobgp` alone — `prefixd-gobgp` shares its network namespace
(`network_mode: service:gobgp`), so recreating `gobgp` detaches
`prefixd-gobgp` from the network until `prefixd-gobgp` is recreated too (if
you ever recreate `gobgp`, recreate both `gobgp` and `prefixd-gobgp` together;
see [Controller restart](#controller-restart)).

For rustbgpd deployments:

1. Finish any pending confirmed transaction first. `--check` does not read its
   saved configuration.
2. Put BLACKHOLE ahead of any RPKI-Invalid deny on every validating hop. Inside
   each policy that drops Invalid, match BLACKHOLE (`65535:666`) before the
   Invalid deny. Check that no later policy in an export chain denies
   BLACKHOLE. FlowSpec rules are not affected; see
   [RPKI filters](../reference/speaker-backends.md#router-and-speaker-requirements)
   for why.
3. Run `rustbgpd --check` with the v0.88.0 binary on the edited speaker
   configuration. Fix or remove whatever it names; examples are the renamed
   `max_prefixes_ipv4` and `recovery_delay_secs` keys, an IPv4-mapped IPv6
   neighbor address, and a relative `runtime_state_dir`. Fixes for an older
   configuration stay valid for v0.87.0 too, because v0.88.0 removes no v0.87.0
   configuration keys. Wait until step 8 before adding v0.88.0-only keys
   (such as `accept_origin_validation_state`) or new v0.88.0 `.rpol` syntax if
   you might need the v0.87.0 hop in step 7, because v0.87.0 rejects unknown
   fields and syntax. Check your scripts separately for removed `rbgp`
   spellings. For versioned JSON from `neighbor`, `summary` and neighbor
   actions, switch to `--json-version 2`. If `prefixes_sent` is `null`, check
   `rib_status` and skip the sample rather than recording zero. Review the
   [rustbgpd changelog](https://github.com/lance0/rustbgpd/blob/v0.88.0/CHANGELOG.md)
   for each release since your installed version.

   With Compose (`rustbgpd` profile), pull the v0.88.0 digest that `v0.30.0`
   pins and check `./configs/rustbgpd.toml` while 0.29.1 and 0.83.0 keep
   running:

   ```bash
   RUSTBGPD_088=ghcr.io/lance0/rustbgpd:0.88.0@sha256:2b89d0e71678d4d951f3aeca89b5de1ade7b6eba7b631a6d257dcf8121376231
   docker pull "$RUSTBGPD_088"
   docker run --rm --user 999:999 \
     -v "$PWD/configs/rustbgpd.toml:/etc/rustbgpd/config.toml:ro" \
     "$RUSTBGPD_088" rustbgpd --check --strict /etc/rustbgpd/config.toml
   ```

   Expect `config OK`. If it exits nonzero, fix every key it names and rerun
   before touching the running speaker.
4. With Linux FIB tables configured, read the version of `fib-owned.json` if
   present: run `jq '.version' <runtime_state_dir>/fib-owned.json`. Do not
   restart anything yet. At version 5, or if the file is absent, you will skip
   step 7. Skip this step and step 7 without Linux FIB tables.
5. With scrubber profiles configured, withdraw every outstanding diversion
   before the first speaker restart and wait until the query in
   [Scrubber diversion and downgrade](#scrubber-diversion-and-downgrade)
   returns no rows. A speaker restart ends an active diversion. 0.29.1 does
   not re-add it; it reports "active diversion lost its speaker generation;
   drain and re-arm" and refuses that profile until then. Arm profiles again
   after the prefixd upgrade, since a controller restart ends diversions too.
   Skip this step without scrubber profiles.
6. Before the first speaker restart, plan for every peer to drop rustbgpd's
   routes at once. Versions 0.83.0 to 0.87.0 cannot show `Notification GR`, so
   treat every peer as dropping routes immediately and schedule a gap or
   prepare to drain them. If step 7 applies, plan for two restarts: once to
   v0.87.0 and once to v0.88.0.
7. Only if step 4 printed version 1 to 4: start v0.87.0 while the 0.29.1
   controller keeps running. This is a speaker restart too. It drops FlowSpec
   rules and blackholes, leased or unleased, and peers can drop routes as
   planned in step 6. Use the same FIB configuration and state directory; if
   you changed the configuration in steps 2 and 3, run `rustbgpd --check` with
   the v0.87.0 binary first so you catch any v0.88.0-only key or `.rpol` syntax
   before restarting. Resolve any write or verification error v0.87.0 logs,
   confirm `jq '.version' <runtime_state_dir>/fib-owned.json` now prints `5`,
   and wait until the 0.29.1 controller has repaired its active rules and
   blackholes before the next restart. Skipping this hop for versions 1 to 4
   makes v0.88.0 treat the old kernel routes as foreign. Skip this step without
   Linux FIB tables, without `fib-owned.json`, or at version 5.
8. Upgrade the speaker to v0.88.0 while the 0.29.1 controller keeps running. If
   you held back v0.88.0-only keys or `.rpol` syntax for step 7, add them now
   and run `rustbgpd --check` with the v0.88.0 binary before restarting. The
   restart drops FlowSpec rules and blackholes, leased or unleased. The
   running controller re-adds active desired rules on its next poll
   (`timers.reconciliation_interval_seconds`, 30 by default). Do not stop the
   controller with the speaker; TTL expiry and repair need it. See
   [Controller restart](#controller-restart).

   With Compose, pin `PREFIXD_RUSTBGPD_IMAGE` in `.env` (replacing any existing
   line) and replace only the `rustbgpd` container. Pinning it in `.env` ensures
   a later `docker compose up -d` cannot downgrade `rustbgpd` back to `0.83.0`
   if you pause between upgrading the speaker and upgrading prefixd while still
   on `v0.29.1` (step 2 of [Upgrade prefixd](#upgrade-prefixd) removes the line
   once `v0.30.0`'s `docker-compose.yml` takes over):

   ```bash
   (
     set -eu
     mkdir -p .prefixd
     chmod 700 .prefixd
     tmp=$(mktemp .prefixd/env.XXXXXX)
     trap 'rm -f "$tmp"' EXIT
     awk '/^[ \t]*(export[ \t]+)?PREFIXD_RUSTBGPD_IMAGE[ \t]*[=:]/ { next } { print }' .env > "$tmp"
     printf 'PREFIXD_RUSTBGPD_IMAGE=%s\n' "$RUSTBGPD_088" >> "$tmp"
     chmod 600 "$tmp"
     mv -f "$tmp" .env
   )
   docker compose --profile rustbgpd up -d --no-deps --no-build rustbgpd
   ```

   Expect `rustbgpd` to start and become `healthy` in `docker compose --profile rustbgpd ps rustbgpd` while `prefixd-rustbgpd` stays running. If `rustbgpd` exits or fails health, read `docker compose --profile rustbgpd logs rustbgpd` before going on.
9. Wait for reconciliation to finish. Confirm the controller is ready. Expect
   `prefixd_reconciliation_repairs_total{status="success"}` to rise only if a
   rule or blackhole was active. Once each session is Established,
   `rbgp neighbor <addr>` shows `Notification GR` (reported only from 0.88.0),
   which is useful for later restarts. Check the speaker's `rbgp flowspec`
   listing and unicast read-back for the expected rules and blackholes. If a
   live mitigation was active, confirm it is present again before continuing.
   A lease covers a controller stop only while the speaker stays up.
   See [Controller restart](#controller-restart).

   With Compose:

   ```bash
   docker compose --profile rustbgpd exec -T rustbgpd \
     rbgp --addr unix:///run/rustbgpd/grpc.sock health
   curl -fsS http://localhost/v1/ready
   docker compose --profile rustbgpd exec -T rustbgpd \
     rbgp --addr unix:///run/rustbgpd/grpc.sock flowspec -a ipv4_flowspec
   ```

   Expect `Version: 0.88.0` and ready from `rbgp health`, `{"status":"ready"}`
   from `/v1/ready`, and any active mitigations restored in `rbgp flowspec`
   (check `-a ipv6_flowspec` and unicast blackholes too if used). If an active
   rule has not returned after one reconciliation interval, inspect
   `docker compose --profile rustbgpd logs prefixd-rustbgpd` and resolve it
   before upgrading prefixd.

#### Upgrade prefixd

Migration 028 runs at startup on every deployment, whether or not you use
detector unban holds.

**Stop every controller that shares the database before starting a new one.**
A rolling upgrade is not safe. An older controller ignores a deferred unban and
would withdraw the rule as an ordinary TTL expiry, without the detector's
identity.

On **bare metal**, follow [Bare Metal Upgrade](#bare-metal-upgrade) (and
[Install 0.29.1 on bare metal](#install-0291-on-bare-metal) for the backup,
stop, replace and unit steps), removing
`timers.quiet_period_after_withdraw_seconds` and running `prefixd --check` with
the new binary before stopping the running service.

With **Compose**, run the blocks below from the deployment's checkout. Set your
profile and define the readiness wait once in this shell (`rustbgpd` is shown;
for GoBGP set `PREFIXD_PROFILE=gobgp` and `PREFIXD_SERVICE=prefixd-gobgp`):

```bash
PREFIXD_PROFILE=rustbgpd
PREFIXD_SERVICE=prefixd-rustbgpd
wait_ready() {
  local ready='' end=$((SECONDS + 120))
  while [ "$SECONDS" -lt "$end" ]; do
    ready=$(curl -sS --max-time 5 http://localhost/v1/ready 2>&1)
    case $ready in *'"status":"ready"'*) echo "$ready"; return 0 ;; esac
    sleep 2
  done
  echo "FAIL: controller not ready after 2 minutes. Last answer: $ready" >&2
  return 1
}
```

1. **Get the `v0.30.0` files without losing local changes.** Untracked files
   (`.env`, `.prefixd/`, `docker-compose.override.yml`,
   `docker-compose.inventory.yml`) are left alone by Git. If you edited tracked
   files (such as `configs/prefixd.yaml`, `configs/rustbgpd.toml` or
   `configs/nginx.conf`), stash only tracked changes before checking out
   `v0.30.0`, then re-apply them:

   ```bash
   git status --short
   ```

   If `git status --short` lists modified tracked files (`M`), run:

   ```bash
   (
     set -eu
     git stash push -m "pre-0.30.0 local config"
     git fetch --tags origin
     git checkout --detach v0.30.0
     git stash pop
   )
   ```

   With no modified tracked files, run only `git fetch --tags origin && git checkout --detach v0.30.0`.
   Expect `HEAD is now at ...` on `v0.30.0` and no conflict markers in
   `git status --short`. If `git stash pop` reports a merge conflict (for
   example in `configs/nginx.conf`, which adds the 600 s `/api/prefixd/` route
   in 0.30.0), resolve it, then run `git add` on the file and `git stash drop`,
   because a conflicted pop keeps your edits in the stash. `0.29.1` is still
   running untouched. Do not run `docker compose up` until step 3. To cancel
   here, use the cancel commands at the end of step 2 without the `cp`; `.env`
   has not changed yet.

2. **Pin the verified `v0.30.0` image digests in `.env`, pull the new images,
   and run `prefixd --check` while `0.29.1` still runs.** Version pins live in
   `.env` (mode `0600`), not in shell exports — keeping `PREFIXD_IMAGE`,
   `PREFIXD_DASHBOARD_IMAGE` and `PREFIXD_RUSTBGPD_IMAGE` unset in your shell
   ensures that any later plain `docker compose up -d` from a new shell uses
   the exact digests recorded in `.env` (and `v0.30.0`'s pinned `rustbgpd`
   0.88.0 digest) instead of silently downgrading or moving to a tag. First
   remove `timers.quiet_period_after_withdraw_seconds` from
   `configs/prefixd.yaml` (or `configs/prefixd-gobgp.yaml`) if present; 0.30.0
   refuses it at startup, reload and `--check`.

   > **Warning:** From here until step 3 finishes, **do not run
   > `docker compose up`**. Once the checkout and `.env` point at `0.30.0`,
   > `docker compose up` recreates `$PREFIXD_SERVICE` as `0.30.0` and runs
   > one-way migration 028 without a backup.

   The block below saves a private `0600` copy of your current `.env` at
   `.prefixd/env.pre-0.30.0` (the first time only, so reruns do not overwrite
   it) before writing the `0.30.0` digests:

   ```bash
   (
     set -eu
     : "${NEW_PREFIXD_IMAGE:?verify v0.30.0 first}" "${NEW_DASHBOARD_IMAGE:?verify v0.30.0 first}"
     mkdir -p .prefixd
     chmod 700 .prefixd
     if [ ! -e .prefixd/env.pre-0.30.0 ]; then
       ( umask 077; cp .env .prefixd/env.pre-0.30.0 )
       chmod 600 .prefixd/env.pre-0.30.0
     fi
     tmp=$(mktemp .prefixd/env.XXXXXX)
     trap 'rm -f "$tmp"' EXIT
     awk '/^[ \t]*(export[ \t]+)?PREFIXD_(DASHBOARD_|RUSTBGPD_)?IMAGE[ \t]*[=:]/ { next } { print }' .env > "$tmp"
     printf '%s\n' \
       "PREFIXD_IMAGE=$NEW_PREFIXD_IMAGE" \
       "PREFIXD_DASHBOARD_IMAGE=$NEW_DASHBOARD_IMAGE" >> "$tmp"
     chmod 600 "$tmp"
     mv -f "$tmp" .env
   )
   unset PREFIXD_IMAGE PREFIXD_DASHBOARD_IMAGE PREFIXD_RUSTBGPD_IMAGE
   docker compose --profile "$PREFIXD_PROFILE" config --images | grep -E '/(prefixd|rustbgpd)' | sort -u
   ```

   Expect one line each for the verified dashboard and controller digests, plus
   the pinned `rustbgpd:0.88.0` digest on the `rustbgpd` profile. Now pull the
   new images and validate your configuration with the `0.30.0` binary while
   `0.29.1` keeps running:

   ```bash
   (
     set -eu
     docker compose --profile "$PREFIXD_PROFILE" pull "$PREFIXD_SERVICE" dashboard init nginx postgres prometheus grafana
     docker compose --profile "$PREFIXD_PROFILE" run --rm --no-deps "$PREFIXD_SERVICE" --check
   )
   ```

   Expect `configuration OK: ... validated`. If `--check` exits nonzero, fix
   what it names and rerun this block before stopping any controller; `0.29.1`
   is still running.

   To cancel before step 3, restore the saved `.env` and the `v0.29.1` checkout.
   Do not run `docker compose up` until both are back. Run the `grep` only on the
   `rustbgpd` profile:

   ```bash
   cp -p .prefixd/env.pre-0.30.0 .env
   git checkout --detach v0.29.1
   grep '^PREFIXD_RUSTBGPD_IMAGE=.*rustbgpd:0\.88\.0@sha256:' .env
   ```

   The `grep` must print the `0.88.0` pin. If it prints nothing, set
   `RUSTBGPD_088` and repeat only the parenthesized block that writes the pin,
   from steps 3 and 8 of [Upgrade the speaker](#upgrade-the-speaker). Do this
   before any `docker compose up`, which would otherwise downgrade `rustbgpd` to
   `0.83.0`.

   `git checkout` keeps local edits to files that are the same in both releases,
   such as `configs/prefixd.yaml`. It refuses, and changes nothing, if you edited
   a file that differs, such as `configs/nginx.conf` or `configs/rustbgpd.toml`.
   In that case run:

   ```bash
   git stash push -m "cancel 0.30.0" &&
     git checkout --detach v0.29.1 &&
     git stash pop
   git stash list
   ```

   If `git stash pop` reports a conflict, resolve it, then run `git add` on the
   file and `git stash drop`. Do not go on while `git stash list` still shows
   `cancel 0.30.0`: your edits are then not in the checkout.

3. **Stop every controller, take and verify the final backup, and start the
   new `0.30.0` controller.** Stop any standby controllers on other hosts first.
   On the `gobgp` profile, `stop prefixd-gobgp` leaves `gobgp` (and its shared
   network namespace) running; do not stop or recreate `gobgp` here. The block
   below stops the controller, takes a private SQL backup, checks that the dump
   is non-empty and completed cleanly, and starts `0.30.0` **only if the backup
   succeeds**:

   ```bash
   (
     set -euo pipefail
     docker compose --profile "$PREFIXD_PROFILE" stop "$PREFIXD_SERVICE"
     if [ -n "$(docker compose --profile "$PREFIXD_PROFILE" ps --status running --quiet "$PREFIXD_SERVICE")" ]; then
       echo "FAIL: $PREFIXD_SERVICE is still running; nothing was changed" >&2
       exit 1
     fi
     mkdir -p .prefixd
     chmod 700 .prefixd
     backup=".prefixd/prefixd-pre-0.30.0-$(date -u +%Y%m%dT%H%M%SZ).sql"
     ( umask 077; docker compose exec -T postgres pg_dump -U prefixd prefixd > "$backup" ) &&
       test -s "$backup" &&
       grep -Fq 'PostgreSQL database dump' "$backup" &&
       tail -n 20 "$backup" | grep -F 'PostgreSQL database dump complete' >/dev/null || {
         echo "FAIL: backup missing or incomplete ($backup); 0.30.0 was NOT started" >&2
         exit 1
       }
     echo "Backup verified: $backup ($(wc -c < "$backup") bytes)"
     docker compose --profile "$PREFIXD_PROFILE" up -d --no-deps --no-build "$PREFIXD_SERVICE"
   )
   ```

   Expect `Backup verified: .prefixd/prefixd-pre-0.30.0-....sql (... bytes)`
   followed by `$PREFIXD_SERVICE` starting. If it prints `FAIL: backup missing
   or incomplete`, `0.30.0` was **not** started and the database is still at
   schema 27 — check disk space and `docker compose logs postgres`, fix the
   cause, and rerun this block. To resume the existing stopped `0.29.1`
   container first (before any lease lapses, or if canceling the upgrade), use
   `start` — **never `up`**, because `up` reads `.env`, recreates the container
   as `0.30.0`, and runs migration 028 without a backup:

   ```bash
   docker compose --profile "$PREFIXD_PROFILE" start "$PREFIXD_SERVICE"
   wait_ready && curl -fsS http://localhost/v1/health
   ```

   Expect `{"status":"ready"}` and `"version":"0.29.1"`. If you are canceling
   rather than retrying, then run the cancel commands and the pin check at the
   end of step 2. Keep the verified backup once step 3 succeeds; it is your only
   way back.

4. **Wait for `/v1/ready` and verify version, schema 28, digest, and health**
   before replacing any other container, and before starting any standby:

   ```bash
   wait_ready
   curl -fsS http://localhost/v1/health
   docker compose --profile "$PREFIXD_PROFILE" exec -T "$PREFIXD_SERVICE" prefixdctl migrations
   docker inspect --format '{{.Name}}: {{.Config.Image}} -> {{.Image}}' \
     "$(docker compose --profile "$PREFIXD_PROFILE" ps -q "$PREFIXD_SERVICE")"
   ```

   Expect `{"status":"ready"}`, `"version":"0.30.0"`, `prefixdctl migrations`
   ending at `28 unban_hold`, and the controller running your verified `0.30.0`
   digest. Then run the authenticated `/v1/health/detail` check in
   [step 3 of the direct upgrade](#3-check-after-the-upgrade) (expect `PASS:`;
   `degraded` solely for `no_established_peer` on the placeholder `192.0.2.1`
   peer is expected where no router peers yet). If `/v1/ready` times out or
   health fails, read `docker compose --profile "$PREFIXD_PROFILE" logs "$PREFIXD_SERVICE"`
   before touching anything else — do **not** start 0.29.1 against schema 28;
   follow [rollback 0.30.0 to 0.29.1](#rollback-0300-to-0291) if you must revert.

5. **Replace the other containers, then start any standbys.** The `v0.30.0`
   Compose file also pins new images for `postgres`, `nginx`, `prometheus` and
   `grafana`, and `init` uses the controller image. Replace them now by name, so
   that a later plain `docker compose up -d` recreates nothing. Leave out any
   service you do not run, and never add `rustbgpd` or `gobgp`.

   PostgreSQL restarts briefly. The controller loses its
   [fence](#controller-fence-and-rolling-deploys), refuses changes with `503`,
   and takes the fence back when the database answers. Keep `--wait`: just after
   the restart, `/v1/ready` can still give its old answer.

   ```bash
   docker compose --profile "$PREFIXD_PROFILE" up -d --no-deps --no-build --wait postgres &&
     wait_ready &&
     docker compose --profile "$PREFIXD_PROFILE" up -d --no-deps --no-build dashboard nginx prometheus grafana init
   docker compose --profile "$PREFIXD_PROFILE" ps "$PREFIXD_SERVICE" postgres dashboard nginx prometheus grafana
   docker inspect --format '{{.Name}}: {{.Config.Image}}' \
     "$(docker compose --profile "$PREFIXD_PROFILE" ps -q "$PREFIXD_SERVICE")" \
     "$(docker compose --profile "$PREFIXD_PROFILE" ps -q dashboard)"
   ```

   Expect `{"status":"ready"}`, all six services `Up` (`prefixd` and `postgres`
   `healthy`), `prefixd` and `prefixd-dashboard` showing their verified
   `sha256:` digests, and the dashboard loading at `http://localhost` (or your
   HTTPS ingress). `init` runs once and exits. If `postgres` or the controller
   does not come back, the block stops there; read
   `docker compose logs postgres` and the controller's log. If `nginx` restarts
   or answers `502`, check `docker compose logs nginx dashboard` (the controller
   stays up while you fix proxy config).

   Upgrade and start any standby controllers only after `wait_ready` has printed
   `{"status":"ready"}` in this step. A standby that runs earlier can take the
   fence first when PostgreSQL comes back.

**The migration blocks the `mitigations` table.** It adds nullable columns to
`mitigations` and `events`, which rewrites no row. It also adds a `CHECK` on the
new `mitigations` columns, and PostgreSQL scans the whole table to validate it
under an `ACCESS EXCLUSIVE` lock. Nothing else can read or write `mitigations`
until that migration commits. The 2-second `lock_timeout` bounds only the wait
for the lock, not the scan, so a large table takes as long as it takes.

**Plan for the lease.** Count the whole stop, including the backup and the
scan, against the remaining lease. If it takes longer, rustbgpd withdraws the
leased rules until a controller adds them again. Unleased rules, including every
GoBGP rule, can outlive their TTL during the stop. See
[Controller restart](#controller-restart).

**Downgrade only by restore.** 0.29.1 refuses to start on schema version 28.
Restore the final pre-upgrade backup into a separate database and follow
[rollback 0.30.0 to 0.29.1](#rollback-0300-to-0291), or the
[database schema version and downgrade](#database-schema-version-and-downgrade)
rules for other releases. Do not start 0.29.1 against the migrated database or
edit `schema_migrations`.

**What changes with holds off.** Holds are off by default, and an unban still
withdraws at once. These changes apply anyway:

- Mitigation responses gain `unban_hold_until` and `deferred_by`, both `null`.
  `GET /v1/config/settings` no longer returns
  `quiet_period_after_withdraw_seconds`.
- Every mitigation read and write uses the new columns, so the migration is
  required.
- An unban's database reads share one five-second deadline, and so does its
  commit. If either is exceeded the answer is `503`, and the detector should
  resend the same event ID. A client that disconnects no longer cancels the
  commit.
- An unban is refused with `503` if the controller lost its
  [fence](#controller-fence-and-rolling-deploys) while preparing it, even if it
  has taken the fence back since. If the fence is lost after the commit, the
  answer is also `503`, the saved withdrawals stay pending for the active
  controller, and a resend gets the stored decision. An expiry or repair pass
  stops in the same case, and the next pass starts over.
- The same loss now also ends an announcement or withdrawal already being sent
  to the speaker. The creation answers `202` with
  `"announcement_outcome": "unconfirmed"`, and a bulk withdrawal reports
  `withdrawal failed` for that item and the ones after it. See
  [standby controller](../reference/api.md#standby-controller).
- A resend that arrives while the first copy is being stored answers from the
  stored decision.
- A detector ban's TTL runs from when its mitigation row is created. A rule
  that reaches its deadline while it is being prepared is never announced.

**Before you enable a hold,** confirm in a lab that FlowSpec hides the attack
from the detector's sampling. A detector that already waits before its unban is
unaffected while the hold is at or below that wait. Set
`timers.unban_hold_seconds` (restart required) or a playbook's
`unban_hold_seconds` (reload). It applies to later bans only. Any client that
parses an unban's `status` must accept `unban_deferred`.

If you run a standby controller with leased rules, a database outage that starts
within one reconciliation interval of a deferred unban can keep the rule
installed up to its original TTL, plus the usual lease margin, instead of the
hold deadline. See [ADR 036](../adr/036-unban-hold.md#5-bounds).

### v0.29.0 → 0.29.1

Upgrade soon. Through 0.29.0, many overlapping API requests could crash the
controller, and the requests did not need an account. Until you upgrade, let only
trusted networks reach the API, and do not raise `http.rate_limit`. The
[0.29.1 changelog](../../CHANGELOG.md) says who can trigger the crash and what was
tested.

This patch replaces the controller and the dashboard:

- **No migration.** The schema stays at version 27. Controllers that share a
  database can be upgraded one at a time, standbys first, and
  [going back to 0.29.0](#going-back-to-0290) needs no database restore.
- **No configuration file change.** A 0.29.0 `prefixd.yaml` loads as it is. Only
  `RUST_LOG`, in the Compose file and the systemd unit, changes.
- **No speaker change.** rustbgpd 0.83.0 remains the minimum and the Compose pin,
  and GoBGP is unchanged. The bundled alert rules and dashboards are unchanged
  too. Keep the POP, `mode` and speaker target as they are.

**Still on 0.28.0 or earlier?** Do not use this rolling procedure. Upgrade to
0.28.0 first if needed, then follow [v0.28.0 → 0.29.1](#v0280--0291) instead.

#### Before the 0.29.1 upgrade

1. **Find every `RUST_LOG` you set yourself.** It replaces the default log filter,
   so an old value keeps the [library warnings](#library-warnings-from-clients)
   that clients can cause without limit. Look in your own Compose files, a systemd
   drop-in and `/etc/default/prefixd`. A `log_level` with per-target directives
   needs the same change.
2. **Update alerts and log searches:**

   | If you use | Change |
   | --- | --- |
   | `prefixd_reconciliation_repairs_total` | Remove any allowance for controller restarts, and add `prefixd_lease_readds_total{status="error"}` to an alert on errors. See [lease re-adds and repairs](#lease-re-adds-and-repairs) |
   | Counts of `rate limit exceeded`, or of `SSO sign-in failed` with `reason` `rate_limited` | Use `prefixd_http_rate_limited_total`. See [rate-limit warnings](#rate-limit-warnings) |
   | `failed to repair blackhole route` | Search for `failed to re-announce blackhole route` |

3. **Plan the restart.** The speaker keeps running, and its BGP sessions stay up.
   - **Leased rules**, as in the shipped rustbgpd configuration, stay announced
     only until the old controller's lease runs out: as little as 40 seconds after
     it exits, with the default 60-second lease. If the new controller starts
     later, rustbgpd withdraws them until it adds them again. Pull or build first.
   - **Unleased rules**, including every GoBGP rule, stay announced, and can
     outlive their TTL until the new controller starts.
   - **Scrubber diversions** end at this restart, as at every controller restart.

   See [controller restart](#controller-restart).

#### Install 0.29.1 with Compose

Run these in the deployment's checkout, keeping your configuration and overrides.
For GoBGP, set `PREFIXD_PROFILE=gobgp` and `PREFIXD_SERVICE=prefixd-gobgp`:

```bash
export PREFIXD_PROFILE=rustbgpd
export PREFIXD_SERVICE=prefixd-rustbgpd
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.29.1
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.29.1

(
set -e
# 1. Back up the database
mkdir -p .prefixd
chmod 700 .prefixd
backup=".prefixd/prefixd-pre-0.29.1-$(date -u +%Y%m%dT%H%M%SZ).sql"
( umask 077; docker compose exec -T postgres pg_dump -U prefixd prefixd > "$backup" ) && test -s "$backup" ||
  { echo "FAIL: no backup, so nothing was changed" >&2; exit 1; }

# 2. Update the checkout, which brings the new RUST_LOG in docker-compose.yml
git fetch --tags origin
git checkout --detach v0.29.1

# 3. Pull the images and check your configuration while 0.29.0 still runs
docker compose --profile "$PREFIXD_PROFILE" pull "$PREFIXD_SERVICE" dashboard init
docker compose --profile "$PREFIXD_PROFILE" run --rm --no-deps "$PREFIXD_SERVICE" --check
)
```

The block stops at the first step that fails, and 0.29.0 keeps running. Go on only
if its last step printed `configuration OK:`. If you keep your own Compose file, copy
the `RUST_LOG` line from the new one. Then replace the controller and dashboard:

```bash
docker compose --profile "$PREFIXD_PROFILE" up -d --no-deps --no-build \
  "$PREFIXD_SERVICE" dashboard
```

Record the new images in `.env`, or a plain `docker compose up -d` from another
shell goes back to the version that `.env` names. Run the `.env` block at the end
of [step 3 of the direct upgrade](#3-check-after-the-upgrade) in this shell.
Every line it prints must end in `:0.29.1`.

#### Install 0.29.1 on bare metal

For the backup, use your service's `DATABASE_URL`, or its
`storage.connection_string`, **without the password**. Keep the host, port,
database and any `?` options. `pg_dump` asks for the password, so it stays out of
the process list and the shell history.

The block stops at the first step that fails, and a failed or empty backup stops it
before it changes anything. A failure before `systemctl stop` leaves 0.29.0 running.
**A failure after `systemctl stop` leaves the service stopped,** and rustbgpd then
withdraws leased rules when the lease runs out. Fix the error at once and run the
`cp` and `systemctl start` lines again. If you cannot, run
`sudo systemctl start prefixd` to start the binary that is installed, and check
which one with `prefixd --version`.

`install` replaces the whole unit. If you edited yours in place, skip that line
and change only its `RUST_LOG`:

```bash
(
set -e
backup="prefixd-pre-0.29.1-$(date -u +%Y%m%dT%H%M%SZ).sql"
( umask 077; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "$backup" ) && test -s "$backup" ||
  { echo "FAIL: no backup, so nothing was changed" >&2; exit 1; }
git fetch --tags origin
git checkout --detach v0.29.1
cargo build --release --locked
sudo install -m 0644 dist/systemd/prefixd.service /etc/systemd/system/prefixd.service
sudo systemctl daemon-reload
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

#### Check the 0.29.1 upgrade

These checks apply to both starting versions. If you came from 0.28.0,
return to [step 3](#3-check-after-the-upgrade) after the counters.

First wait until the controller answers. nginx can return `502` for about 10 seconds
after the controller is replaced. On bare metal, use
`http://127.0.0.1:8080/v1/ready`, the default listener:

```bash
(
end=$((SECONDS + 120))
while [ "$SECONDS" -lt "$end" ]; do
  ready=$(curl -sS --max-time 5 http://localhost/v1/ready 2>&1)
  case $ready in *'"status":"ready"'* | *'"status":"standby"'*) echo "$ready"; exit 0 ;; esac
  sleep 2
done
echo "FAIL: the controller is not up after 2 minutes. Last answer: $ready" >&2; exit 1
)
```

It must print `{"status":"ready"}` on the active controller, or
`{"status":"standby"}` on a standby, which answers `503` by design. On `FAIL:`, read
the controller's log before you go on.

Then, on every controller, check the version, log filter and schema. With Compose:

```bash
curl -fsS http://localhost/v1/health
docker compose --profile "$PREFIXD_PROFILE" exec -T "$PREFIXD_SERVICE" printenv RUST_LOG
docker compose --profile "$PREFIXD_PROFILE" exec -T "$PREFIXD_SERVICE" prefixdctl migrations
```

On bare metal, read the version from the controller's own listener, here the default
one, and the filter from the running process:

```bash
curl -fsS http://127.0.0.1:8080/v1/health
sudo cat "/proc/$(systemctl show -p MainPID --value prefixd)/environ" |
  tr '\0' '\n' | grep '^RUST_LOG='
```

There, `prefixdctl migrations` connects to the database itself. Use the same address
as for the backup, again without the password. The block asks for it, which keeps it
out of the process list and the shell history:

```bash
(
printf 'Database password: ' >&2
read -rs PGPASSWORD
export PGPASSWORD
DATABASE_URL='postgres://prefixd@localhost:5432/prefixd' prefixdctl migrations
)
```

Both kinds of install must show `"version":"0.29.1"`, version 27 as the last migration, and a
`RUST_LOG` with **all five** of these targets:

- `h2::proto::ping_pong=error`
- `h2::proto::streams=error`
- `rustls::check=error`
- `rustls::common_state=error`
- `rustls::msgs::handshake=error`

An unset or blank `RUST_LOG`, which prints nothing or an empty value, is also right
if `log_level` is a plain `info` or `warn`: 0.29.1 then applies the same protection
itself.

Then read the reconciliation counters, which start at `0` with the process:

```bash
docker compose exec -T prometheus wget -qO- http://prefixd:8080/metrics |
  grep -E '^prefixd_(reconciliation_(runs|repairs)|lease_readds)_total'
```

On bare metal, read them from the controller's own listener, here the default one:

```bash
curl -fsS http://127.0.0.1:8080/metrics |
  grep -E '^prefixd_(reconciliation_(runs|repairs)|lease_readds)_total'
```

On the active controller:

- `prefixd_reconciliation_runs_total{status="success"}` must be above `0`. The first
  pass can take a moment, so if it is still `0`, read the counters again. Every
  `status="error"` series must stay `0`.
- `prefixd_lease_readds_total{status="success"}` rises by one for each leased rule
  and leased blackhole that the speaker still held. It stays `0` on GoBGP, without
  leases and in dry-run.
- `prefixd_reconciliation_repairs_total{status="success"}` must be `0`. If it is
  not, the speaker had lost or changed a rule, most often because the lease ran out
  during the restart. The log names each one with a `repairing local` warning.

Finally, run the authenticated health check from
[step 3 of the direct upgrade](#3-check-after-the-upgrade) on the active
controller. Local speaker acceptance does not prove router enforcement.

**A healthy standby** does not reconcile, so all of these counters stay `0`, and the
authenticated health check reports `FAIL: status is standby`. That is expected. When
you replace the active controller, an upgraded standby takes over: run the checks for
the active controller on the one that now answers `ready`.

#### Going back to 0.29.0

0.29.0 runs on the same database, without a restore, but it brings the crash and
the log floods back. Set both image variables to `0.29.0`, run the same
`docker compose up` command, and record the images in `.env` again. On bare metal,
install the 0.29.0 binaries. The new `RUST_LOG` also works with 0.29.0, but do not
leave it blank: 0.29.0 then logs nothing. Put back your old alert on the repair
counter: 0.29.0 raises it for every leased rule at each restart, and does not export
`prefixd_lease_readds_total`.

### v0.28.0 → 0.29.0

Skip 0.29.0. It has the same schema as 0.29.1 but lacks the crash fix. Use
the direct upgrade below. If you already installed 0.29.0, follow
[v0.29.0 → 0.29.1](#v0290--0291). If you need to undo an earlier upgrade
that saved `pre-0.29.0.checkout`, use the
[original rollback procedure](https://github.com/lance0/prefixd/blob/v0.29.1/docs/how-to/upgrading.md#6-rollback-and-downgrade).

### v0.28.0 → 0.29.1

Install 0.29.1 once. It applies migration 027 to a 0.28.0 database at startup.
**Do not use the rolling restart or the rollback to 0.29.0 above.** To return
to 0.28.0, you need the final backup and [step 6](#6-rollback-and-downgrade).

On 2026-12-14 we tested the published linux/amd64 controller and dashboard
images with PostgreSQL 16.16, once with rustbgpd 0.83.0 and once with GoBGP
4.10.0. Each database held an active manual rule, an active detector rule and
one withdrawn mitigation. Both upgrades and both restores kept the IDs, rules,
withdrawal record, local session and operator token. Authenticated health was
`healthy`, and a GoBGP peer received both active rules. This checks peer
receipt, not router enforcement or uninterrupted forwarding.

**Without SSO, steps 1 to 4 are the whole upgrade.** Most deployments have
local operators who sign in with a password, and no `http.auth.oidc` block in
their configuration. Nothing about SSO applies to them: follow steps 1 to 4 and
skip step 5. Directory sign-in (SSO) is new and optional. Migration 027 runs
either way; local accounts, signed-in dashboard sessions and API tokens carry
over. A dashboard in use now stays signed in, and a local session ends 30 days
after sign-in; see [dashboard session lifetime](#dashboard-session-lifetime).

Migration 027 is one-way: **stop every controller that shares the database
before starting any new one.** The release also limits the native HTTPS listener and the
rustbgpd client to TLS 1.3, and bounds slow request bodies and idle
connections. [Step 1](#1-check-before-you-upgrade) starts with a list that
shows, against the deployment you run now, whether any of this will break you.
Keep the POP, operation mode, speaker backend and speaker endpoint unchanged,
and keep the speaker running. rustbgpd 0.83.0 remains the minimum.

The Compose commands use the rustbgpd profile. For GoBGP, set
`PREFIXD_PROFILE=gobgp` and `PREFIXD_SERVICE=prefixd-gobgp` instead:

```bash
export PREFIXD_PROFILE=rustbgpd
export PREFIXD_SERVICE=prefixd-rustbgpd
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.29.1
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.29.1
mkdir -p .prefixd && chmod 700 .prefixd
```

`.prefixd` holds the backup and the rollback files, so only you can open it.
The commands that write those files set `umask 077` in a subshell for
themselves alone. Do not set it in your shell: the checkout update in step 2
would then write files that only you can read, and the controller, which runs
as UID 999, could not read its configuration.

On bare metal, follow the same order below, not the generic rolling or
[bare-metal commands](#bare-metal-upgrade). Build `v0.29.1` before the stop,
take the final backup **after** the stop and install both binaries before
starting any controller. The commands below also need `jq`
and a curl that reads headers from standard input with `-H @-` (curl 7.55 and
later) on the host where you run them.

#### 1. Check before you upgrade

Run these checks while 0.28.0 is still serving, and fix every finding before
you stop a controller. None of them stops, restarts or changes the running
stack. Each command catches only what it tests: the API client review, and TLS
clients built on another library, need your own review or testing.

**Will this break me?** Copy this list into your change record, and tick each
line when its check below passes. The first column says who needs it: `all`
for every deployment, otherwise only the setup it names. The shipped Compose
stack serves prefixd over plain HTTP behind nginx, reaches rustbgpd over a Unix
socket and uses container images, so it runs the `all` lines, and the stop
timeout only if you changed the drain or set your own stop timeout. The API
client changes apply over plain HTTP too.

```text
[ ] all          Configuration: the 0.29.1 image's --check passes on today's configuration
[ ] all          Logging and alerts: check RUST_LOG, rate-limit warnings and lease counters
[ ] vpn_scopes   VPN scopes: the route target query prints nothing, here and again in step 2
[ ] http.tls     Listener clients: each one does TLS 1.3 with ML-KEM or P-384
[ ] https://     rustbgpd channel: TLS 1.3, and the speaker chains to ca_cert_path alone
[ ] all          Database environment: PGHOSTADDR is intended, .pgpass escapes match libpq
[ ] own shutdown Stop timeout: the effective stop timeout exceeds your drain + 30 s
[ ] source       Source builds: rustc 1.94.0 or later
[ ] all          API clients: each change under API clients below, not only the 408 retry
```

**Logging and alerts.** Follow [Before the 0.29.1 upgrade](#before-the-0291-upgrade)
for the log filters, alert changes and restart budget. The new Compose file
and systemd unit set `RUST_LOG`. If you keep your own, copy the new filter
before starting 0.29.1. Include the final backup and migration in the downtime.

**Configuration.** Pull the new images and check your configuration with the
new binary. The check contacts neither PostgreSQL nor the speaker:

```bash
docker compose --profile "$PREFIXD_PROFILE" pull "$PREFIXD_SERVICE" dashboard init
docker compose --profile "$PREFIXD_PROFILE" run --rm --no-deps "$PREFIXD_SERVICE" --check
```

It must exit 0 and print `configuration OK:`, followed by `skipped:` lines for
the checks that need a database, speaker or listener. On bare metal, run the new
binary as the service user, with the service's environment:
`prefixd --check --config /etc/prefixd`. The check also fails if a rustbgpd
`ca_cert_path` or client certificate file holds no valid certificate. See
[validation](../reference/configuration.md#validation).

The check also refuses community lists longer than the new maximums, which
0.28.0 accepted: more than 64 `blackhole.communities`, more than 32
`blackhole.large_communities`, or more than 32 `route_targets` in a
`bgp.vpn_scopes` entry. The maximums are conservative: they keep each route
well inside one 4,096-octet BGP UPDATE and leave room for communities that
export policy adds. The error names the key, its count and the maximum, for
example `blackhole.communities has 65 entries; the maximum is 64, which leaves
room in one BGP UPDATE for export policy`. Shorten a blackhole list before you
upgrade; active blackholes keep the communities they were created with until
they expire. Before you shorten a VPN scope's list, run the query below. See
[blackhole](../reference/configuration.md#blackhole).

**VPN scopes over 32 route targets.** Shortening a scope's `route_targets`
makes `--check` pass, but it cannot see rules already recorded with the long
list. 0.29.1 refuses to start while a live rule's recorded route targets differ
from its configured scope, and it applies migration 027 before that check, so
the refusal leaves a database that 0.28.0 cannot open. Recovery would then
need the backup and a [rollback](#6-rollback-and-downgrade). With 0.28.0 still
serving, list every live VPN rule recorded with more than 32 route targets. The
query only reads:

```bash
docker compose exec -T postgres psql -X -At -v ON_ERROR_STOP=1 -U prefixd -d prefixd -c "
SELECT 'mitigation', mitigation_id, pop, match_json::jsonb #>> '{scope,name}',
       jsonb_array_length(match_json::jsonb #> '{scope,route_targets}')
  FROM mitigations
 WHERE status IN ('active', 'escalated')
   AND jsonb_array_length(match_json::jsonb #> '{scope,route_targets}') > 32
UNION ALL
SELECT 'withdrawal', mitigation_id, pop, rule_json::jsonb #>> '{nlri,scope,rd}',
       jsonb_array_length(rule_json::jsonb -> 'route_targets')
  FROM withdrawal_requests
 WHERE completed_at IS NULL
   AND jsonb_array_length(rule_json::jsonb -> 'route_targets') > 32
UNION ALL
SELECT 'diversion', id, pop, snapshot_json::jsonb #>> '{rule,nlri,scope,rd}',
       jsonb_array_length(snapshot_json::jsonb #> '{rule,route_targets}')
  FROM scrubber_diversions
 WHERE status IN ('pending', 'active', 'withdrawing')
   AND jsonb_array_length(snapshot_json::jsonb #> '{rule,route_targets}') > 32"
```

It must print nothing. On bare metal, run the same `SELECT` with `psql -X -At`
against the controller's database. Each row names the kind, the mitigation or
diversion ID, the POP, the scope name or RD, and the recorded count. For any
row, withdraw those rules on 0.28.0, or let them expire, and wait for each
pending withdrawal to complete. Run the query again until it prints nothing,
and only then shorten the list and continue. These are the same rules that
0.29.1 reads at startup: active and escalated mitigations, pending withdrawals
and outstanding scrubber diversions. This run is the early warning: 0.28.0
keeps admitting events with the list it loaded, so a new rule can still take
the long list. The run in [step 2](#2-upgrade), after inputs are paused, is the
gate. See
[VPN FlowSpec scopes](../reference/configuration.md#vpn-flowspec-scopes).

**Native HTTPS listener, only with `http.tls`.** The upgraded listener accepts
only TLS 1.3, with the key exchange groups X25519MLKEM768, SecP256r1MLKEM768,
MLKEM1024 and P-384 (secp384r1). Find every client that connects to it
directly, such as detector scripts, `prefixdctl`, monitoring probes and
automation. The stand-in server below enforces the listener's protocol and
group policy with OpenSSL, and tests the host's own OpenSSL and curl against
it. A client built on another TLS library, such as a Rust, Go or Java
application, must be tested with its own tooling against the stand-in. On the
client's host, start one:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -subj /CN=tls-probe -days 1 -keyout probe.key -out probe.crt
openssl s_server -accept 127.0.0.1:8444 -cert probe.crt -key probe.key -www \
  -tls1_3 -groups X25519MLKEM768:SecP256r1MLKEM768:MLKEM1024:secp384r1
```

OpenSSL before 3.5 has no ML-KEM; use `-groups P-384` there instead. That is
stricter than the listener, so a client that passes it also passes the
listener. The stand-in's certificate is self-signed, so `s_client` reports a
verification error and `curl` needs `-k`. Those are trust failures, not policy
failures. From a second shell on the same host:

```bash
openssl s_client -connect 127.0.0.1:8444 -tls1_3 </dev/null 2>&1 | grep -E 'group|Temp Key|^New'
openssl s_client -connect 127.0.0.1:8444 -tls1_2 </dev/null 2>&1 | grep -E 'alert|^New'
curl -k -sS -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8444/
```

The first command must print `New, TLSv1.3` and the group:
`Negotiated TLS1.3 group: X25519MLKEM768` with OpenSSL 3.5 and later, or a
`Server Temp Key` or `Peer Temp Key` line with `secp384r1`. The second must
fail with `alert protocol version` and `New, (NONE)`: that is the refusal a
TLS 1.2 client gets from 0.29.1. The `curl` line tests the client itself and
must print `200`. If it exits 35 with `alert protocol version` or
`alert handshake failure`, that client cannot connect to 0.29.1; upgrade its
TLS library, or route it through a proxy. Test any other client the same way,
with certificate verification off or the probe certificate trusted, then stop
`s_server` and delete the probe files.

FastNetMon sends through the notify script, which uses the host's `curl`, so the
`curl` line covers FastNetMon Community and Advanced. If FastNetMon Advanced's
own web callback posts to the listener directly, point it at the stand-in and
confirm the request arrives: its TLS client has not been tested with this
policy. See
[TLS 1.3 on the native HTTPS listener](#tls-13-on-the-native-https-listener),
which also covers moving off P-256 certificates.

**rustbgpd channel, only with an `https://` endpoint.** From the controller
host, with the host and port from `bgp.rustbgpd.endpoint`:

```bash
openssl s_client -tls1_3 -groups P-384 -connect speaker.example:50051 </dev/null
```

It must print `New, TLSv1.3`. If `ca_cert_path` is set, also check that the
speaker's certificate chains to the CAs in that file alone, because 0.29.1 no
longer adds the system CA store. Use your `ca_cert_path`:

```bash
openssl s_client -verify_return_error -CAfile /etc/prefixd/credentials/server-ca.pem -no-CApath -connect speaker.example:50051 </dev/null
```

It must print `Verify return code: 0 (ok)`. Without `ca_cert_path`, the
system CA store is used as before, and this check does not apply. Unix socket
and loopback `http://` endpoints are unaffected. See
[TLS 1.3 on the rustbgpd client](#tls-13-on-the-rustbgpd-client) and
[the rustbgpd client trusts only `ca_cert_path`](#the-rustbgpd-client-trusts-only-ca_cert_path).

**Database environment.** The new database driver reads `PG*` variables and
`.pgpass` as libpq does. List the connection variables the controller sees.
The pattern names each one, so no password variable is printed:

```bash
docker compose exec -T "$PREFIXD_SERVICE" env |
  grep -E '^PG(HOST|HOSTADDR|PORT|PASSFILE|SSLMODE|SSLROOTCERT|SSLCERT|SSLKEY)='
```

The shipped Compose files set none of them, so this prints nothing. On bare metal,
check the systemd unit and any wrapper script. If `PGHOSTADDR` is set, it must
be the IP address you mean to connect to. If the controller can read a
`.pgpass` file, count its lines that contain a backslash, as the service user.
The shipped Compose controller cannot read a `.pgpass` on the host, so skip
this there unless you mount one into the container. The command prints only
the count, never a line of the file. It prints `0` when the file does not
exist, and `FAIL:` when it cannot read the file:

```bash
pgpass="${PGPASSFILE:-$HOME/.pgpass}"
if [ -e "$pgpass" ]; then
  grep -c '\\' "$pgpass" || [ $? -eq 1 ] ||
    { echo "FAIL: cannot read $pgpass" >&2; false; }
else echo 0; fi
```

It must print `0`. Otherwise, open the file and check that each of those
passwords escapes its backslashes and colons as libpq expects.
See [sqlx 0.9 and Rust 1.94](#sqlx-09-and-rust-194).

**Stop timeout, if you changed the drain or set your own stop timeout.**
0.29.1 takes the `shutdown.drain_timeout_seconds` drain, 30 seconds by
default, then gives open connections up to 30 seconds before it exits. The
stop timeout must be longer than the drain plus 30 seconds, with a few seconds
to spare: the release's Compose file allows 65 seconds, and systemd's default
is 90. This applies if you raised the drain, or if any Compose file or the
systemd unit sets its own `stop_grace_period` or `TimeoutStopSec`.

On Compose, the stop timeout that will run comes from the 0.29.1 Compose file
merged with every file that `COMPOSE_FILE` names, so you check it in
[step 2](#2-upgrade), right after updating the checkout and before stopping
anything. Your current checkout still has 0.28.0's 35 seconds. On bare metal,
print the drain, which is absent at the default of 30 seconds, and the unit's
stop timeout now:

```bash
grep -n drain_timeout_seconds /etc/prefixd/prefixd.yaml
systemctl show -p TimeoutStopUSec prefixd
```

See [shutdown](../reference/configuration.md#shutdown).

**Source builds.** `rustc --version` must report 1.94.0 or later. Containers
need no Rust change.

**API clients.** Review custom detectors, probes and automation against every
change in [listener, API and startup changes](#listener-api-and-startup-changes):
the 30-second body limit and its `408`, the 10-second first request and
120-second idle timeouts, `Connection: close` after an early response, `401`
before validation, `409` for deleting the last local Admin, and `400` for a
FastNetMon `alert_scope` other than `host` or `hostgroup`. Give a custom
detector a retry for `408` with the same event ID, and reinstall the bundled
FastNetMon script.

#### 2. Upgrade

1. Record the 0.28.0 checkout first, so that a
   [rollback](#6-rollback-and-downgrade) can put it back. The file goes in
   `.prefixd`, beside the backup that step 4 writes:

   ```bash
   ref=$(git rev-parse HEAD) && (set -C; echo "$ref" > .prefixd/pre-0.29.1.checkout) &&
     cat .prefixd/pre-0.29.1.checkout
   ```

   It must print a commit ID. If the shell refuses to overwrite the file, an
   earlier run already saved the checkout: keep that file, because after the
   update this command would record the 0.29.1 checkout instead.

   Keep this guide open. The copy in the release predates the direct upgrade
   test and still tells you to install 0.29.0 first.

   Update the checkout to the `v0.29.1` tag, keeping your configuration and
   local overrides as in [Docker Compose upgrade](#docker-compose-upgrade):

   ```bash
   git fetch --tags origin && git checkout --detach v0.29.1
   ```

   Git keeps local edits that the release does not touch. If it refuses
   because the checkout would overwrite one, it changes nothing: move that
   edit aside, update, and apply it again. The release's Compose file gives
   the controller a 65-second `stop_grace_period`: a
   30-second drain, then up to 30 seconds for open connections. Then check
   the updated configuration with the new image, while 0.28.0 still runs. The
   check reads the mounted files as the controller's user, UID 999, so it also
   catches a file the update left unreadable:

   ```bash
   docker compose --profile "$PREFIXD_PROFILE" run --rm --no-deps "$PREFIXD_SERVICE" --check
   ```

   It must print `configuration OK:`, as in step 1. If it reports
   `Permission denied`, the controller cannot read `configs/prefixd.yaml`
   (`configs/prefixd-gobgp.yaml` for GoBGP), the one configuration file
   Compose mounts from the checkout. That file can hold inline secrets: a
   password in `storage.connection_string`, and the webhook URLs, headers and
   secrets of an inline `alerting` section. Give the controller's group read
   access and keep it from other users:

   ```bash
   sudo chgrp 999 configs/prefixd.yaml && chmod 640 configs/prefixd.yaml
   ```

   Use `chmod 644` instead only when the file holds no inline secret, as the
   shipped one does not. Treat any file you mount yourself, such as a TLS
   private key, the same way. Run the check again, and do not stop a
   controller until it passes. On bare metal, run the step 1 check again after
   installing the new configuration.

   **Bare metal:** from the `v0.29.1` checkout, run `cargo build --release --locked`.
   Check `target/release/prefixd --check --config /etc/prefixd` as the service
   user. If you use the stock unit, install the new one now:

   ```bash
   sudo install -m 0644 dist/systemd/prefixd.service /etc/systemd/system/prefixd.service &&
     sudo systemctl daemon-reload
   ```

   For a customized unit, change only `RUST_LOG` to match the new unit,
   check drop-ins and `/etc/default/prefixd`, then run `sudo systemctl daemon-reload`.
   Do not restart yet. Continue with the input pause below.

   If you changed the drain or set your own stop timeout, check the
   [stop timeout](#1-check-before-you-upgrade) now, from the updated checkout.
   `docker compose config` merges the release's Compose file with every file
   that `COMPOSE_FILE` names, so it reads the stop timeout that 0.29.1 will
   run with. The block reads the drain from `configs/prefixd.yaml`, in block
   or flow style, and skips comments; set `f=configs/prefixd-gobgp.yaml` for
   GoBGP. The filter prints only the verdict: keep it, because the merged
   configuration holds the database password.

   ```bash
   f=configs/prefixd.yaml src=
   live=$(sed -E 's/(^|[[:space:]])#.*//' "$f" | grep drain_timeout_seconds)
   if [ -z "$live" ]; then drain=30 src="drain not set, default 30 s"
   elif [ "$(printf '%s\n' "$live" | grep -o drain_timeout_seconds | wc -l)" -eq 1 ]; then
     drain=$(printf '%s\n' "$live" | sed -nE \
       's/.*drain_timeout_seconds[[:space:]]*:[[:space:]]*([0-9]+)[[:space:]]*([,}].*)?$/\1/p')
     if [ -n "$drain" ]; then src="drain $drain s"; fi
   fi
   if [ -z "$src" ]; then
     echo "CHECK MANUALLY: could not read drain_timeout_seconds from $f"
   else
     ( set -o pipefail
       docker compose --profile "$PREFIXD_PROFILE" config --format json |
       jq -r --arg s "$PREFIXD_SERVICE" --arg src "$src" --argjson need "$(( drain + 30 ))" '
         (.services[$s].stop_grace_period // "10s") as $t
         | ([$t | scan("([0-9.]+)(h|ms|m|s)")]
            | map((.[0] | tonumber) * {h: 3600, m: 60, s: 1, ms: 0.001}[.[1]]) | add) as $grace
         | "stop_grace_period \($t): \(if $grace > $need then "OK" else "TOO SHORT" end), \($src); drain + 30 s is \($need) s"'
     ) || { echo "FAIL: could not check the merged Compose configuration" >&2; false; }
   fi
   ```

   It must print `OK`, as it does for the shipped files:
   `stop_grace_period 1m5s: OK, drain 30 s; drain + 30 s is 60 s`. On
   `TOO SHORT`, set the controller service's `stop_grace_period` in your own
   override file a few seconds above the drain plus 30 seconds, and run the
   block again before you stop a controller. On `FAIL:`, fix the error printed
   above it and run the block again. On `CHECK MANUALLY`, the file
   sets the drain more than once or in a form the block cannot read, such as
   a quoted value, an anchor or a substitution: read the drain yourself and
   compare it with the controller's `stop_grace_period` from
   `docker compose config`, printing only that field.
2. Pause detectors and other inputs. They stay paused until the checks in
   [step 3](#3-check-after-the-upgrade) pass. With `bgp.vpn_scopes`, wait for
   requests already in flight to finish, then run the
   [VPN scope query](#1-check-before-you-upgrade) from step 1 again. It must
   print nothing. For any row, withdraw those rules on 0.28.0 as in step 1
   and run the query again. Do not stop a controller until it prints nothing.

   Save the speaker's FlowSpec rules, one per line, so that step 3 can compare
   them. As in step 3, use your own token file if you minted one. In `none` and
   `mtls` mode, drop the `-H @-` option and the `printf` before it; for
   [`mtls`](deployment.md#mtls-mutual-tls), also use your listener's URL and add
   your client certificate with `--cert` and `--key`:

   ```bash
   ( set -o pipefail; umask 077
     printf 'Authorization: Bearer %s\n' "$(cat .prefixd/cli.token)" |
       curl -fsS --max-time 30 -H @- http://localhost/v1/speaker/routes |
       jq -eS '.routes | sort' | jq -c '.[]' > .prefixd/rules-before.jsonl &&
       echo "$(wc -l < .prefixd/rules-before.jsonl) rules saved"
   ) || { rm -f .prefixd/rules-before.jsonl
     echo "FAIL: could not save the speaker's rules" >&2; false; }
   ```

   Do not stop a controller until it prints the number of rules saved.
3. **Outstanding scrubber diversions end at this stop.** A controller stops
   renewing a diversion's speaker lease as soon as its drain begins, and
   rustbgpd withdraws the redirect within the remaining lease window: normally
   30 seconds, up to 2 minutes. 0.29.1 starts with every scrubber profile
   unarmed and drains the saved diversions to `withdrawn`, without announcing
   them again. Plan the window for a time when no diversion is needed, or
   after [step 3](#3-check-after-the-upgrade), arm the profile and create
   again any diversion you still need. GoBGP deployments have no diversions:
   scrubber diversion needs the rustbgpd backend.

   Stop **every controller that shares the database**, including standbys on
   other hosts. Keep PostgreSQL and the speaker running, and do not use
   `docker compose down`. On bare metal use `sudo systemctl stop prefixd`.
   On Compose:

   ```bash
   docker compose stop "$PREFIXD_SERVICE"
   ```

4. Only after every controller has stopped, take the final backup. Its file
   name carries the time in UTC, so running this again never replaces an
   earlier backup. Next to it, the block saves the
   [rollback](#6-rollback-and-downgrade) boundary: the latest time that 0.28.0
   recorded on a mitigation, a withdrawal or a scrubber diversion, read from
   the database at full precision. If it fails, the block starts the old
   controller again; start the old controllers on other hosts too, check that
   their leases are renewing, and stop the upgrade. Both files are created
   mode 0600 by the subshell's own `umask 077`:

   ```bash
   backup=".prefixd/prefixd-pre-0.29.1-$(date -u +%Y%m%dT%H%M%SZ).sql"
   boundary="${backup%.sql}.boundary"
   (
     umask 077
     if docker compose exec -T postgres psql -X -At -v ON_ERROR_STOP=1 -U prefixd -d prefixd \
         -c "SELECT coalesce(greatest((SELECT max(created_at) FROM mitigations),
               (SELECT max(requested_at) FROM withdrawal_requests),
               (SELECT max(created_at) FROM scrubber_diversions)), '-infinity')" \
         > "$boundary.tmp" &&
       docker compose exec -T postgres pg_dump -U prefixd prefixd > "$backup.tmp" &&
       mv -n "$boundary.tmp" "$boundary" && [ ! -e "$boundary.tmp" ] &&
       mv -n "$backup.tmp" "$backup" && [ ! -e "$backup.tmp" ]; then
       echo "Final backup: $backup"
     else
       echo "Backup failed: start the 0.28.0 controllers again and stop the upgrade." >&2
       docker compose start "$PREFIXD_SERVICE"
     fi
   )
   ```

   Only continue after it prints `Final backup:`. Keep that file and the
   `.boundary` file beside it until you no longer need to roll back.
   On bare metal run the same boundary query and `pg_dump` against the
   service's database with local `psql` and `pg_dump` instead of
   `docker compose exec -T postgres`. If either fails, restart 0.28.0
   with `sudo systemctl start prefixd` and stop the upgrade.
5. Start the new controller and dashboard, and wait until the controller is
   ready. Migrations run before it is ready; one blocked by a table lock
   retries for about 20 seconds before the start fails.

   On bare metal, install both binaries and start the service, then check
   the journal and `prefixdctl migrations` as below:

   ```bash
   sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/ &&
     sudo systemctl start prefixd
   ```

   On Compose:

   ```bash
   docker compose --profile "$PREFIXD_PROFILE" up -d --no-deps --no-build \
     "$PREFIXD_SERVICE" dashboard
   i=0
   until ready=$(curl -fsS --max-time 5 http://localhost/v1/ready 2>&1); do
     i=$((i + 1))
     if [ "$i" -ge 90 ]; then ready="not ready after 90 attempts: $ready"; break; fi
     sleep 2
   done
   echo "$ready"
   docker compose logs --tail 100 "$PREFIXD_SERVICE"
   docker compose exec -T "$PREFIXD_SERVICE" prefixdctl migrations
   ```

   The wait prints nothing while the controller starts and nginx answers
   `502`. It must print `{"status":"ready"}`; when it gives up, it prints the
   last error instead. The log must include
   `database migrations checked`, and `prefixdctl migrations` must list
   version 27, `oidc_sign_in`. If the wait gives up, read the log. A refused
   migration leaves its transaction unapplied: keep the failed run, diagnose
   it, and do not start a 0.28.0 controller to get past it. Then start the
   other controllers on the same database; they report `standby`. Keep the
   inputs paused: `/v1/ready` covers only the fence and shutdown state, not
   the speaker or reconciliation.

Count the whole stop against the remaining lease, from the first controller's
shutdown until each new controller first extends its lease, including the
backup. See [schema version 27](#schema-version-27) and
[controller restart](#controller-restart).

#### 3. Check after the upgrade

Check authenticated health at the configured ingress (the local Compose
ingress is shown). In `credentials` mode, use an operator or Admin token file:
`.prefixd/cli.token` is the operator token that `scripts/compose-bootstrap.sh`
wrote; use your own file if you minted the token yourself. In `none` mode, drop
the `-H @-` option and the `printf` before it:

```bash
( set -o pipefail
  printf 'Authorization: Bearer %s\n' "$(cat .prefixd/cli.token)" |
  curl -fsS -H @- http://localhost/v1/health/detail |
  jq -er '
    def summaries: .speaker | {flowspec: .flowspec_exports, blackhole: .blackhole_exports}
      | to_entries[] | select(.value);
    [ (select(.status != "healthy" and .status != "degraded") | "status is \(.status)"),
      (select(.database != "connected") | "database: \(.database)"),
      (select(.gobgp.status == "error") | "peer observation failed"),
      (.speaker.daemon | (select(.status == "error") | "speaker daemon did not answer"),
        (select(.ready == false) | "speaker daemon not ready")),
      (.speaker.lease // empty
        | select(.has_leased_intent != false and (.renewal_overdue
          or .state == "renewal_failing" or .state == "estimate_lapsed"
          or .state == "expired" or .state == "unknown"
          or (.has_leased_intent == true and .state != "live")))
        | "lease \(.state), renewal_overdue \(.renewal_overdue)"),
      (summaries | .key as $k | .value
        | (select(.historical) | "\($k) export evidence is historical"),
          (select(.errors > 0) | "\($k) export errors: \(.errors)"),
          (select(.no_local_route > 0) | "\($k) no_local_route: \(.no_local_route)"),
          (.unexported[] | select(.reason != "no_established_peer")
            | "\($k) \(.prefix) unexported: \(.reason)"))
    ] as $problems
    | [summaries | .value.unexported[] | select(.reason == "no_established_peer") | .prefix] as $nopeer
    | ($problems + if .status == "degraded" and ($nopeer | length) == 0
        then ["degraded with no cause this check knows"] else [] end) as $problems
    | "mode \(.mode), pop \(.pop), backend \(.speaker.backend)",
      "bgp_sessions: \(.bgp_sessions | tojson)",
      if ($nopeer | length) > 0 then "no Established peer for: \($nopeer | join(", "))" else empty end,
      if ($problems | length) == 0 then "PASS: \(.status)" else "FAIL: \($problems | join("; "))" end
  '
) || { echo "FAIL: could not read health detail" >&2; false; }
```

If the request fails, for example on a rejected token, it prints
`FAIL: could not read health detail` and returns a nonzero status. It must end
with `PASS:`, and `mode`, `pop` and `backend` must match your
configuration. `status` must be `healthy`, or `degraded` only when
`no_established_peer` is its sole cause. The check fails on `standby`, a
database error, a failed peer observation, a speaker daemon that did not
answer or is not ready, a failing lease, and export evidence that is
historical, has `errors` or `no_local_route`, or is unexported for any other
reason; see [health detail](../reference/api.md#health-detail-authenticated).
It also fails a `degraded` status that shows no cause it knows. The lease is
present only with leased FlowSpec or leased blackholes, as in the shipped
rustbgpd configuration; GoBGP and unleased deployments have none. When it is
present and `has_leased_intent` is true, its `state` must be `live` and
`renewal_overdue` false. **Settings → System** in the dashboard shows
the status, version, POP, mode, backend and lease in words; the exact fields are
only in health detail.

`no_established_peer` means the speaker holds the rule, but no router peer
session is Established, so no router receives it. That is expected where no
router peers yet, such as a lab that keeps the shipped documentation peer
`192.0.2.1`, and 0.28.0 reported it the same way. Anywhere else, a router
session is down: every router peer you expect must show `established` in
`bgp_sessions`, and on the router, before you resume inputs.

On GoBGP, this check proves the peer sessions only. Per-rule export evidence,
`speaker.flowspec_exports`, comes only from rustbgpd, so the check cannot see
a rule that a peer was not sent. Run the GoBGP commands from
[rollback step 8](#6-rollback-and-downgrade) for each established peer, and
check that its Adj-RIB-Out holds the rule of every active mitigation created in
enforced mode. A mitigation created in dry-run is never announced, and enforced
startup refuses to run while one is unexpired.

Then check that:

- the version, `RUST_LOG`, schema and first reconciliation pass match
  [Check the 0.29.1 upgrade](#check-the-0291-upgrade). Stop after the
  counters and continue here. On the active controller expect at least
  one successful pass, no errors and zero repairs. A retained leased rule
  counts as a lease re-add, not a repair. GoBGP has no lease re-adds;
- the controller's log shows no lost rule. Step 2 created a new container, so
  this reads every start since the upgrade:

  ```bash
  log=.prefixd/controller.log
  if (umask 077; docker compose logs "$PREFIXD_SERVICE" > "$log") &&
    grep -q 'database migrations checked' "$log"; then
    echo "== lease"; grep -E 'speaker provides the injection lease|injection lease probe failed' "$log"
    echo "== repairs"; grep -E 'repairing local (announcement|blackhole route)' "$log"
    echo "== blackholes"; grep 'blackhole route accepted by the speaker' "$log" | grep -v Unchanged
    echo "== end of log checks"
  else echo "FAIL: could not read the controller's log; nothing was checked" >&2; false; fi
  ```

  - **Lease:** with leased rules or blackholes active before the stop, every
    start's `generation` field must be `Some(...)`. `None` means the lease had
    lapsed, and routers had no leased rule until prefixd sent them again.
    `injection lease probe failed` means that start could not tell. GoBGP and
    unleased deployments print no line.
  - **Repairs:** this must be empty. A warning means the speaker had lost or
    changed a rule, even if the next check shows that prefixd put it back.
  - **Blackholes:** explain every line, `Unknown` included: the speaker did not
    confirm that it still held that route. One created after the start also
    prints `Created`. One that expired during the stop is not sent again and
    prints nothing;
- the speaker holds the same FlowSpec rules as before the stop. Compare them
  with the list saved in [step 2](#2-upgrade), with the same authentication:

  ```bash
  ( set -o pipefail; umask 077
    printf 'Authorization: Bearer %s\n' "$(cat .prefixd/cli.token)" |
      curl -fsS --max-time 30 -H @- http://localhost/v1/speaker/routes |
      jq -eS '.routes | sort' | jq -c '.[]' > .prefixd/rules-after.jsonl &&
      diff .prefixd/rules-before.jsonl .prefixd/rules-after.jsonl &&
      echo "PASS: same rules"
  ) || { echo "FAIL: rules differ or could not be read" >&2; false; }
  ```

  `diff` marks a rule that is gone with `<` and a new one with `>`. **Expect
  `FAIL:` when a detector rule expired meanwhile:** the shipped playbook TTLs
  are 60 to 300 seconds. An expired rule stays listed until the next
  reconciliation pass. Explain every other difference before you resume inputs.
  `PASS:` covers only what differs now. Check **Lease** and **Repairs** above
  for rules lost during the stop;
- the same mitigation IDs are still active, and pending withdrawals keep their
  original rule, actor, reason and operation ID;
- with `scrubber.enabled`, the diversions saved before the stop have drained.
  The list holds only outstanding diversions. 0.29.1 first waits out
  rustbgpd's 2-minute cap on a lease window that an earlier controller
  issued, then records each saved diversion as `withdrawn`, which removes it
  from the list, usually within 3 minutes of its start. Run this until it
  prints nothing. It reads the list before filtering it, so a failed request,
  such as a rejected token or a missing token file, prints `FAIL:` and returns
  a nonzero status instead of an empty list. A standby controller still lists
  the shared database's diversions, so run it against the controller whose
  health check passed: the active one, which drains them. Use the token file
  from the health check above. In `none` mode, drop the
  `-e PREFIXD_TOKEN_FILE=/dev/stdin` option and the `< .prefixd/cli.token`
  redirect:

  ```bash
  if out=$(docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin "$PREFIXD_SERVICE" \
      prefixdctl diversions list < .prefixd/cli.token); then
    printf '%s\n' "$out" | jq -r '.[] | "\(.id) \(.status)"'
  else
    echo "FAIL: could not list diversions" >&2; false
  fi
  ```

  A profile cannot be armed while it has an outstanding diversion. Once the
  list is empty, arm the profile and create again any diversion you still
  need; see [manual scrubber diversion](scrubber-diversion.md#preview-confirm-and-withdraw);
- a dashboard tab that was signed in before the upgrade is still signed in
  after a reload. That session keeps its 7-day expiry until its next sign-in;
  see [dashboard session lifetime](#dashboard-session-lifetime). Without a
  browser, use a cookie jar saved by signing in with
  [`POST /v1/auth/login`](../reference/api.md#login) before the upgrade, for
  example with `curl -c .prefixd/cookies.txt`. This must print `200`:

  ```bash
  curl -sS -o /dev/null -w '%{http_code}\n' -b .prefixd/cookies.txt http://localhost/v1/auth/me
  ```
- existing API tokens still work: the health check above, and a controlled
  detector ban and unban for each integration;
- with `http.tls`, the real listener now refuses TLS 1.2 and accepts TLS 1.3.
  Run the two `openssl s_client` commands from step 1 against the listener's
  host and port; the results must match;
- log and alert rules that matched `Proxy error:` or
  `outside the supported finite range` now match `Proxy request failed:` and
  `Postgres TIMESTAMP out of range`.

Local speaker acceptance does not prove router enforcement. Record whether any
route lapsed during the stop.

On Compose, record the speaker profile in `.env` once, if an earlier bootstrap
did not. Without it, a plain `docker compose down` stops PostgreSQL, nginx and
the dashboard but leaves the controller and speaker running, so the speaker
keeps announcing under a controller in standby. Run
`scripts/compose-bootstrap.sh env "$PREFIXD_PROFILE"` from the updated
checkout: it adds the line and keeps the password `.env` already sets. It
refuses, and changes nothing, when `.env` has no password or records another
profile. Then check that plain commands act on the controller and the speaker,
whose service is named after the profile, `rustbgpd` or `gobgp`. Use
`config --services`, not `ps`: `ps` lists every running container of the
project whether or not a profile selects it.

```bash
scripts/compose-bootstrap.sh env "$PREFIXD_PROFILE" &&
  services=$(docker compose config --services) &&
  printf '%s\n' "$services" | grep -qx "$PREFIXD_SERVICE" &&
  printf '%s\n' "$services" | grep -qx "$PREFIXD_PROFILE" &&
  echo OK || { echo "FAIL: the bootstrap refused (see its error), or plain docker compose commands miss the controller or speaker; check COMPOSE_PROFILES in .env"; false; }
```

It must print `OK`. Adding `COMPOSE_PROFILES=rustbgpd` (or `gobgp`) to `.env`
yourself does the same. The line changes no running container, and the
commands in this guide keep working: their explicit `--profile` replaces it
for that command.

Then record the image versions in `.env` too. Until now, only this shell sets
them, so a plain `docker compose up -d` from any other shell starts the version
that `.env` names, or `:main` if it names none. An old 0.28.0 pin there cannot
start on the migrated database, and leased rules lapse while it fails. The
block replaces any earlier lines for the two images, keeps every other line and
leaves `.env` readable only by you. If either variable is unset or `.env`
cannot be read, it fails and leaves `.env` as it was. Running it again is safe:

```bash
( : "${PREFIXD_IMAGE:?}" "${PREFIXD_DASHBOARD_IMAGE:?}" &&
  tmp=$(mktemp .prefixd/env.XXXXXX) && trap 'rm -f "$tmp"' EXIT &&
  awk '/^[ \t]*(export[ \t]+)?PREFIXD_(DASHBOARD_)?IMAGE[ \t]*[=:]/ { next } { print }' .env > "$tmp" &&
  printf '%s\n' "PREFIXD_IMAGE=$PREFIXD_IMAGE" "PREFIXD_DASHBOARD_IMAGE=$PREFIXD_DASHBOARD_IMAGE" >> "$tmp" &&
  mv -f "$tmp" .env ) &&
  env -u PREFIXD_IMAGE -u PREFIXD_DASHBOARD_IMAGE \
    docker compose --profile "$PREFIXD_PROFILE" config --images | grep /prefixd
```

It must print the dashboard image once and the controller image twice, because
the initializer uses it too. Every line must end in `:0.29.1`. These are the
images that `.env` now selects without your shell's variables.

When every check passes, resume the inputs.

#### 4. Without SSO, you are done

If your configuration has no `http.auth.oidc` block, the upgrade is complete.
Nothing in step 5 applies to you. The dashboard shows no directory sign-in or
directory accounts, and `prefixd --check` and startup print no OIDC warnings.
Local accounts, API tokens and audit actors carry over, and a dashboard that
was signed in stays signed in until its existing 7-day expiry. Keep the final
backup and the 0.28.0 images until you no longer need to
[roll back](#6-rollback-and-downgrade).

#### 5. Optional: enable directory sign-in (SSO)

Skip this step unless you want directory sign-in. Enable it only after every
controller on the database runs 0.29.1, and keep at least one local Admin.

- **Proxy configuration.** The SSO callback URL contains a one-time code and
  state. The release's `configs/nginx.conf` keeps them out of its logs; the
  0.28.0 file does not, and step 2 did not recreate nginx. Compose mounts that
  single file, so a container can keep reading the old one after the checkout
  replaces it. Recreate nginx, then check that it loaded both callback rules:

  ```bash
  docker compose up -d --no-deps --force-recreate nginx
  docker compose exec -T nginx grep -c 'oidc/callback' /etc/nginx/conf.d/default.conf
  ```

  The count must be 2. If you use your own nginx or another proxy, update it
  so it [keeps the callback out of proxy logs](deployment.md#keep-the-sso-callback-out-of-proxy-logs).
  Do either before you add the `oidc` block.
- **Groups and access.** Roles come from directory groups, and the highest
  mapped role wins. Groups are checked only at sign-in, and a session lasts up
  to 8 hours by default, so removing a group does not end access. To remove
  someone, change their access at the identity provider, delete their directory
  account, and check for it again later. See [remove access](oidc.md#remove-access).
- **Changing or removing the `oidc` block** does not remove access either. The
  controller then refuses sessions made under the old block, but does not end
  them, and the unexpired ones work again if the old block is restored. To end
  a person's sessions, delete their account.
- **Account retention.** A deleted directory account keeps its issuer, subject
  and display name in the database, so audit entries can still be matched to a
  person. Cover this in your retention policy. See
  [accounts and audit](oidc.md#accounts-and-audit).

Then follow the [setup guide](oidc.md).

#### 6. Rollback and downgrade

The upgrade is one-way. A 0.28.0 controller refuses the migrated database:

```text
database schema is newer than this binary: it records migration 27, this binary
knows up to 26; start a release that includes that migration, or restore the
pre-upgrade database backup
```

To go back to 0.28.0, restore the final backup from step 2. The backup knows
nothing that happened after it:

- Mitigations created after it must be withdrawn before the restore. The
  restored database would not own their rules.
- Scrubber diversions created after it must end before the restore, for the
  same reason. Diversions that the restore brings back, ended or not, end
  when 0.28.0 starts, as they do at every controller start; arm the profile
  and create again any diversion you still need.
- Mitigations withdrawn or expired after it come back active. Before 0.28.0
  starts, you mark them expired, so that 0.28.0 withdraws them instead of
  announcing them again.
- Everything else since the backup is lost. A mitigation whose TTL was
  extended comes back with the backup's expiry. Account deletions, password
  resets and token revocations are undone too: step 4 records them, and steps
  7 and 9 repeat them before anyone but you can reach the API.

No rule may be left announced without the mitigation or diversion that owns it.

The Compose commands below use the variables from the upgrade. In a new shell,
set them again. For GoBGP, set `PREFIXD_PROFILE=gobgp` and
`PREFIXD_SERVICE=prefixd-gobgp` instead:

```bash
export PREFIXD_PROFILE=rustbgpd
export PREFIXD_SERVICE=prefixd-rustbgpd
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.29.1
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.29.1
```

From step 7 on, use `0.28.0` in both image names. If you change shells during
the rollback, also set `backup` and `boundary` again with the next block.

Set `backup` to the path step 2 printed, and read the boundary that step 2
saved beside it. Every creation and withdrawal time that 0.28.0 recorded is
at or before the boundary, and it was read after every 0.28.0 controller
stopped and before any 0.29.1 controller started, so it separates the two
releases' changes. Those times come from the controllers' clocks, so the
boundary holds while the controller hosts keep synchronized clocks:

```bash
backup=.prefixd/prefixd-pre-0.29.1-20261214T030000Z.sql  # replace with your path
boundary=$(cat "${backup%.sql}.boundary") && echo "$boundary"
```

It must print a time such as `2026-12-12 02:59:41.318204+00`, or `-infinity`
if 0.28.0 had recorded nothing. If the file is missing, stop: without it, the
rollback cannot tell the two releases' changes apart. Then:

1. With 0.29.1 still running, pause inputs. Remove any `udp_amplification`
   prefix playbook, which 0.28.0 refuses at load; see
   [detector prefix events and downgrade](#detector-prefix-events-and-downgrade).
   0.28.0 refuses a playbook by its vector and scope, whatever its name, and
   accepts a host `udp_amplification` playbook. Check the configuration with
   0.28.0's own validation. Compose runs the 0.28.0 image with the
   controller's user, environment and mounts, so it reads the configuration
   volume's `playbooks.yaml` and the checkout's `configs/prefixd.yaml`
   (`configs/prefixd-gobgp.yaml` for GoBGP), with any credential and
   certificate files they name, as the 0.28.0 controller will after step 7:

   ```bash
   PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.28.0 \
     docker compose --profile "$PREFIXD_PROFILE" run --rm --no-deps "$PREFIXD_SERVICE" --check
   ```

   It must print `configuration OK:`. Otherwise it exits nonzero and names
   each refused playbook, for example
   `playbook[5] ("reflector_prefix"): prefix playbooks support udp_flood, syn_flood and ack_flood only`.
   It also fails if it cannot read `playbooks.yaml`, and on anything else
   that 0.28.0 refuses at load. Remove each playbook it names, reload, and
   run the check again. A line that names an unknown key, such as
   `http.auth.oidc`, is not a failure: 0.28.0 ignores that key, so directory
   sign-in stops after the rollback. On bare metal, run the 0.28.0 binary's
   `prefixd --check --config /etc/prefixd` as the service user.
2. Withdraw every mitigation created after the backup, and let 0.29.1
   complete every pending withdrawal on the original speaker target. End every
   scrubber diversion created after the backup. That needs an Admin: the
   operator token in `.prefixd/cli.token` gets `403`. In the dashboard, sign in
   as an Admin, open **Scrubbers** and withdraw each one. Or create an
   Admin-scope token, which the restore removes again, and use it for each
   diversion ID:

   ```bash
   (set -C; umask 077; docker compose exec -T "$PREFIXD_SERVICE" \
     prefixdctl tokens create --name rollback-admin --scope admin > .prefixd/admin.token)
   docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin "$PREFIXD_SERVICE" \
     prefixdctl diversions withdraw <id> --reason '<text>' < .prefixd/admin.token
   ```

   If the first command fails or says that the file exists, delete
   `.prefixd/admin.token` and run the block again with another token name, such
   as `rollback-admin-2`: token names are never reused.

   Wait until each one shows `withdrawn` in `prefixdctl diversions get <id>`:
   0.29.1 records that only after it reads back that the diversion's rules are
   gone from the speaker. It first waits out the diversion's lease window:
   about 30 seconds after the withdrawal for a diversion that the running
   controller created, and 2 minutes for one created before the controller's
   last start. A diversion still `withdrawing` after that has a delete the
   speaker has not confirmed; `prefixdctl diversions get` shows its
   `last_error`. The queries in the next step, run now, list what is left.
3. Read steps 3 to 7 before you stop anything, and plan for a gap in
   protection. With rustbgpd's leased rules, as shipped, the speaker withdraws
   the active mitigations within one lease, 60 seconds by default, after the
   last controller stops. 0.28.0 announces the unexpired ones again when step 7
   starts it. Rules added without a lease, including every GoBGP rule, stay
   announced.

   Stop every controller. The database no longer changes, so the checks and
   the export below are final. All three queries must return no rows. If any
   returns a row, start 0.29.1 again with
   `docker compose start "$PREFIXD_SERVICE"` and go back to step 2:

   ```bash
   docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U prefixd -d prefixd \
     -v boundary="$boundary" <<'SQL'
   SELECT pop, count(*) AS pending FROM withdrawal_requests
   WHERE completed_at IS NULL GROUP BY pop;
   SELECT mitigation_id, pop, victim_ip, status FROM mitigations
   WHERE created_at > :'boundary' AND status IN ('active', 'escalated');
   SELECT id, pop, victim, status FROM scrubber_diversions
   WHERE created_at > :'boundary' AND status IN ('pending', 'active', 'withdrawing');
   SQL
   ```

4. Export every mitigation that the restore brings back active but that must
   not be: withdrawn or expired after the backup, or past its expiry when the
   controllers stopped. The block reads the time once and uses it for every
   query, so a mitigation that expires while the block runs cannot reach one
   file and miss the other. It writes two files. `rollback-export.csv` keeps
   each mitigation's match, action and route, which identify its advertised
   rule, and each withdrawal's operation ID, actor, reason and rule. 0.28.0
   records these mitigations as TTL expiries, so keep the file with the backup
   as the record of who withdrew each one and why. `rollback-ids.txt` holds one
   mitigation ID per line for the next steps. The block writes both to
   temporary files and moves them into place only when both exports succeeded
   and the ID file holds every exported mitigation, so a failed run leaves
   neither file behind:

   ```bash
   rm -f .prefixd/rollback-export.csv .prefixd/rollback-ids.txt \
     .prefixd/rollback-export.csv.tmp .prefixd/rollback-ids.txt.tmp
   rollback_sql() {
     printf '%s\n' "$1" | docker compose exec -T postgres psql -X -q -At \
       -v ON_ERROR_STOP=1 -U prefixd -d prefixd -v boundary="$boundary" \
       -v export_now="${export_now:-}"
   }
   selection="FROM mitigations m
     LEFT JOIN withdrawal_requests w ON w.mitigation_id = m.mitigation_id
     WHERE m.created_at <= :'boundary'
       AND (w.requested_at > :'boundary'
            OR (m.status IN ('active', 'escalated')
                AND m.expires_at <= :'export_now'))"
   (
     umask 077
     if export_now=$(rollback_sql "SELECT now()") && [ -n "$export_now" ] &&
       rollback_sql "COPY (
           SELECT m.mitigation_id, m.pop, m.victim_ip, m.status, m.expires_at,
                  m.vector, m.action_type, m.match_json, m.action_params_json,
                  w.operation_id, w.terminal_status, w.actor_type, w.actor, w.reason,
                  w.requested_at, w.rule_json
           $selection ORDER BY m.mitigation_id
         ) TO STDOUT WITH CSV HEADER" > .prefixd/rollback-export.csv.tmp &&
       rollback_sql "COPY (SELECT DISTINCT m.mitigation_id $selection) TO STDOUT" \
         > .prefixd/rollback-ids.txt.tmp &&
       exported=$(rollback_sql "SELECT count(DISTINCT m.mitigation_id) $selection") &&
       [ -s .prefixd/rollback-export.csv.tmp ] &&
       [ "$(wc -l < .prefixd/rollback-ids.txt.tmp)" -eq "$exported" ] &&
       mv -n .prefixd/rollback-export.csv.tmp .prefixd/rollback-export.csv &&
       [ ! -e .prefixd/rollback-export.csv.tmp ] &&
       mv -n .prefixd/rollback-ids.txt.tmp .prefixd/rollback-ids.txt &&
       [ ! -e .prefixd/rollback-ids.txt.tmp ]; then
       echo "Export complete: $exported mitigations, as of $export_now"
     else
       rm -f .prefixd/rollback-export.csv .prefixd/rollback-ids.txt \
         .prefixd/rollback-export.csv.tmp .prefixd/rollback-ids.txt.tmp
       echo "Export failed: do not drop the database." >&2
     fi
   )
   ```

   Only continue after it prints `Export complete:`, and note the number.
   It can be 0 when nothing was withdrawn or expired after the backup.

   Then record the access changes that the restore undoes. A token revoked
   after the backup, perhaps because it leaked, would authenticate again, and a
   deleted account or an old password would sign in again. The block writes
   `rollback-access.csv`, a checklist for steps 7 and 9, not SQL to replay. It
   lists each API token revoked after the boundary, by name, ID and revocation
   time, and each local account in the backup that was deleted, or whose
   password changed, since then. prefixd does not audit account deletions or
   password changes, so the block compares the backup's accounts with the
   database's inside PostgreSQL. The file holds names and IDs, never a password
   or token hash. Like the export above, it writes a temporary file and moves
   it into place only when the export succeeded:

   ```bash
   access=.prefixd/rollback-access.csv
   rm -f "$access" "$access.tmp"
   (
     umask 077
     if [ "$(grep -c '^COPY public\.operators (' "$backup")" -eq 1 ] &&
       { echo 'CREATE TEMP TABLE backup_operators AS SELECT * FROM operators WITH NO DATA;'
         sed -n '/^COPY public\.operators (/,/^\\\.$/p' "$backup" |
           sed '1s/^COPY public\.operators /COPY backup_operators /'
         cat <<'SQL'
   COPY (
     SELECT 'revoke token' AS change, name, token_id::text AS id, revoked_at::text AS at
     FROM api_tokens WHERE revoked_at > :'boundary'
     UNION ALL
     SELECT CASE WHEN o.operator_id IS NULL THEN 'delete account' ELSE 'reset password' END,
            b.username, b.operator_id::text, NULL
     FROM backup_operators b LEFT JOIN operators o USING (operator_id)
     WHERE o.operator_id IS NULL OR o.password_hash IS DISTINCT FROM b.password_hash
     ORDER BY 1, 2
   ) TO STDOUT WITH CSV HEADER;
   SQL
       } | docker compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U prefixd \
         -d prefixd -v boundary="$boundary" > "$access.tmp" &&
       mv -n "$access.tmp" "$access" && [ ! -e "$access.tmp" ]; then
       echo "Access export complete: $(($(wc -l < "$access") - 1)) changes"
       cat "$access"
     else
       rm -f "$access" "$access.tmp"
       echo "Access export failed: do not drop the database." >&2
     fi
   )
   ```

   Only continue after it prints `Access export complete:`. The number can be
   0. Keep the file with the backup.
5. Drop and recreate the database, then restore the backup into it. The block
   first checks that `$backup` is a complete plain-format dump from `pg_dump`,
   as step 2 writes: readable, not empty, starting with pg_dump's header and
   ending with its completion line. Otherwise it stops before the drop and
   leaves the database as it is. The drop fails while anything is still
   connected, which also catches a controller you missed; a failed drop or
   create stops the block before the restore:

   ```bash
   if [ -r "$backup" ] && [ -s "$backup" ] &&
     head -n 5 "$backup" | grep -qx -- '-- PostgreSQL database dump' &&
     tail -n 10 "$backup" | grep -qx -- '-- PostgreSQL database dump complete'; then
     docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U prefixd -d postgres \
       -c 'DROP DATABASE IF EXISTS prefixd' -c 'CREATE DATABASE prefixd OWNER prefixd' &&
     docker compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U prefixd -d prefixd \
       -f - < "$backup" &&
     echo "Restore complete: $backup"
   else
     echo "Not a complete pg_dump file: $backup; the database was not dropped." >&2
   fi
   ```

   Before that line, the restore prints a `set_config` row with an empty
   value and a `setval` row for each sequence. They are the results of the
   dump's own calls, and expected. Only continue after it prints
   `Restore complete:`. If the drop failed, the database is unchanged: stop
   what is still connected and run the block again. If the create or the
   restore failed, fix the cause and run the block again; it drops any partial
   database and restores the backup from the start.
6. Before any 0.28.0 controller starts, mark every exported mitigation expired.
   This shell function loads the IDs from `rollback-ids.txt` into a temporary
   table, so you never type them; step 8 repeats it. If the file is missing or
   unreadable, it prints an error and loads nothing, and the SQL after it fails
   before it changes anything:

   ```bash
   rollback_ids() {
     if [ ! -r .prefixd/rollback-ids.txt ]; then
       echo "cannot read .prefixd/rollback-ids.txt: stop the rollback" >&2
       return 1
     fi
     printf '%s\n' 'CREATE TEMP TABLE rollback_ids (mitigation_id uuid PRIMARY KEY);' \
       'COPY rollback_ids FROM STDIN;'
     cat .prefixd/rollback-ids.txt || return 1
     printf '%s\n' '\.'
   }
   { rollback_ids; cat <<'SQL'
   BEGIN;
   SELECT count(*) AS exported,
          count(*) FILTER (WHERE m.status IN ('active', 'escalated')) AS will_change
   FROM rollback_ids r LEFT JOIN mitigations m USING (mitigation_id);
   UPDATE mitigations SET expires_at = now() - interval '1 second'
   WHERE mitigation_id IN (SELECT mitigation_id FROM rollback_ids)
     AND status IN ('active', 'escalated');
   SELECT set_config('rollback.updated', :'ROW_COUNT', true) AS updated;
   DO $$
   DECLARE exported bigint := (SELECT count(*) FROM rollback_ids);
   BEGIN
     IF current_setting('rollback.updated')::bigint <> exported THEN
       RAISE EXCEPTION 'updated % of % exported mitigations; nothing changed',
         current_setting('rollback.updated'), exported;
     END IF;
   END $$;
   COMMIT;
   SQL
   } | docker compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U prefixd -d prefixd
   ```

   `exported`, `will_change` and `updated` must be the same number, the one
   step 4 printed. Every exported mitigation was active at backup time, so the
   restore holds each one as `active` or `escalated`. If the numbers differ,
   the command fails and changes nothing: check that `$backup` is the file
   step 2 printed and that the restore completed, then run it again. This SQL
   step is a stopgap until prefixd has a supported rollback command.
7. Before restarting 0.28.0, restore the old alert on
   `prefixd_reconciliation_repairs_total`. That release counts every leased
   rule sent again at startup as a repair, even when the speaker still holds
   it. It has no `prefixd_lease_readds_total` counter.

   Put back the saved 0.28.0 checkout, configuration and images. Step 2
   recorded the checkout's commit:

   ```bash
   ref=$(cat .prefixd/pre-0.29.1.checkout) && git checkout --detach "$ref" &&
     git log -1 --oneline
   ```

   Git refuses, and changes nothing, if the checkout would overwrite a local
   edit; keep your configuration as you did in step 2, then run it again.

   Before 0.28.0 starts, revoke again each token that `rollback-access.csv`
   lists as `revoke token`. 0.28.0's `prefixdctl tokens revoke` writes to the
   database directly and needs no running controller. Only when every revoke
   succeeds does the block stop the Compose ingress, so that only you can reach
   the API until step 9, and start the 0.28.0 controller and dashboard in the
   mode 0.28.0 ran before.

   Each listed token must print `Revoked:`. A token created after the backup is
   not in the restored database, so 0.28.0 reports it as not found; the block
   prints `Not in the restored database:` and the token needs nothing more. Any
   other failure, such as a database connection error, prints the token name
   and exit status, not the command's output, which can carry connection
   details. The block tries every token, then prints
   `Token revocation failed: do not start 0.28.0.` and starts nothing. It does
   the same if it cannot read `rollback-access.csv`. Fix the cause and run the
   block again; revoking a token that is already revoked changes nothing:

   ```bash
   export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.28.0
   export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.28.0
   revoke_failed=0
   if [ -r .prefixd/rollback-access.csv ] &&
     names=$(awk -F, '$1 == "revoke token" { print $2 }' .prefixd/rollback-access.csv); then
     while read -r name; do
       [ -n "$name" ] || continue
       out=$(docker compose --profile "$PREFIXD_PROFILE" run --rm -T --no-deps \
         --entrypoint prefixdctl "$PREFIXD_SERVICE" tokens revoke "$name" </dev/null 2>&1)
       rc=$?
       if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q "^Revoked token '"; then
         echo "Revoked: $name"
       elif [ "$rc" -ne 0 ] &&
         printf '%s\n' "$out" | grep -q '^error: not found: token ".*" not found$'; then
         echo "Not in the restored database: $name"
       else
         echo "Revoke failed: $name (exit status $rc)" >&2
         revoke_failed=1
       fi
     done <<< "$names"
   else
     echo "cannot read .prefixd/rollback-access.csv: stop the rollback" >&2
     revoke_failed=1
   fi
   if [ "$revoke_failed" -eq 0 ]; then
     docker compose stop nginx &&
       docker compose --profile "$PREFIXD_PROFILE" up -d --no-deps --no-build \
         "$PREFIXD_SERVICE" dashboard
   else
     echo "Token revocation failed: do not start 0.28.0." >&2
   fi
   ```

   On bare metal, run `prefixdctl tokens revoke` as the
   service user with the controller's `DATABASE_URL`, and keep the listener and
   any proxy closed to everyone but you, for example with a firewall rule.
   Follow the
   [database downgrade procedure](#database-schema-version-and-downgrade).
   Starting 0.28.0 in dry-run is not a workaround: a dry-run controller stops
   renewing the injection lease and can leave unleased routes orphaned on the
   speaker.

   On Compose, once the block has started 0.28.0, record its images in `.env`,
   as [step 3 of the upgrade](#3-check-after-the-upgrade) did for 0.29.1.
   Otherwise a plain `docker compose up -d` from another shell starts 0.29.1 or
   `:main`, and either one migrates the restored database again. The block above
   set both variables to 0.28.0; in a new shell, set them again first:

   ```bash
   ( : "${PREFIXD_IMAGE:?}" "${PREFIXD_DASHBOARD_IMAGE:?}" &&
     tmp=$(mktemp .prefixd/env.XXXXXX) && trap 'rm -f "$tmp"' EXIT &&
     awk '/^[ \t]*(export[ \t]+)?PREFIXD_(DASHBOARD_)?IMAGE[ \t]*[=:]/ { next } { print }' .env > "$tmp" &&
     printf '%s\n' "PREFIXD_IMAGE=$PREFIXD_IMAGE" "PREFIXD_DASHBOARD_IMAGE=$PREFIXD_DASHBOARD_IMAGE" >> "$tmp" &&
     mv -f "$tmp" .env ) &&
     env -u PREFIXD_IMAGE -u PREFIXD_DASHBOARD_IMAGE \
       docker compose --profile "$PREFIXD_PROFILE" config --images | grep /prefixd
   ```

   Every line must end in `:0.28.0`.

   0.28.0 withdraws the expired mitigations through its own TTL path and never
   announces them. Each reconciliation pass runs its expiry stage before its
   announcement and blackhole stages, and the first pass starts as soon as the
   controller holds the fence. The announcement and blackhole stages, including
   the startup re-add of leased rules, skip a mitigation whose expiry has
   passed or that has a pending withdrawal. Withdrawals that were pending at
   backup time come back with their original rule and operation ID; 0.28.0
   completes them too. Never delete their rows.
8. Before you resume inputs, check that every exported mitigation is expired
   or withdrawn. The block repeats the `rollback_ids` function from step 6,
   so it also runs in a new shell. The query must return no rows:

   ```bash
   rollback_ids() {
     if [ ! -r .prefixd/rollback-ids.txt ]; then
       echo "cannot read .prefixd/rollback-ids.txt: stop the rollback" >&2
       return 1
     fi
     printf '%s\n' 'CREATE TEMP TABLE rollback_ids (mitigation_id uuid PRIMARY KEY);' \
       'COPY rollback_ids FROM STDIN;'
     cat .prefixd/rollback-ids.txt || return 1
     printf '%s\n' '\.'
   }
   { rollback_ids; cat <<'SQL'
   SELECT m.mitigation_id, m.pop, m.status, w.operation_id AS pending_operation
   FROM rollback_ids r JOIN mitigations m USING (mitigation_id)
   LEFT JOIN withdrawal_requests w
     ON w.mitigation_id = m.mitigation_id AND w.completed_at IS NULL
   WHERE m.status NOT IN ('expired', 'withdrawn');
   SQL
   } | docker compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U prefixd -d prefixd
   ```

   Both speakers treat a delete of a rule that is already gone as done, so a
   rule that 0.29.1 already withdrew completes on the first pass. If a delete
   fails, for example because the speaker does not answer, 0.28.0 logs
   `withdrawal remains pending` with the `mitigation_id` and the error, and
   `prefixd_reconciliation_runs_total{status="error"}` increases. The query
   then shows that mitigation as `active` with a `pending_operation`. It is not
   announced, because its expiry has passed and its withdrawal is pending.
   0.28.0 retries the same operation every reconciliation interval. Fix that
   POP's speaker and wait until the query returns no rows. Never delete the
   withdrawal row.

   Then check that no exported rule is advertised. This block loads
   `rollback-export.csv` and lists each exported mitigation's match, action and
   route as `must be absent`, beside every mitigation in the same POP on the
   same victim that the restored database still has active, as `keep`. The
   export is the record of what 0.29.1 last held, so the listing reads the
   exported mitigations from it rather than from the restored rows. If the file
   is missing or unreadable, the query fails:

   ```bash
   rollback_export() {
     if [ ! -r .prefixd/rollback-export.csv ]; then
       echo "cannot read .prefixd/rollback-export.csv: stop the rollback" >&2
       return 1
     fi
     printf '%s\n' 'CREATE TEMP TABLE rollback_export (mitigation_id uuid, pop text,
       victim_ip text, status text, expires_at timestamptz, vector text,
       action_type text, match_json text, action_params_json text, operation_id uuid,
       terminal_status text, actor_type text, actor text, reason text,
       requested_at timestamptz, rule_json text);' \
       'COPY rollback_export FROM STDIN WITH (FORMAT csv, HEADER true);'
     cat .prefixd/rollback-export.csv || return 1
     printf '%s\n' '\.'
   }
   { rollback_export; cat <<'SQL'
   SELECT 'must be absent' AS rule, pop, mitigation_id, victim_ip, action_type,
          match_json, action_params_json
   FROM rollback_export
   UNION ALL
   SELECT 'keep', m.pop, m.mitigation_id, m.victim_ip, m.action_type,
          m.match_json, m.action_params_json
   FROM mitigations m
   WHERE m.status IN ('active', 'escalated')
     AND (m.pop, m.victim_ip) IN (SELECT pop, victim_ip FROM rollback_export)
     AND m.mitigation_id NOT IN (SELECT mitigation_id FROM rollback_export)
   ORDER BY pop, victim_ip, rule DESC, mitigation_id;
   SQL
   } | docker compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U prefixd -d prefixd
   ```

   `match_json` holds the FlowSpec match: the destination and any source
   prefix, protocol, ports and other components. `action_type` and the
   parameters in `action_params_json`, such as a rate, give the action. A
   `blackhole` row's frozen route is the `blackhole` object in
   `action_params_json`. Compare each POP's rows only with that POP's own
   speaker; when POPs share the database, the same rule can be `must be absent`
   in one POP and still active in another. Compare each peer's advertised
   routes with its POP's rows: no route may match a `must be absent` row, and
   each `keep` row's rule stays advertised. The commands use `198.51.100.1` for
   a peer and `203.0.113.10/32` for a blackhole victim's host route (`/128` for
   IPv6). Run them for each peer, and the blackhole command for each exported
   blackhole.
   With rustbgpd, `rbgp neighbor` lists the peers. With
   [VPN FlowSpec](vpn-flowspec.md) scopes, also list the two `l3vpn` families
   for each peer that carries them:

   ```bash
   rbgp() { docker compose exec -T rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock "$@"; }
   rbgp neighbor
   rbgp flowspec advertised 198.51.100.1 -a ipv4_flowspec
   rbgp flowspec advertised 198.51.100.1 -a ipv6_flowspec
   rbgp flowspec advertised 198.51.100.1 -a l3vpn_ipv4_flowspec
   rbgp flowspec advertised 198.51.100.1 -a l3vpn_ipv6_flowspec
   rbgp rib --prefix 203.0.113.10/32 advertised 198.51.100.1
   ```

   With GoBGP, check its local RIB and each established peer's
   Adj-RIB-Out. prefixd refuses VPN scopes on GoBGP, so the global families
   are the only ones to check:

   ```bash
   docker compose exec -T gobgp gobgp global rib -a ipv4-flowspec
   docker compose exec -T gobgp gobgp global rib -a ipv6-flowspec
   docker compose exec -T gobgp gobgp neighbor 198.51.100.1 adj-out -a ipv4-flowspec
   docker compose exec -T gobgp gobgp neighbor 198.51.100.1 adj-out -a ipv6-flowspec
   ```

   GoBGP prints `Network not in table` for a family with no rules; that is not
   an error.

   A restore does not undo speaker mutations, so also check that each POP's
   speaker holds every rule the restored database still has active for that
   POP.
9. Repeat the account changes from `rollback-access.csv` before anyone else
   can reach the API: before you resume inputs and before you start the
   Compose ingress again. Deleting an account or resetting a password needs a
   signed-in Admin session, so open a temporary ingress that listens only on
   the controller host's loopback address. Step 7 stopped the Compose
   ingress, so host port 80 is normally free. If that port or the container
   name is taken, set `ingress_port` or `ingress_name` before you run the
   block, and keep the `127.0.0.1` address:

   ```bash
   ingress_name=${ingress_name:-prefixd-rollback-ingress} ingress_port=${ingress_port:-80}
   docker compose run -d --rm --no-deps --name "$ingress_name" \
     -p "127.0.0.1:$ingress_port:80" nginx
   ```

   From the controller host, or through an SSH tunnel to that address, sign in
   at `http://localhost`, adding `:$ingress_port` if you changed it, as a
   local Admin. In **Settings → Access**, delete each account listed as
   `delete account`, and set a new password for each one listed as
   `reset password` and give it to the account's owner.
   Both end the account's restored sessions. Accounts created after the backup
   are gone; create again any that are still needed. Then close the temporary
   ingress, start the Compose ingress again and resume inputs. In a new
   shell, set `ingress_name` again first if you chose your own:

   ```bash
   ingress_name=${ingress_name:-prefixd-rollback-ingress}
   docker stop "$ingress_name"
   docker compose up -d --no-deps nginx
   ```

   If the file lists no account changes, skip the temporary ingress.

### v0.27.0 → 0.28.0

This is the procedure for the 0.28.0 release. Use its published release images
when upgrading an existing deployment. Its Compose commands replace the general
Compose sequence for this version. On bare metal, apply the preparation and ordering
requirements below to the [bare-metal commands](#bare-metal-upgrade); run the
token commands locally with the controller's `DATABASE_URL` after startup.

The release applies migrations 021 through 026 and replaces the shared bearer
token with source-bound API tokens. **Schedule one maintenance window for every
controller sharing a database. Stop all old controllers before starting any new
one.** A standby also runs migrations. Rollback requires the pre-upgrade database
backup and old configuration; do not start 0.27.0 against the migrated database.
It has no schema-version refusal and would accept the old shared token again.

Keep the POP, operation mode, speaker backend and speaker endpoint unchanged.
Keep the speaker running. rustbgpd 0.83.0 remains the minimum; this controller
upgrade does not require a speaker restart. With leased FlowSpec, budget from
the last old renewal through the first confirmed lease extension by the new
controller. Include shutdown, configuration installation and migrations. Only
about 40 seconds of the default 60-second lease may remain at shutdown. Measure
on a restored copy of your database, use the optional index preparation below,
and plan for route withdrawal and re-addition if the interval exceeds the
remaining lease. GoBGP rules are unleased and can outlive their application TTL
while prefixd is down.

The credential commands below assume `http.auth.mode: credentials`, including
the required move from `bearer`. Existing `none` and `mtls` deployments can keep
their authentication mode and skip token creation and token-scope verification.
Those modes do not authenticate API tokens or provide per-detector source
binding; their callers retain Admin authority. Use the local database CLI for
identity management there. A token file alone does not change that trust model.

The Compose commands use the existing project and its named volumes. Choose
the profile you already run; for GoBGP, set `PREFIXD_PROFILE=gobgp`,
`PREFIXD_SERVICE=prefixd-gobgp` and
`PREFIXD_MAIN_CONFIG=configs/prefixd-gobgp.yaml` instead:

```bash
export PREFIXD_PROFILE=rustbgpd
export PREFIXD_SERVICE=prefixd-rustbgpd
export PREFIXD_MAIN_CONFIG=configs/prefixd.yaml
mkdir -p .prefixd/upgrade-config .prefixd/upgrade-tokens
chmod 700 .prefixd .prefixd/upgrade-config .prefixd/upgrade-tokens
```

Only you can open `.prefixd` and the two directories in it. The commands that
write the backups and token files set `umask 077` in a subshell for themselves
alone. Do not set it in your shell: installing the release's files in step 2
would then write files that only you can read, and containers that run as
another user, such as the controller and Prometheus, could not read them.

#### 1. Prepare while 0.27.0 is running

Save your current Compose files, environment, image references and configuration
in private storage. Keep `.prefixd/` out of version control; the new release's
`.gitignore` excludes it.
Before copying configuration, freeze dashboard/API configuration edits and
all other configuration writes (CLI, automation and direct file edits) until
step 6 completes. Include inventory, playbooks, correlation and alerting:
0.27.0 persists these edits to disk, and step 4 installs the staged copies.
If any configuration changes after staging, retain the old staged directory
separately and create a fresh empty private `.prefixd/upgrade-config` directory.
Repeat the copy, migration edits and validation before stopping controllers;
a fresh directory also omits files deleted from the live configuration. Do not
overwrite newer live edits with an older staged copy. The database backup does not preserve these files.

Copy the controller's actual configuration, including persisted inventory and
playbooks, rather than assuming the checkout matches the named volume:

```bash
docker compose cp "$PREFIXD_SERVICE:/etc/prefixd/." .prefixd/upgrade-config/
(umask 077; docker compose exec -T postgres pg_dump -U prefixd prefixd > .prefixd/prefixd-pre-0.28.0.sql)
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U prefixd -d prefixd <<'SQL'
SELECT username FROM operators
WHERE username !~ '^[A-Za-z0-9_-]{1,64}$'
   OR lower(username) IN ('prefixdctl', 'anonymous', 'mtls-client');
SELECT username, role FROM operators
WHERE role NOT IN ('admin', 'operator', 'viewer');
SELECT pg_size_pretty(pg_relation_size('events')) AS events_size,
       count(*) AS event_count FROM events;
SQL
```

Correct every returned username or role before the window, using the
[username](#operator-usernames) and [role](#operator-roles) instructions.
Rehearse the migration with the same PostgreSQL version and a restored copy of
the deployment database. Include the controller restart and first confirmed
lease extension in the timing. For a large event history, run the
[concurrent event-index preparation](#event-index-build-time) now and verify
that the index is valid; it can run while 0.27.0 serves traffic.

Inventory clients of the shared token: FastNetMon scripts and hostgroup shims,
Alertmanager receivers, webhook adapters, Grafana contact points and automation.
For `credentials` mode, choose a unique token name, source and POP for each
detector, and an operator or admin scope for other automation. Ingest tokens
have no read access. Rewrite
custom detector scripts that query mitigations and call `/withdraw` to post
`action: unban` with their source and victim instead. Native Alertmanager resolves
also identify the firing episode, as described below.

If earlier releases ran with debug logging, restrict access to the retained logs
and reset affected operators' passwords through an Admin session. Those logs
can contain password hashes; upgrading does not remove old copies. See
[earlier debug logs](#password-hashes-in-earlier-debug-logs).

Stage the new FastNetMon script and `/etc/default/prefixd` changes on each detector
host without replacing the running integration yet. Install `bash`, `curl` and
`jq` on the host before the window; the new script refuses to send if curl or jq
is missing. Set `PREFIXD_API` to the controller ingress. In `credentials` mode,
set `PREFIXD_AUTH_MODE=credentials` and `PREFIXD_TOKEN_FILE` to a private file
readable by the FastNetMon user; unset `PREFIXD_TOKEN` to keep one token source.
For a controller retaining `none`, put this in the staged `/etc/default/prefixd`
and remove token settings from the detector service environment:

```bash
PREFIXD_AUTH_MODE=none
unset PREFIXD_TOKEN PREFIXD_TOKEN_FILE
```

FastNetMon over native mTLS was **not qualified in this release**. The bundled
script has no client-certificate options; neither a bearer token nor
`PREFIXD_AUTH_MODE=none` supplies mTLS authentication. A deployment retaining
mTLS needs its own certificate-authenticated detector integration and health
checks qualified before cutover; the commands below do not qualify that path.

Remove `PREFIXD_OPERATOR`,
`UNBAN_QUERY_*` and `WITHDRAW_*`;
rename `BAN_POST_ATTEMPTS` and `BAN_POST_DELAY_SECONDS` to
`EVENT_POST_ATTEMPTS` and `EVENT_POST_DELAY_SECONDS`. Keep the connect and total
timeouts nonzero. See [FastNetMon installation](detectors/fastnetmon.md#installation).
**In `credentials` mode, do not mint tokens yet:** the old schema has no
`api_tokens` table.

#### 2. Stage and validate the new configuration

Before installing the new Compose file, set `POSTGRES_PASSWORD` in the existing
project's private `.env` to the password the database already uses. Preserve an
existing value; a new random password does not change the database password.
Do not run `scripts/compose-bootstrap.sh env` against this stack. Follow
[Compose database password](#compose-database-password), including the shell
environment check, then install the release's Compose files without changing
the project name or losing local overrides. Select and pull the release images
while the old controller keeps running:

```bash
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.28.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.28.0
docker compose --profile "$PREFIXD_PROFILE" config --quiet
docker compose --profile "$PREFIXD_PROFILE" pull "$PREFIXD_SERVICE" dashboard init
```

Edit the copies under `.prefixd/upgrade-config` and stage the matching service environment:

- Replace `http.auth.mode: bearer` with `credentials`, delete
  `http.auth.bearer_token_env` and remove `PREFIXD_API_TOKEN` from the controller
  environment. Keep an existing `credentials`, `mtls` or `none` mode unless you
  intend to change it. The speaker's `bgp.rustbgpd.bearer_token_env` is unrelated.
- Remove the `dashboard` source and its detector allowlist entries. Mitigate now
  opens the manual rule form and records the signed-in operator as its actor.
- For authenticated deployments, replace webhook `auth.type: none` with
  `bearer` or `hmac`. An HMAC adapter on a detector allowlist, or one mapping
  `fields.action`, must map `fields.source_id`. Rename its secret variable into
  `PREFIXD_WEBHOOK_` in both configuration and environment and use at least
  32 bytes. Check [adapter and allowlist names](#source-bound-ingest-tokens).
- Configure each generic webhook's `fields.source_id` to supply a stable event
  ID across resends, and have its sender retry `503` responses. Without an ID,
  a ban is a new request on every resend. See
  [detector retry behavior](#interrupted-detector-bans).
- Replace IPv4-mapped entries in inventory and configured safelists with IPv4
  forms. Review persisted mapped safelist entries and live mitigations using
  [canonical victims](#canonical-victims). Manual APIs now refuse mapped input.
- Remove unknown keys reported by the new check. Delete unused later playbook
  steps; only the first step runs. Existing named volumes keep old playbooks.
- Review [portless detector matches](#detector-events-without-destination-ports).
  Host UDP/TCP police rules with no observed ports cover that protocol at the
  victim, including legitimate traffic. Review rates or require observed ports.
  Prefix TCP police still requires ports; portless UDP/TCP detector discard is
  refused. Existing stored rules keep their matches until withdrawal or expiry.
- Stop forwarding an identity proxy's injected Bearer header. It would replace
  the dashboard session. Ensure proxies preserve a client's single prefixd
  Authorization header; see [identity proxies](#bearer-headers-from-identity-proxies).
- Update alert consumers and audit filters for canonical victims,
  `token:<name>`/`webhook:<adapter>` actors with `details.source`, and
  `no_active_mitigation`. Review the [Upgrade notes](../../CHANGELOG.md#0280---2026-11-16)
  for test-alert IDs and event types, dry-run titles, Opsgenie closures and
  outage lease-state monitoring. Identity-management automation needs the local
  database CLI or an Admin session; API tokens cannot manage identities.
- Stage the updated `grafana/prometheus-alerts.yml` and route
  `PrefixdLeasedMitigationsAtRisk` to the on-call operator. Keep the scrape job
  named `prefixd`, a stable target `instance`, and 15-second scrape and
  evaluation intervals. Reload these rules after the controller upgrade; see
  [leased mitigation outage alert](#leased-mitigation-outage-alert).
- Update detailed-health consumers for `degraded` lease warnings, with
  `standby` retaining precedence. `speaker.lease.remaining_seconds` is an
  approximate countdown, and `last_renewal_at` includes failed attempts; it is
  not a fresh lease deadline. See
  [controller health](#controller-health-and-lease-warnings).

Run the new image's check against the staged directory, with the same environment
overrides as the controller. Run it as the private staging directory's owner.
The file mounts also replace the profile's main-file overlay and the optional
host-managed inventory overlay. This command starts no dependencies and contacts
neither PostgreSQL nor the speaker:

```bash
docker compose --profile "$PREFIXD_PROFILE" run --rm --no-deps \
  --user "$(id -u):$(id -g)" \
  --volume "$PWD/.prefixd/upgrade-config:/etc/prefixd:ro" \
  --volume "$PWD/.prefixd/upgrade-config/prefixd.yaml:/etc/prefixd/prefixd.yaml:ro" \
  --volume "$PWD/.prefixd/upgrade-config/inventory.yaml:/etc/prefixd/inventory.yaml:ro" \
  --entrypoint prefixd "$PREFIXD_SERVICE" --check --config /etc/prefixd
```

Resolve errors before stopping the old controller. The check cannot establish
database, listener, speaker or lease readiness. On bare metal, run the new binary
as the service user with the service's environment and
`--check --config /path/to/.prefixd/upgrade-config`.

#### 3. Pause input and stop all old controllers

Pause detector delivery and record the cutover time. Drain or let expire the
old Alertmanager mitigations while 0.27.0 still runs: the new
[firing identity](#alertmanager-firing-identity) combines the fingerprint and
`startsAt`, so it cannot pair a new resolve with a historical fingerprint-only
ban. Custom Alertmanager senders must supply both fields for firing and resolved
notifications, preserving `startsAt` across that episode.

Inspect active mitigations and pending withdrawals, then stop **every old
controller on this database**, including standbys on other hosts. Pausing
detectors alone does not stop reconciliation or operator writes. On Compose,
stop the existing 0.27.0 container on each host:

```bash
docker compose stop "$PREFIXD_SERVICE"
```

Only after all controller writers have stopped, take the final backup. Keep it
with the saved configuration and image references. Do not install new controller
configuration or recreate the stopped containers until the backup succeeds:

```bash
if (umask 077; docker compose exec -T postgres pg_dump -U prefixd prefixd \
  > .prefixd/prefixd-pre-0.28.0.sql.tmp) &&
  mv .prefixd/prefixd-pre-0.28.0.sql.tmp .prefixd/prefixd-pre-0.28.0.sql; then
  echo "Final backup complete; continue with step 4."
else
  docker compose start "$PREFIXD_SERVICE"
  echo "Backup failed: restart every remaining 0.27.0 controller and stop the upgrade." >&2
  exit 1
fi
```

If the dump or its final rename fails, restart the unchanged 0.27.0 containers
on **all** hosts, verify lease renewal, and stop the upgrade. The earlier online
backup is not a substitute for this final snapshot: it can omit withdrawals
committed before the writers stopped. Leave PostgreSQL and the speaker running;
do not use `docker compose down`. On bare metal, stop every controller service
before the dump and restart the old services if it fails.

Count the entire stopped-writer interval against the remaining lease: controller
shutdown, final dump, installation, migrations, startup and the first confirmed
lease extension. The [2026-11-16 million-event rehearsal](https://github.com/lance0/prefixd/pull/504)
measured 33.193 seconds from stop to confirmed extension in the default case,
with only 11.673 seconds left before the original lease deadline. That run did
**not** include a final `pg_dump`; its passing result does not prove this full
window fits. Measure the dump on the deployment's database copy and include its
duration in the full rehearsal. Do not assume a fresh 60-second lease at stop.
If the total cannot fit the observed remaining lease, plan for route lapse
instead of claiming uninterrupted mitigation.

#### 4. Install configuration and start the new controllers

For the standard named-volume Compose layout, copy the staged mutable files into
the existing volume and replace the selected main-file overlay. If you manage
inventory through a host bind mount, install that file at its host path instead.

```bash
docker compose --profile "$PREFIXD_PROFILE" run --rm --no-deps \
  --volume "$PWD/.prefixd/upgrade-config:/import:ro" --entrypoint sh init -ec '
  for name in inventory.yaml playbooks.yaml correlation.yaml alerting.yaml; do
    if [ -f "/import/$name" ]; then
      install -m 0600 -o 999 -g 999 "/import/$name" "/etc/prefixd/$name"
    fi
  done'
sudo install -m 0600 -o 999 -g 999 .prefixd/upgrade-config/prefixd.yaml "$PREFIXD_MAIN_CONFIG"
docker compose --profile "$PREFIXD_PROFILE" up -d --no-deps --no-build \
  "$PREFIXD_SERVICE" dashboard
docker compose logs --tail 100 "$PREFIXD_SERVICE"
docker compose exec -T "$PREFIXD_SERVICE" prefixdctl migrations
```

Start the other upgraded controllers on the same database after the first has
completed migration. Confirm migrations 021–026 and successful ownership, fence
and lease startup. A refused migration leaves its transaction unapplied; diagnose
the error while accounting for the remaining lease. Preserve the failed run.
Do not delete migration records or start an old controller to bypass it.

Migration 026 records the original POP for new ban admissions. Retry an
interrupted ban on that POP; a different POP returns `409` without a recorded
outcome. Separate intended POP admissions need separate event IDs. Historical
incomplete bans have no recorded admission POP and remain ineligible for
automatic retry. Inspect the event, mitigations and audit before authorizing
a fresh admission with a new ID. See
[interrupted detector bans](#interrupted-detector-bans).
Migrations preserve pending withdrawal intent and audit history; migration 023
changes live victim spelling without changing the stored rule.
If a historical unban replay returns `409` because its saved withdrawal intent
is missing, inspect the current mitigation before using a confirmed operator
withdrawal. The old resolve may no longer describe that rule. See
[historical unban replay](#alertmanager-firing-identity).

#### 5. Create and install credentials, then resume detectors

The account/token setup and token-file commands in this step apply only to
`credentials` mode. For `none`, install the staged script and defaults from
step 1 with `PREFIXD_AUTH_MODE=none` and both token variables unset, then resume
delivery without creating or transferring tokens. For mTLS, use the separately
qualified certificate-authenticated integration described in step 1.

If no Admin account exists, create it with the local database CLI. Enter the
password twice at the hidden prompts. A mismatch asks again; cancellation
creates no account:

```bash
docker compose exec "$PREFIXD_SERVICE" prefixdctl operators create --username admin --role admin
```

Now mint one token per client. Replace the example name and `iad1` with the
planned name and configured POP. Capture the one-time secret into a private file:

```bash
(set -C; umask 077; docker compose exec -T "$PREFIXD_SERVICE" prefixdctl tokens create \
  --name fnm-pop1 --scope ingest --source fastnetmon --pop iad1 \
  > .prefixd/upgrade-tokens/fnm-pop1.token) || exit 1
docker compose exec -T "$PREFIXD_SERVICE" prefixdctl tokens verify \
  < .prefixd/upgrade-tokens/fnm-pop1.token || exit 1
(set -C; umask 077; docker compose exec -T "$PREFIXD_SERVICE" prefixdctl tokens create \
  --name ops-cutover --scope operator --pop iad1 \
  > .prefixd/upgrade-tokens/ops-cutover.token) || exit 1
docker compose exec -T "$PREFIXD_SERVICE" prefixdctl tokens verify \
  < .prefixd/upgrade-tokens/ops-cutover.token || exit 1
```

The subshells refuse to overwrite existing files. On a rerun, verify each
existing token file with `prefixdctl tokens verify`. Confirm the printed name,
scope, source and POP match the planned client before skipping its creation
command; a successful verification alone only establishes that the token is
active. Do not delete a saved secret merely to rerun the block. Stop on any creation or
verification failure. If creation committed but its secret was lost or the file
is empty, revoke that token and create a replacement under a new name.

A hostgroup shim needs a separate ingest token bound to `fastnetmon-hostgroup`;
use that source in `guardrails.detector_prefix_sources`. Alertmanager needs
`alertmanager`, and a bearer webhook adapter needs its adapter name. A harness
needs separate ingest and operator tokens; `scripts/chaos-test.sh` uses source
`chaos-test`. Operator sessions and operator tokens get `403` on ingest routes.
An Admin can ingest any source, but detector hosts should use their scoped token.

Transfer each secret securely to its detector, then install it as the detector
user. On a FastNetMon host, after transferring `fnm-pop1.token` and staging the
new script from this release:

```bash
sudo install -d -m 0755 /etc/prefixd
sudo install -m 0400 -o fastnetmon fnm-pop1.token /etc/prefixd/fastnetmon.token &&
  rm fnm-pop1.token
sudo install -m 0755 scripts/prefixd-fastnetmon.sh /usr/local/bin/prefixd-fastnetmon.sh
```

Activate the staged `/etc/default/prefixd` and notify-script setting, and resume
delivery. Until this step, old credentials get `401`; arrange for attacks that
started during the gap to be sent again. The new script posts unbans by victim
and uses one event ID across retries. After a connection error or `503`, a
retried ban's `409` counts as `INTENT_RECORDED` only if curl completes and the
JSON identifies that event with an admitted outcome and complete mitigation
UUIDs. This confirms historical local intent; check the current mitigation and
speaker state. Ingest credentials cannot read mitigations.
Use `PREFIXD_TOKEN_FILE` or `--token-file` for the CLI, with no session cookie or
second token source. Identity changes and notification preferences require a
signed-in session.

#### 6. Verify before ending the window

For `credentials` or `none`, check readiness at the configured ingress (the
local Compose ingress is shown):

```bash
curl --fail http://localhost/v1/ready
```

For `credentials` only, check the operator token and token last-use times:

```bash
docker compose exec -T "$PREFIXD_SERVICE" prefixdctl --token-file /dev/stdin status \
  < .prefixd/upgrade-tokens/ops-cutover.token
docker compose exec -T "$PREFIXD_SERVICE" prefixdctl tokens list
```

For `none`, omit the token file and clear token variables in the CLI process:

```bash
docker compose exec -T "$PREFIXD_SERVICE" env -u PREFIXD_TOKEN -u PREFIXD_TOKEN_FILE \
  prefixdctl status
```

For mTLS, use the deployment's separately qualified certificate-authenticated
health check; the token-file example does not authenticate a native mTLS client.
FastNetMon over mTLS was not qualified in this release.

Check the expected running mode, active fence, speaker target and lease state.
In `credentials` mode, a token request needs a current database read; `503` on
detailed health during a database outage means the credential store is
unavailable, even with a session cookie. Public liveness cannot establish
database or routing health.

In `credentials` mode, sign in to the dashboard, inspect **Settings → Access → API
tokens**, and confirm **Mitigate now** opens the manual rule form with the
operator as actor. Exercise a controlled detector ban and unban for each
integration; in `credentials` mode, also confirm its scoped token cannot read
or act as another source. Alertmanager should resolve and fire again as a new
episode.

Validate the current Prometheus rules in a fresh container, then recreate
Prometheus and check that the leased-risk alert is loaded. Compose bind-mounts
the individual files: after a checkout or atomic replacement, a running
container can still read the old file even after a reload. Recreating it
remounts the current files and preserves the named data volume:

```bash
docker compose run --rm --no-deps --entrypoint promtool prometheus \
  check rules /etc/prometheus/prometheus-alerts.yml &&
  docker compose up -d --no-deps --force-recreate prometheus
docker compose logs --tail 50 prometheus
```

The alert reports renewal risk, with a one-hour outage lookback; its notification
is not guaranteed before lease expiry. Confirm the matching dashboard reports
standby, dry-run and lease warnings, and does not keep an old countdown after a
failed health read.

Compare retained mitigation IDs, rule matches/actions, pending withdrawals and
audit history with the pre-upgrade inventory. Observe the speaker RIB through
restart and the first reconciliation. Startup re-adds every leased rule and,
through 0.29.0, logs and counts each one the same way even if the speaker had
lost or changed it. A comparison after the restart shows only what differs now;
to find a lapsed lease, see
[lease re-adds and repairs](#lease-re-adds-and-repairs). Local speaker acceptance
does not prove router enforcement. Record whether any route lapsed during the
window.

Review rules created before cutover that custom integrations can no longer
unban, and withdraw them with a reason or let them expire. Keep the old backup
and configuration private, remove temporary token copies after installation,
and revoke any temporary cutover token when verification is complete.

### v0.26.0 → 0.27.0

0.27.0 tightens configuration loading, withdrawals and alerting, and requires
rustbgpd v0.83.0. It applies migration 020, which adds outcome columns to
`events`; events stored before it report `not_recorded`. No adoption step
runs. The shipped `configs/prefixd.yaml`, which the rustbgpd profile
bind-mounts from the checkout, now turns on
[leased FlowSpec](../reference/configuration.md#leased-flowspec).

Upgrade the speaker first while the 0.26.0 controller keeps running, then
replace the controller and dashboard. The commands below are the whole
sequence for this upgrade: they replace the general
[Docker Compose Upgrade](#docker-compose-upgrade) commands and the Compose
block in [rustbgpd v0.83](#rustbgpd-v083), whose checks they include.

#### Before you start

Startup refuses several configurations that 0.26.0 accepted. The controller
checks its configuration files before it connects to PostgreSQL or the speaker,
so a refused 0.27.0 controller applies no migration and changes no rule. By
then the 0.26.0 controller has stopped, though, and TTL expiry waits until the
new one starts, so make these checks while 0.26.0 still runs:

- Back up PostgreSQL and keep the 0.26.0 images, configuration and
  `prefixdctl`.
- Remove `${...}` placeholders from the uncommented values of `prefixd.yaml`
  and `alerting.yaml`; see
  [configuration placeholders](#configuration-placeholders).
- Check every alerting destination. Each Slack, Discord or Teams
  `webhook_url`, PagerDuty `events_url` and generic `url`, including one that
  a `*_env` variable supplies, must use `https://` and a public host, not
  `localhost` or a literal private, loopback or link-local address. 0.26.0
  started with such a destination; 0.27.0 refuses it at startup and reload,
  naming the file and key but not the URL. Read `alerting.yaml` in the volume,
  or without it the `alerting` section of `configs/prefixd.yaml`:

  ```bash
  docker compose exec prefixd-rustbgpd cat /etc/prefixd/alerting.yaml
  ```

  Publish an internal receiver under a public https name, or remove the
  destination; see
  [alert destination URLs](../reference/configuration.md#alert-destination-urls).
- Clean `/etc/prefixd/playbooks.yaml` of unknown keys; see
  [unknown playbook keys](#unknown-playbook-keys).
- Split scoped scrubber profiles that mix address families, draining their
  diversions with 0.26.0 first; see
  [scoped scrubber profiles use one family](#scoped-scrubber-profiles-use-one-family).
- Update every script, detector integration or client that calls a withdraw
  endpoint to send a nonblank reason; see
  [withdrawal reasons are required](#withdrawal-reasons-are-required).
  Detector unban events and the bundled FastNetMon script are unaffected.
- Re-evaluate a low `http.rate_limit` cap; see
  [per-class rate limits](#per-class-rate-limits).
- If your `configs/rustbgpd.toml` sets the gRPC listener `access_mode`, remove
  it as described in [rustbgpd v0.83](#rustbgpd-v083).
- If browsers reach the dashboard over plain HTTP, keep
  `http.secure_cookies: false`, which the shipped Compose configurations set;
  see [secure session cookies](#secure-session-cookies).
- Decide on leased FlowSpec. With the checkout's
  `bgp.rustbgpd.leased_flowspec: true`, rules that 0.27.0 adds are leased: a
  controller outage longer than the remaining lease, as little as 40 of the
  default 60 seconds, withdraws those active mitigations from rustbgpd by
  design while the database still holds them, and the restarted controller
  re-adds them. Rules that 0.26.0 added stay unleased until they are withdrawn
  or expire. To keep every rule announced through a controller outage, set
  `leased_flowspec: false` in `configs/prefixd.yaml` after step 2 and before
  step 5. Once a leased rule exists, startup refuses `false` until the leased
  rules are drained; see
  [leased FlowSpec](../reference/configuration.md#leased-flowspec) for the
  procedure. The GoBGP profile is unleased.

#### Compose

Run these in the deployment's checkout:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; it pins rustbgpd 0.83.0 and sets leased_flowspec: true
git fetch --tags && git checkout v0.27.0

# 3. Upgrade and recreate only the speaker; the 0.26.0 controller keeps running
docker compose --profile rustbgpd pull rustbgpd
docker compose --profile rustbgpd up -d --no-deps --no-build rustbgpd
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock health
```

`Version:` must read 0.83.0. The new speaker process starts with no FlowSpec
rules, so rustbgpd announces none of prefixd's rules until the 0.26.0
controller's next reconciliation, up to
`timers.reconciliation_interval_seconds` (30 by default) later. Before step 4,
wait for a `repairing local announcement` line for each active rule and check
that the speaker lists them:

```bash
docker compose logs --since 5m prefixd-rustbgpd | grep 'repairing local announcement'
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock flowspec -a ipv4_flowspec
```

```bash
# 4. Pin and pull the 0.27.0 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.27.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.27.0
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 5. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard

# 6. Bring the rest of the stack in line with the checkout
docker compose --profile rustbgpd up -d --no-build
```

The 0.26.0 controller container was created without a stop grace period, so
step 5 stops it after Docker's default 10 seconds, before its 30-second
shutdown drain ends. That is harmless here: shutdown withdraws nothing, and
the rules 0.26.0 added are unleased, so rustbgpd keeps announcing them while
the controller is replaced. The new container gets the checkout's
`stop_grace_period: 35s`, so later restarts let the drain finish. If you had
already set `leased_flowspec: true` under 0.26.0, the new controller must start
within the remaining lease; see [controller restart](#controller-restart).

Step 6 reruns the one-shot `init`, which only seeds missing configuration
files, and reports every other service as running; it recreates nothing that
step 3 or 5 started.

Keep both variables set for later Compose commands, or put them in `.env`;
without them Compose falls back to the moving `main` tags. For a source build,
replace step 4 with the local image overrides in
[Docker Compose Upgrade](#docker-compose-upgrade); `pull prefixd-rustbgpd` fails
for a local tag. For GoBGP, skip step 3 and use profile `gobgp` and service
`prefixd-gobgp`.

#### Bare metal

Upgrade rustbgpd to 0.83.0 first: run `rustbgpd --check` on its config, restart
it, and wait for the running 0.26.0 controller to repair its rules as above.
Then:

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.27.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

`leased_flowspec` defaults to `false`, so `/etc/prefixd/prefixd.yaml` stays
unleased unless you set it. The release ships a systemd unit for prefixd with
rustbgpd; to adopt it, see [Systemd Service](deployment.md#systemd-service).

#### Check the 0.27.0 upgrade

- `prefixdctl migrations` lists rows 1 through 20, with `020 event_outcomes`
  new. No adoption or `tag_origin_mode` entry appears in the log or audit.
- Authenticated `GET /v1/health/detail` is healthy and reports version 0.27.0
  and rustbgpd 0.83.0; with the shipped placeholder neighbor and no
  established session it reports `degraded` with `no_established_peer`. The
  first reconciliation succeeds without repairs, and the same mitigation IDs
  stay active or withdrawn. The speaker's local FlowSpec rules are unchanged,
  and the rules 0.26.0 added stay unleased.
- With `leased_flowspec: true`, a new mitigation is added under the
  controller's injection owner. `prefixdctl speaker list-routes`, which needs
  an administrator session, shows that owner in its `OWNER` column, and `-`
  for the unleased rules 0.26.0 added. Authenticated health reports the lease
  `state` as `live` once the first leased rule exists.
- Events stored before the upgrade report `not_recorded`, and a withdrawal
  with a blank reason returns `400`.

#### Downgrading to 0.26.0

Keep rustbgpd at 0.83.0, which 0.26.0 runs against during this upgrade, and
keep `leased_flowspec` as it is: 0.26.0 reads the same setting, adopts the
live injection lease and renews the leased rules. Migration 020 only adds columns, which 0.26.0 ignores; events it
stores report `not_recorded` after the next upgrade. Before switching, restore
literal alert secrets and `storage.connection_string` if you moved them to
`*_env` keys or `DATABASE_URL`; see
[configuration placeholders](#configuration-placeholders). Then follow
[rollback](#rollback).

### v0.25.0 → 0.26.0

0.26.0 adds an opt-in TCP flags match for manual FlowSpec rules and an optional
symmetric `return_leg` for scrubber profiles. It applies no migration:
migration 019 remains the latest. A valid 0.25.0 `prefixd.yaml` loads as it
is, the rustbgpd minimum stays v0.81.0, and Compose still pins v0.82.0, so the
speaker is not restarted. Rows, rules and profiles that use neither feature
keep their stored JSON, wire bytes and rule identities.

#### Before you start

- Back up PostgreSQL and keep the 0.25.0 images or binaries and configuration.
- Check `guardrails.allow_tcp_flags_match`. 0.25.0 parsed it and ignored it;
  0.26.0 admits TCP flags matches when it is `true`. Keep it `false` until
  the receiving routers are qualified; see
  [TCP flags matches and downgrade](#tcp-flags-matches-and-downgrade).
- Add `return_leg` to a scrubber profile only in a separate restart after the
  upgrade, with a new profile `revision`. Such a profile needs `max_active` of
  at least 2, and each pair counts as two rules against its profile and the
  customer, POP and global caps. See
  [scrubber diversion](scrubber-diversion.md).

#### Compose

Run these in the deployment's checkout. rustbgpd stays on its current image:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; rustbgpd stays pinned at 0.82.0
git fetch --tags && git checkout v0.26.0

# 3. Pin and pull the 0.26.0 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.26.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.26.0
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 4. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard
```

Keep both variables set for later Compose commands, or put them in `.env`.
For GoBGP, use profile `gobgp` and service `prefixd-gobgp`.

#### Bare metal

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.26.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

#### Check the 0.26.0 upgrade

- `prefixdctl migrations` lists rows 1 through 19 unchanged; no migration 020 is
  applied.
- Authenticated `GET /v1/health/detail` is healthy and reports version 0.26.0,
  the first reconciliation succeeds without repairs, and the same mitigation
  IDs stay active or withdrawn. The speaker's local FlowSpec rules are
  unchanged.
- With scrubbers disabled, `GET /v1/scrubbers` still reports
  `"enabled": false`. With scrubbers enabled, profiles start unarmed as after
  every restart; re-arm each one after fresh readiness.

#### Downgrading to 0.25.0

0.25.0 cannot load TCP flags rows or diversions that involve a return leg.
Drain both with 0.26.0 running, then follow [rollback](#rollback):

- Withdraw every live TCP flags rule and drain its withdrawals; see
  [TCP flags matches and downgrade](#tcp-flags-matches-and-downgrade).
- Withdraw every outstanding diversion on a profile with `return_leg`,
  including inbound-only UDP rows, then remove `return_leg`. A 0.25.0
  controller refuses to start while any such row is outstanding, which also
  stops ordinary TTL expiry; the only recovery is to roll forward and drain.
  See [downgrading with scrubber return legs](#downgrading-with-scrubber-return-legs).

An older `prefixdctl` cannot parse `speaker list-routes` once any route has
TCP flags, and its `mitigations list` and `get` show such rules without their
flags. Use a 0.26.0 `prefixdctl` until no TCP flags rule remains. Older
`prefixdctl` diversion and scrubber commands print the controller's JSON as
received, so they show return-leg fields without interpreting them.

### v0.24.0 → 0.25.0

0.25.0 adds opt-in VPNv4/VPNv6 FlowSpec scopes, manual DSCP marking,
source-only whole-VRF rules and guarded redirect-to-VRF. It applies no migration:
migration 019 remains the latest. Global behavior is unchanged and a valid
0.24.0 `prefixd.yaml` loads as it is, except that unknown keys under `bgp` now
fail startup instead of being ignored. The global speaker floor stays rustbgpd
v0.81.0; Compose pins v0.82.0 for the VPN paths.

#### Before you start

- Back up PostgreSQL and keep the 0.24.0 images, `prefixd.yaml`,
  `correlation.yaml`, `playbooks.yaml` and the old FastNetMon script.
- `configs/prefixd.yaml` is a read-only bind mount, so the checkout's new file
  takes effect immediately. `correlation.yaml` is unchanged in this release and
  lives in the `prefixd-config` volume; do not replace a customized file.
  - If you relied on an inline `correlation` block and have no
    `correlation.yaml`, create one before upgrading: with neither source,
    correlation is disabled.
  - The initializer seeds a missing `correlation.yaml` on the next Compose
    start, which then overrides an inline block.
- Do not replace `playbooks.yaml`. After the upgrade, merge only the new
  `ack_flood_police` entry into `/etc/prefixd/playbooks.yaml` and reload or
  restart; existing volume files are preserved.
- A v0.24.0 controller accepts and silently ignores `bgp.vpn_scopes` and
  `bgp.default_scope`. After upgrading, confirm the running settings expose the
  scopes you configured. VPN also needs rustbgpd v0.82.0 and
  `l3vpn_ipv4_flowspec`/`l3vpn_ipv6_flowspec` on the speaker neighbor and the
  receiver.
- Reinstall `scripts/prefixd-fastnetmon.sh` on every FastNetMon host. It now
  sends `confidence: 0.9`, sources `/etc/default/prefixd`, requires `curl`, and
  logs `NO_MITIGATION` for a 2xx without a `mitigation_id`.

#### Compose

Run these in the deployment's checkout:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; it pins rustbgpd 0.82.0
git fetch --tags && git checkout v0.25.0

# 3. Upgrade and recreate the speaker first
docker compose --profile rustbgpd pull rustbgpd
docker compose --profile rustbgpd up -d --no-deps --force-recreate rustbgpd
```

The new speaker process starts with an empty local RIB. Wait one
`timers.reconciliation_interval_seconds` pass and verify the active rules are
back before replacing the controller. For a controller-only change, use the
`--no-deps` command below; otherwise "RIB unchanged" means after one successful
repair pass.

```bash
# 4. Pin and pull the 0.25.0 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.25.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.25.0
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 5. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard

# 6. Install the new notify script on the FastNetMon host, then merge
#    ack_flood_police into /etc/prefixd/playbooks.yaml and reload or restart.
```

Keep both variables set for later Compose commands, or put them in `.env`.
For GoBGP, skip step 3 and use profile `gobgp` and service `prefixd-gobgp`.

#### Bare metal

Upgrade rustbgpd to 0.82.0 when any VPN scope is configured (0.81.0 remains the
global floor), and wait for one reconciliation pass of the running 0.24.0
controller. Then:

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.25.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

Ensure `/etc/prefixd/correlation.yaml` exists if the deployment relies on
correlation, merge `ack_flood_police` into `playbooks.yaml`, and install the new
FastNetMon script.

#### Check the 0.25.0 upgrade

- `prefixdctl migrations` lists rows 1 through 19 unchanged; no migration 020 is
  applied.
- Authenticated `GET /v1/health/detail` is healthy, the first reconciliation
  succeeds without repairs, and the same mitigation IDs stay active or
  withdrawn. Global FlowSpec rules and hashes keep their existing wire identity.
- `GET /v1/config/settings` reports `default_scope: "global"` and
  `vpn_scopes: {}` unless you configured scopes; then it reports them.
- `GET /v1/config/correlation` matches the intended configuration. With no
  `correlation.yaml` and no inline block, correlation is disabled.
- `GET /v1/config/playbooks` contains `ack_flood_police`; a detector
  `ack_flood` event creates a police rule.
- One FastNetMon ban logs `SUCCESS (..., status=accepted)` with a
  `mitigation_id`; the event has `confidence: 0.9`. An unban withdraws it.

#### Downgrading to 0.24.0

Keep rustbgpd at 0.82.0. A v0.24.0 controller cannot decode scoped or `mark`
rows: its `MatchCriteria`/`FlowSpecNlri` reject unknown fields and it has no
`mark` action. Active or pending scoped intent therefore fails startup or
reconciliation, and completed scoped/mark rows still break history and detail
reads. Drain while 0.25.0 is running:

```sql
-- Active scoped or mark mitigations (must be empty)
SELECT mitigation_id, pop, victim_ip, action_type, status
FROM mitigations
WHERE status IN ('pending','active','escalated')
  AND (match_json LIKE '%"scope"%' OR action_type = 'mark');

-- Pending withdrawals of scoped or mark rules (must be empty)
SELECT pop, count(*) AS pending
FROM withdrawal_requests
WHERE completed_at IS NULL
  AND (rule_json LIKE '%"scope"%' OR rule_json LIKE '%"mark"%')
GROUP BY pop;

-- Outstanding scoped diversions (must be empty; simplest is all diversions)
SELECT pop, profile_id, status, count(*) AS outstanding
FROM scrubber_diversions
WHERE status IN ('pending','active','withdrawing')
  AND snapshot_json LIKE '%"scope"%'
GROUP BY pop, profile_id, status;
```

Verify the speaker has no scoped or mark local intent, then roll back the
binaries/images and restore the 0.24.0 configuration. Do not rewrite history:
test the 0.24.0 binary against a restored backup before switching in place, as
the source-prefix rollback section already requires. If you also downgrade the
speaker to 0.81.0, remove all scopes and drain retained scoped intent first;
0.25.0 refuses startup while either exists.

### v0.23.1 → 0.24.0

This upgrade needs rustbgpd v0.81.0, upgraded before prefixd. Migration 019
applies on startup and needs no adoption step. Scrubber diversion is new and
stays disabled unless you configure it; a 0.23.1 `prefixd.yaml` loads as it
is. Keep the POP, speaker target and `mode` unchanged. GoBGP deployments skip
the rustbgpd step.

#### Before you start

1. **Back up PostgreSQL** and keep the 0.23.1 image or binaries and a copy of
   the configuration for the [rollback rules](#rollback).
2. **Upgrade rustbgpd to v0.81.0 first.** prefixd 0.24.0 refuses to start
   against an older daemon, before it reads or writes any intent:

   ```text
   rustbgpd 0.80.1 is older than the minimum 0.81.0; upgrade the speaker first
   ```

   The refusal comes after startup has applied migration 019, which 0.23.1
   ignores, so a 0.23.1 controller still runs on that database. 0.23.1 runs
   against v0.81.0, so the speaker can go first. Read
   [rustbgpd v0.81](#rustbgpd-v081) for the speaker's own notes. The 0.23.1
   advice to set `graceful_restart = false` on neighbors that never come up
   applied only to v0.80.x.
3. **Expect migration 019.** It adds the `scrubber_diversions` table and its
   admission-revision sequence. It is additive: it creates no rows and changes
   no existing table or mitigation. See
   [scrubber diversion and downgrade](#scrubber-diversion-and-downgrade).
4. **Leave scrubber diversion off for this upgrade.** The only new
   configuration keys are under `scrubber`: `scrubber.enabled` defaults to
   `false` and `scrubber.profiles` to an empty list. With them unset,
   `GET /v1/scrubbers` still requires authentication and reports
   `"enabled": false`, and no diversion endpoint changes the speaker. To use
   diversion, enable it in a separate restart after this upgrade is verified;
   see [manual scrubber diversion](scrubber-diversion.md) and
   [General Principles](#general-principles).
5. **Copy the alert rules.** `grafana/prometheus-alerts.yml` changed only in
   `PrefixdBlackholeNotExported`'s comment and its `selection_deferred` hint;
   its expression and five-minute window are unchanged. If your Prometheus
   loads its own copy, copy the new one after the upgrade.
6. **Keep your passwords.** The password hashing library moves to argon2 0.6.
   Existing operator password hashes are unchanged and still authenticate, and
   new hashes use the same Argon2id parameters and format.
7. **Check API clients and monitoring** against these other changes:
   - On rustbgpd, authenticated health now also reports FlowSpec export under
     `speaker.flowspec_exports`. An active FlowSpec rule committed to no
     Established peer, a failed FlowSpec export read or a missing local rule
     makes `status` `degraded`. A deployment whose rules reach no
     Established peer was `healthy` on 0.23.1 and is `degraded` on 0.24.0.
     The new `prefixd_flowspec_export_peers`, `prefixd_flowspec_unexported`
     and `prefixd_flowspec_export_read_errors` gauges have no shipped alert.
   - In export evidence, `not_established_peers[].state` can now be `null`
     when no matching session state was observed.
   - On rustbgpd, a local FlowSpec rule that prefixd cannot represent, such
     as another tool's rule with IPv6 extended communities, now fails the
     whole speaker read instead of being skipped: reconciliation fails,
     `GET /v1/speaker/routes` returns `502`, and startup is refused when
     `bgp.rustbgpd.leased_flowspec` is set. Remove such rules from the
     speaker before you upgrade prefixd.
   - Ownership refusals add `(owner_mismatch)`, `(key_unowned)` or
     `(unspecified)` to the `409` error text and to the local retirement
     audit reason. Match these messages by prefix, not exact text.
   - `GET /v1/mitigations` accepts `q`, and `GET /v1/events` accepts `q`,
     `source` and `vector`. Requests without them behave as before, and the
     cursor format is unchanged, so existing API clients are unaffected. The
     dashboard now pages both histories from the server, 20 rows at a time,
     and no longer sorts mitigation columns.

#### Compose

Run these in the deployment's checkout, keeping your configuration files and
image references. Step 3 leaves the 0.23.1 controller running:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; it pins rustbgpd 0.81.0
git fetch --tags && git checkout v0.24.0

# 3. Upgrade only rustbgpd
docker compose --profile rustbgpd pull rustbgpd
docker compose --profile rustbgpd up -d --no-deps rustbgpd
```

The new rustbgpd process starts with an empty local RIB. The running 0.23.1
controller repairs every active rule on its next reconciliation pass, within
`timers.reconciliation_interval_seconds` (30 by default), and logs
`repairing local announcement` for each. Rules are not announced until then.
Wait for that pass and check that the local RIB holds your active rules
([commands below](#check-the-upgrade)) before you continue:

```bash
# 4. Pin and pull the 0.24.0 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.24.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.24.0
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 5. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard

# 6. Recreate Prometheus to load the new alert rules
docker compose up -d --no-deps --force-recreate prometheus
```

Keep both variables set for later Compose commands, or put them in `.env`.
For GoBGP, skip step 3 and use profile `gobgp` and service `prefixd-gobgp`.

#### Bare metal

Upgrade rustbgpd to 0.81.0 as its release notes describe and wait for one
reconciliation pass of the running 0.23.1 controller, as above. Then:

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.24.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

Then copy `grafana/prometheus-alerts.yml` to your Prometheus and reload it.

#### Check the 0.24.0 upgrade

Run the [0.21.0 checks](#check-the-upgrade) with the 0.24.0 controller.
Startup logs `versions: [1, ..., 19]`, and `prefixdctl migrations` lists
`019 scrubber_diversions` after the earlier rows, which keep their original
timestamps. `prefixdctl status` reports daemon version 0.81.0, and the grep
for repairs and failures should print nothing from the 0.24.0 controller.
Scrubber diversion is off:

```bash
docker compose exec prefixd-rustbgpd prefixdctl --api http://127.0.0.1:8080 scrubbers list
# Expect: "enabled": false, with no profiles
```

On rustbgpd, `speaker.flowspec_exports` in authenticated health counts your
active rules, and its `unexported` list is empty when each rule reaches an
Established peer.

#### Downgrading to 0.23.1

0.23.1 ignores the `scrubber_diversions` table and runs on the upgraded
database and against rustbgpd 0.81.0, so keep the speaker at 0.81.0. If you
enabled scrubber diversion, first withdraw every diversion and wait for the
drain described in
[scrubber diversion and downgrade](#scrubber-diversion-and-downgrade). Then
follow the [rollback](#rollback) steps and restore the 0.23.1 alert file.
0.23.1 does not report FlowSpec export in health.

### v0.23.0 → 0.23.1

This patch replaces the controller, the dashboard and the alert rules. It adds
no migration and needs no adoption step, and the configuration is unchanged: a
0.23.0 `prefixd.yaml` loads as it is. rustbgpd stays at 0.80.1, and GoBGP is
unchanged. Keep the POP, speaker target and `mode` unchanged.

#### Before you start

1. **Back up PostgreSQL** and keep the 0.23.0 image or binaries for the
   [rollback rules](#rollback).
2. **Update your alert rules.** `PrefixdBlackholeNotExported` adds a hint for
   the new `selection_deferred` reason and keeps its five-minute window. If
   your Prometheus loads its own copy of `grafana/prometheus-alerts.yml`, copy
   the new one after the upgrade. Keep the window longer than the speaker's
   `gr_restart_time`.
3. **Expect a new reason label.** A blackhole that every Established peer
   reports as pending because rustbgpd holds route selection after its restart
   now carries the unexported reason `selection_deferred` instead of `pending`.
   `prefixd_blackhole_unexported{reason="selection_deferred"}` is exported at
   zero from startup. Health stays `degraded` while such a blackhole is
   exported to no peer. Check your own queries and silences that match
   `reason="pending"`.
4. **Check your speaker's Graceful Restart neighbors.** If you based your
   rustbgpd configuration on the shipped `configs/rustbgpd.toml`, set
   `graceful_restart = false` on any neighbor that never comes up, or remove
   that neighbor. Otherwise each planned speaker restart holds injected routes
   from selection for the full restart window; see
   [rustbgpd v0.80](#rustbgpd-v080). This is a speaker change, separate from
   the controller upgrade, and takes effect when rustbgpd next restarts.

#### Compose

Run these in the deployment's checkout, keeping your configuration files and
image references:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; rustbgpd stays pinned at 0.80.1
git fetch --tags && git checkout v0.23.1

# 3. Pin and pull the 0.23.1 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.23.1
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.23.1
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 4. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard

# 5. Recreate Prometheus to load the new alert rules
docker compose up -d --no-deps --force-recreate prometheus
```

Keep both variables set for later Compose commands, or put them in `.env`.
For GoBGP, use profile `gobgp` and service `prefixd-gobgp`. If you use the
shipped `configs/rustbgpd.toml`, the checkout brings its
`graceful_restart = false`, and rustbgpd reads it when its container is next
recreated.

#### Bare metal

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.23.1
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

Then copy `grafana/prometheus-alerts.yml` to your Prometheus and reload it.

#### Check the 0.23.1 upgrade

Run the [0.21.0 checks](#check-the-upgrade) with the 0.23.1 controller. The
migration list is unchanged, so startup still logs `versions: [1, ..., 18]`,
and the grep for repairs and failures should print nothing from the 0.23.1
controller. Right after startup, the new reason is exported at zero:

```bash
docker compose exec prometheus wget -qO- http://prefixd:8080/metrics \
  | grep '^prefixd_blackhole_unexported{reason="selection_deferred"}'
# Expect: prefixd_blackhole_unexported{reason="selection_deferred"} 0
```

#### Downgrading to 0.23.0

0.23.1 adds no migration and no stored field, so a 0.23.0 controller runs on
its database. Follow the [rollback](#rollback) steps and restore the 0.23.0
alert file. 0.23.0 reports a speaker-restart selection hold as `pending`.

### v0.22.1 → 0.23.0

This upgrade needs rustbgpd 0.80.0 or later, upgraded before prefixd. It adds
no migration and needs no adoption step. Keep the POP, speaker target and
`mode` unchanged. GoBGP deployments skip the rustbgpd step.

#### Before you start

1. **Back up PostgreSQL** and keep the 0.22.1 image or binaries and a copy of
   the configuration for the [rollback rules](#rollback).
2. **Upgrade rustbgpd to v0.80.x first.** prefixd 0.23.0 refuses to start
   against an older daemon, before it reads or writes any intent:

   ```text
   rustbgpd 0.79.0 is older than the minimum 0.80.0; upgrade the speaker first
   ```

   Read [rustbgpd v0.80](#rustbgpd-v080) for the speaker's own notes and the
   changed peer metric labels.
3. **Check the destination prefix bounds.** `guardrails.dst_prefix_minlen` and
   `dst_prefix_minlen_v6` should be `32` and `128` unless you want manual
   destination CIDRs. 0.22.1 ignored lower values; 0.23.0 admits manual CIDRs
   down to them. See
   [manual destination CIDRs and downgrade](#manual-destination-cidrs-and-downgrade).
4. **Validate `inventory.yaml`.** Inventory load and reload now reject a
   customer prefix or asset IP that does not parse. Startup fails, and a
   reload keeps the previous inventory, with an error that names the entry:

   ```text
   inventory customer acme: invalid prefix "203.0.113.0/33"
   ```

   Fix every such entry before you start the new controller.
5. **Review alerts and dashboards.** `grafana/prometheus-alerts.yml` is
   unchanged since 0.22.1, so there is nothing to copy.
   `PrefixdBlackholeReplaced` also fires now when reconciliation replaces a
   different local route at an unleased blackhole's prefix. Announcement
   counters, announcement latency histograms and BGP session gauges add a
   `backend` label; check your own queries that match exact label sets.
   Compose mounts the updated `grafana/prefixd-operations.json`; elsewhere,
   [import it](grafana.md#import-dashboards) again.
6. **Leave the new lifetime cap for later.** The optional
   `guardrails.max_lifetime_seconds` is unset by default, which keeps
   existing behavior. To cap total FlowSpec lifetime, set it in a separate
   restart after this upgrade is verified; see
   [General Principles](#general-principles).

#### Compose

Run these in the deployment's checkout, keeping your configuration files and
image references. Step 3 leaves the 0.22.1 controller running:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; it pins rustbgpd 0.80.1
git fetch --tags && git checkout v0.23.0

# 3. Upgrade only rustbgpd
docker compose --profile rustbgpd pull rustbgpd
docker compose --profile rustbgpd up -d --no-deps rustbgpd
```

The new rustbgpd process starts with an empty local RIB. The running 0.22.1
controller repairs every active rule on its next reconciliation pass, within
`timers.reconciliation_interval_seconds` (30 by default), and logs
`repairing local announcement` for each. Rules are not announced until then.
Wait for that pass and check that the local RIB holds your active rules
([commands below](#check-the-upgrade)) before you continue:

```bash
# 4. Pin and pull the 0.23.0 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.23.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.23.0
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 5. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard
```

Keep both variables set for later Compose commands, or put them in `.env`.
For GoBGP, skip step 3 and use profile `gobgp` and service `prefixd-gobgp`.

#### Bare metal

Upgrade rustbgpd to 0.80.1 as its release notes describe and wait for one
reconciliation pass of the running 0.22.1 controller, as above. Then:

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.23.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

#### Check the 0.23.0 upgrade

Run the [0.21.0 checks](#check-the-upgrade) with the 0.23.0 controller. The
migration list is unchanged, so startup still logs `versions: [1, ..., 18]`.
`prefixdctl status` reports daemon version 0.80.1, and the grep for repairs
and failures should print nothing from the 0.23.0 controller.
`prefixdctl speaker list-routes` also lists the speaker's local FlowSpec rules
for comparison with the active mitigations.

#### Downgrading to 0.22.1

0.23.0 adds no migration, and 0.22.1 runs with rustbgpd 0.80.x. Before you
downgrade, withdraw every manual
[destination CIDR](#manual-destination-cidrs-and-downgrade) and
[source-prefix](#source-prefix-matches-and-downgrade) rule with 0.23.0 still
running and drain their withdrawals. 0.22.1 ignores
`guardrails.max_lifetime_seconds`, so rules lose that cap. Then follow the
[rollback](#rollback) steps. Keep rustbgpd at 0.80.x; don't roll it back below
0.80.0.

### v0.22.0 → 0.22.1

This patch replaces the controller, the dashboard and the alert rules. It adds
no migration and needs no adoption step, and the configuration is unchanged: a
0.22.0 `prefixd.yaml` loads as it is. rustbgpd stays at 0.79.0, and GoBGP is
unchanged. Keep the POP, speaker target and `mode` unchanged.

#### Before you start

1. **Back up PostgreSQL** and keep the 0.22.0 image or binaries for the
   [rollback rules](#rollback).
2. **Update your alert rules.** `PrefixdBlackholeReplaced` now fires on
   `increase(prefixd_blackhole_replaced_total[1h]) > 0` and clears an hour
   after the last replacement, instead of latching until prefixd restarts. If
   your Prometheus loads its own copy of `grafana/prometheus-alerts.yml`, copy
   the new one after the upgrade; see the
   [replacement conflict alert](grafana.md#replacement-conflict-alert).
3. **Expect new zero series.** 0.22.1 exports
   `prefixd_blackhole_replaced_total{pop}` for the configured POP, and the
   other pre-registered series such as lease renewals and reconciliation
   status, at zero from startup. 0.22.0 exported each only after its first
   event.

#### Compose

Run these in the deployment's checkout, keeping your configuration files and
image references:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; rustbgpd stays pinned at 0.79.0
git fetch --tags && git checkout v0.22.1

# 3. Pin and pull the 0.22.1 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.22.1
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.22.1
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 4. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard

# 5. Recreate Prometheus to load the new alert rules
docker compose up -d --no-deps --force-recreate prometheus
```

Keep both variables set for later Compose commands, or put them in `.env`.
For GoBGP, use profile `gobgp` and service `prefixd-gobgp`.

#### Bare metal

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.22.1
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

Then copy `grafana/prometheus-alerts.yml` to your Prometheus and reload it.

#### Check the 0.22.1 upgrade

Run the [0.21.0 checks](#check-the-upgrade) with the 0.22.1 controller. The
migration list is unchanged, so startup still logs `versions: [1, ..., 18]`,
and the grep for repairs and failures should print nothing from the 0.22.1
controller. Right after startup, the configured POP's replacement counter is
exported at zero:

```bash
docker compose exec prometheus wget -qO- http://prefixd:8080/metrics \
  | grep '^prefixd_blackhole_replaced_total'
# Expect: prefixd_blackhole_replaced_total{pop="<your pop>"} 0
```

#### Downgrading to 0.22.0

0.22.1 adds no migration and no stored field, so a 0.22.0 controller runs on
its database. Follow the [rollback](#rollback) steps, and restore the 0.22.0
alert file too: 0.22.0 exports the POP's series only at its first replacement,
so the 0.22.1 rule misses the first replacement after each 0.22.0 start.

### v0.21.0 → 0.22.0

This upgrade replaces only the controller and dashboard. It adds no migration
and needs no adoption step, and the configuration is unchanged: a 0.21.0
`prefixd.yaml` loads as it is. rustbgpd stays at 0.79.0, and GoBGP is
unchanged. Keep the POP, speaker target and `mode` unchanged.

#### Before you start

1. **Back up PostgreSQL** and keep the 0.21.0 image or binaries for the
   [rollback rules](#rollback).
2. **Update your alert rules.** `grafana/prometheus-alerts.yml` adds
   `PrefixdBlackholeReplaced`, and `PrefixdBlackholeNotExported` no longer
   suggests RPKI as the cause of an `export_policy` denial. If your Prometheus
   loads its own copy of the file, copy the new one after the upgrade; see the
   [replacement conflict alert](grafana.md#replacement-conflict-alert). The
   alert reads the new `prefixd_blackhole_replaced_total{pop}` counter, whose
   series appears at the first replacement.
3. **Review automation that reads health detail.** With rustbgpd, blackhole
   export evidence and `speaker.blackhole_exports` gain a `historical` field.
   After the controller loses and regains its fence, `GET /v1/health/detail`
   reports `degraded` until a fresh complete read replaces each retained
   blackhole's evidence, and the export peer and reason gauges count those
   blackholes as read errors meanwhile. `/v1/ready` is unchanged.

#### Compose

Run these in the deployment's checkout, keeping your configuration files and
image references:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; rustbgpd stays pinned at 0.79.0
git fetch --tags && git checkout v0.22.0

# 3. Pin and pull the 0.22.0 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.22.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.22.0
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 4. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard

# 5. Recreate Prometheus to load the new alert rules
docker compose up -d --no-deps --force-recreate prometheus
```

Keep both variables set for later Compose commands, or put them in `.env`.
For GoBGP, use profile `gobgp` and service `prefixd-gobgp`.

#### Bare metal

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.22.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

#### Check the 0.22.0 upgrade

Run the [0.21.0 checks](#check-the-upgrade) with the 0.22.0 controller. The
migration list is unchanged, so startup still logs `versions: [1, ..., 18]`,
and the grep for repairs and failures should print nothing from the 0.22.0
controller.

#### Downgrading to 0.21.0

0.22.0 adds no migration and no stored field, so a 0.21.0 controller runs on
its database. Follow the [rollback](#rollback) steps. The 0.22.0 alert file
can stay: 0.21.0 exports no `prefixd_blackhole_replaced_total`, so
`PrefixdBlackholeReplaced` never fires.

### v0.20.0 → 0.21.0

This upgrade needs rustbgpd 0.79.0 and applies migrations 016–018. It needs
no adoption step. Keep the POP, speaker target and `mode` unchanged, and
upgrade rustbgpd before prefixd. GoBGP deployments skip the rustbgpd step.

#### Before you start

1. **Back up PostgreSQL** and keep the 0.20.0 image or binaries and a copy of
   the configuration for the [rollback rules](#rollback).
2. **Review the configuration.** An unchanged 0.20.0 `prefixd.yaml` loads,
   with these exceptions and changed defaults:
   - Startup fails on any [removed key](../reference/configuration.md#removed-keys)
     that 0.20.0 ignored with a warning: delete `escalation`,
     `http.auth.ldap`, `http.auth.radius`, `timers.correlation_window_seconds`,
     `observability.audit_log_path`, `observability.metrics_listen` and
     `shutdown.preserve_announcements`.
   - Startup fails when `bgp.gobgp_grpc` is set without `bgp.backend` or
     `bgp.mode`. Add `bgp.backend: gobgp` to keep the GoBGP speaker.
   - With rustbgpd, `guardrails.max_ports` above 8 fails startup. The default
     is now 5, because FRR resets the session on a FlowSpec component with
     more than five values; an explicit value is kept.
   - The default `quotas.max_active_per_customer` rises from 5 to 20; an
     explicit value is kept. Active quotas now count only FlowSpec rules, and
     blackholes have their own `blackhole.max_active_per_pop` and
     `max_active_global`.
   - The new `blackhole` and `amplification` sections are optional. Blackholes
     stay off until `blackhole.enabled: true`.
   - The leased modes, `blackhole.leased` and `bgp.rustbgpd.leased_flowspec`,
     are off by default. Turn them on as a separate change after this upgrade
     is verified; see [leased blackholes](../reference/configuration.md#leased-blackholes)
     and [leased FlowSpec](../reference/configuration.md#leased-flowspec).
     Rules added before the change stay unleased.
3. **Prepare for the controller fence.** The database connection must be
   direct or through a session-mode pooler, and load balancers and detector
   routing should use `GET /v1/ready`; see
   [controller fence and rolling deploys](#controller-fence-and-rolling-deploys).
4. **Prepare rustbgpd.** Remove any `[event_history]` section from its
   configuration, which 0.79.0 no longer loads, and update your own rustbgpd
   dashboards and alerts for its renamed `family` labels. If you will use
   blackholes, check the receiving routers' RPKI policy first; see the
   [RPKI filters](../reference/configuration.md#blackhole) warning.

#### Compose

Run these in the deployment's checkout, keeping your configuration files and
image references. Step 3 leaves the 0.20.0 controller running:

```bash
# 1. Back up the database
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql

# 2. Update the checkout; it pins rustbgpd 0.79.0
git fetch --tags && git checkout v0.21.0

# 3. Upgrade only rustbgpd
docker compose --profile rustbgpd pull rustbgpd
docker compose --profile rustbgpd up -d --no-deps rustbgpd
```

The new rustbgpd process starts with an empty local RIB. The running 0.20.0
controller repairs every active rule on its next reconciliation pass, within
`timers.reconciliation_interval_seconds` (30 by default), and logs
`repairing local announcement` for each. Rules are not announced until then.
Wait for that pass and check that the local RIB holds your active rules
([commands below](#check-the-upgrade)) before you continue:

```bash
# 4. Pin and pull the 0.21.0 controller and dashboard
export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.21.0
export PREFIXD_DASHBOARD_IMAGE=ghcr.io/lance0/prefixd-dashboard:0.21.0
docker compose --profile rustbgpd pull prefixd-rustbgpd dashboard

# 5. Replace the controller and dashboard; rustbgpd keeps its routes
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd dashboard
```

Keep both variables set for later Compose commands, or put them in `.env`.
Recreate Prometheus as well to load the new alert rules.

#### Bare metal

Upgrade rustbgpd to 0.79.0 as its release notes describe and wait for one
reconciliation pass of the running 0.20.0 controller, as above. Then:

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
git fetch --tags && git checkout v0.21.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
sudo systemctl start prefixd
)
```

#### Check the upgrade

Check these before you resume detector input. Compose commands are shown; on
bare metal, run `prefixdctl`, `psql` and `rbgp` directly.

```bash
# Startup: migrations applied, fence held, no errors
docker compose logs prefixd-rustbgpd
# Expect: database migrations applied, versions: [1, ..., 18]
#         controller fence acquired

# Migrations 016-018 are listed
docker compose exec prefixd-rustbgpd prefixdctl migrations

# Health: status healthy, not standby; daemon version 0.79.0;
# peer observation connected
docker compose exec prefixd-rustbgpd prefixdctl --api http://127.0.0.1:8080 status

# The same mitigation IDs are still active
docker compose exec -T postgres psql -U prefixd -d prefixd -c \
  "SELECT mitigation_id, victim_ip, status FROM mitigations WHERE status IN ('pending', 'active', 'escalated');"

# Reconciliation: after one interval, no repairs and no failures
docker compose logs prefixd-rustbgpd | grep -E 'repairing local announcement|reconciliation (stage )?failed'

# rustbgpd's local FlowSpec intent matches the active mitigations
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock \
  --json flowspec received 0.0.0.0 --family ipv4_flowspec
```

The grep should print nothing from the 0.21.0 controller. `prefixdctl status`
needs `auth.mode: none` or a bearer token in `PREFIXD_API_TOKEN`, as before.

#### Downgrading to 0.20.0

0.20.0 understands neither blackhole rows, injection owners nor amplification
matches. Before you downgrade, pause detectors, remove blackhole and
`udp_amplification` playbooks, withdraw every blackhole, every leased
FlowSpec rule and every
[amplification rule](#amplification-matches-and-downgrade), and drain their
withdrawals on the original speaker target with 0.21.0 still running. This
must return no rows:

```sql
SELECT mitigation_id, action_type, status
FROM mitigations
WHERE status IN ('pending', 'active', 'escalated')
  AND (action_type = 'blackhole' OR match_json::jsonb ?| array['src_ports', 'fragment', 'packet_length']);
```

Turn the leased modes off, then follow the [rollback](#rollback) steps. A
downgraded controller needs rustbgpd 0.78.0 or later; 0.20.0 does not check
the version and works with 0.79.0.

### v0.19.1 → 0.20.0

This upgrade applies migrations 013–015, needs a one-time speaker ownership
adoption and changes how the configuration is read. Run it as one maintenance
step: keep the same POP, speaker, endpoint and `mode`, and change nothing else.

#### Before you start

1. **Back up PostgreSQL** (commands below). Keep the v0.19.1 binary or image and
   a copy of the configuration directory for the
   [rollback rules](#rollback).
2. **Keep `mode` unchanged.** Migration 015 tags live mitigations with the mode
   of the first start; see [mitigation origin mode](#mitigation-origin-mode).
3. **Keep the speaker.** v0.19.1 always used GoBGP (`bgp.mode: sidecar`, or no
   `bgp.mode` at all). Keep `bgp.gobgp_grpc` exactly as it is: ownership
   adoption records that endpoint as this POP's speaker.
4. API clients must drop saved pagination cursors. Mitigation, event, audit
   and signal-group cursors from v0.19.1 now return `400`; request the first page
   again without `cursor`. Settings JSON no longer includes the removed keys.
5. Source builds need Rust 1.89 or later and `protoc`. The container build pins
   its own toolchain.

#### Configuration changes

An unchanged v0.19.1 `prefixd.yaml` loads. The upgraded controller stays on
GoBGP, logs one warning per [removed key](../reference/configuration.md#removed-keys)
with `rejected_in: "0.21.0"`, then stops before contacting the speaker:

```text
WARN prefixd: deprecated configuration: removed configuration key is ignored; delete it, key: "observability.audit_log_path", rejected_in: "0.21.0"
Error: conflict: legacy speaker state requires explicit original-target adoption with --adopt-legacy-speaker
```

0.21.0 and later fail to load a file that contains a removed key, or that sets
`gobgp_grpc` without `bgp.backend` or `bgp.mode`. Edit the file before
adoption so that later releases also load it:

- Delete `escalation`, `http.auth.ldap`, `http.auth.radius`,
  `timers.correlation_window_seconds`, `observability.audit_log_path`,
  `observability.metrics_listen` and `shutdown.preserve_announcements`.
- Replace `bgp.mode: sidecar` with `bgp.backend: gobgp`, or add
  `backend: gobgp` if `bgp` has no `mode`. Both spellings are the same speaker
  identity. Without either, 0.20.0 resolves a file with `gobgp_grpc` to GoBGP
  with a `bgp.backend` warning, and 0.21.0 and later refuse to load it; see
  [backend resolution](../reference/configuration.md#bgp).
- Leave `pop`, `mode`, `bgp.gobgp_grpc` and everything else as they are.

For the shipped v0.19.1 file the change is:

```diff
 bgp:
-  mode: sidecar
+  backend: gobgp
   gobgp_grpc: "gobgp:50051"
@@ timers
-  correlation_window_seconds: 300
-escalation:
-  enabled: true
-  min_persistence_seconds: 120
-  min_confidence: 0.7
@@ observability
-  audit_log_path: "./data/audit.jsonl"
-  metrics_listen: "0.0.0.0:9090"
@@ shutdown
-  preserve_announcements: true
```

#### Compose: keep your file and pin the image

A v0.19.1 checkout runs the `prefixd` service from `build: .` with `./configs`
bind-mounted at `/etc/prefixd`. The 0.20.0 `docker-compose.yml` replaces that
layout with profiles and named volumes, so keep the v0.19.1 checkout and its
`docker-compose.yml`. Don't pull the new checkout into this directory yet. Run
these commands in the v0.19.1 checkout:

```bash
# 1. Back up the database and the configuration
docker compose exec -T postgres pg_dump -U prefixd prefixd > backup-$(date +%F).sql
cp -a configs configs-v0.19.1

# 2. Pin the 0.20.0 controller and dashboard images
cat > docker-compose.override.yml <<'EOF'
services:
  prefixd:
    image: ghcr.io/lance0/prefixd:0.20.0
  dashboard:
    image: ghcr.io/lance0/prefixd-dashboard:0.20.0
EOF
docker compose pull prefixd dashboard

# 3. Stop only the controller; GoBGP keeps running with its routes
docker compose stop prefixd

# 4. Edit configs/prefixd.yaml as described above, then adopt the speaker once
docker compose run --rm --no-deps prefixd --config /etc/prefixd --adopt-legacy-speaker

# 5. Start the controller and dashboard on the pinned images
docker compose up -d --no-deps --no-build prefixd dashboard
```

To build the images from source instead, build them from a 0.20.0 checkout in
another directory, use those tags in the override and skip `docker compose pull`:

```bash
docker build -t prefixd:0.20.0 /path/to/prefixd-0.20.0
docker build -t prefixd-dashboard:0.20.0 /path/to/prefixd-0.20.0/frontend
```

The 0.20.0 image runs as UID 999 instead of root. The controller must be able
to read `./configs`; the default `0644` file mode is enough. Dashboard
configuration saves also need write access to the directory, for example
`sudo chown -R 999:999 configs`. Otherwise saves fail and leave the files
unchanged.

Adoption applies the migrations, binds the POP to `http://gobgp:50051/`, writes
an `adopt_speaker_target` audit entry and exits without connecting to GoBGP.
Don't run `docker compose down`, and don't recreate the `gobgp` service. A new
GoBGP process starts with an empty RIB.

#### Bare metal

```bash
(
# Your DATABASE_URL without the password; pg_dump asks for it
( umask 077; set -C; pg_dump 'postgres://prefixd@localhost:5432/prefixd' > "backup-$(date +%F).sql" ) &&
  test -s "backup-$(date +%F).sql" ||
  { echo "FAIL: no new backup, so nothing was changed. Move any backup-$(date +%F).sql away before you retry" >&2; exit 1; }
sudo cp -a /etc/prefixd /etc/prefixd.v0.19.1
git fetch --tags && git checkout v0.20.0
cargo build --release --locked
sudo systemctl stop prefixd
sudo cp target/release/prefixd target/release/prefixdctl /usr/local/bin/
# Edit /etc/prefixd/prefixd.yaml as described above, then adopt the speaker once,
# as the service user and with the service's DATABASE_URL:
prefixd --config /etc/prefixd --adopt-legacy-speaker
sudo systemctl start prefixd
)
```

#### Verify

Check these before you resume detector input. Compose commands are shown; on
bare metal, run `prefixdctl` and `psql` directly.

```bash
# Startup: migrations applied, GoBGP selected, origin tagging, no errors
docker compose logs prefixd
# Expect: database migrations applied, versions: [1, ..., 15]
#         tagged live mitigations of unknown origin with the startup mode
#         selecting BGP speaker, mode: Gobgp

# Migrations 013-015 are listed
docker compose exec prefixd prefixdctl migrations

# Health: status healthy, Speaker: gobgp, peer observation connected
docker compose exec prefixd prefixdctl --api http://127.0.0.1:8080 status

# Ownership: one binding for your POP, backend gobgp, your original endpoint
docker compose exec -T postgres psql -U prefixd -d prefixd -c \
  "SELECT b.pop, t.backend, t.endpoint FROM speaker_pop_bindings b JOIN speaker_targets t USING (target_id);"

# Live mitigations are intact and tagged with your mode
docker compose exec -T postgres psql -U prefixd -d prefixd -c \
  "SELECT mitigation_id, victim_ip, status, origin_mode FROM mitigations WHERE status IN ('pending', 'active', 'escalated');"

# Reconciliation: after one interval, no failures are logged
docker compose logs prefixd | grep -E 'reconciliation (stage )?failed'
```

The last command should print nothing. `prefixdctl status` reads authenticated
health detail: it needs `auth.mode: none` or a bearer token in
`PREFIXD_API_TOKEN`. In `credentials` mode, check health in the dashboard
instead. If Prometheus scrapes the controller,
`prefixd_reconciliation_runs_total{status="success"}` increases. Compare the
GoBGP RIB with the active mitigations:

```bash
docker compose exec -T gobgp gobgp global rib -a ipv4-flowspec
```

Remove the deprecated keys now if you haven't already: 0.21.0 and later fail
to load a file that contains them.

#### Switching to rustbgpd later

Switching speakers changes the POP's speaker target, so it's a separate
maintenance window. Run 0.20.0 on GoBGP first. Then:

1. Follow the [drained target transfer](#drained-target-transfer) on the
   original GoBGP target: stop detector input, withdraw all active intent, drain
   pending cleanup, verify the GoBGP RIB has no owned rules and stop the
   controller.
2. In the transfer block, set `new_backend` to `rustbgpd` and `new_endpoint` to
   the new configuration's normalized endpoint. For the Compose `rustbgpd`
   profile, that's `unix:///run/rustbgpd/grpc.sock`.
3. Configure `bgp.backend: rustbgpd` with that endpoint and start normally. No
   adoption flag is needed. For Compose, this is also the move to the
   [profile layout](#docker-compose-upgrade). Copy your current files out of
   the checkout with `cp -a configs ../prefixd-configs`. Run
   `docker compose down` (never `-v`; the same project keeps its
   `postgres-data` volume) and delete `docker-compose.override.yml`. Then
   update the checkout and set your settings in `configs/prefixd.yaml`, the
   `rustbgpd` profile's main file. The profile's named configuration volume is
   seeded from image defaults and doesn't import `./configs`, so import your
   files before you start the controller. Add `alerting.yaml` if you have one:

   ```bash
   docker compose --profile rustbgpd run --rm --no-deps init
   docker compose --profile rustbgpd run --rm --no-deps \
     -v "$PWD/../prefixd-configs:/import:ro" --entrypoint install init \
     -m 0600 -o 999 -g 999 /import/inventory.yaml /import/playbooks.yaml \
     /import/correlation.yaml /etc/prefixd/
   ```

Don't point a v0.19.1 configuration at rustbgpd, or change the GoBGP endpoint,
as part of this upgrade. Startup rejects a target that differs from the bound
one.

### v0.13.0 -> v0.14.0

#### New: Multi-Signal Correlation Engine

This release adds the correlation engine, signal adapters, and correlation dashboard. **No breaking changes** — correlation is opt-in.

##### New config file: `correlation.yaml`

Create `configs/correlation.yaml` (or add a `correlation:` section to `prefixd.yaml`). If the file is absent, correlation is disabled and behavior is identical to v0.13.0.

```yaml
# configs/correlation.yaml
enabled: true
window_seconds: 300
min_sources: 1          # Set to 2+ to require corroboration
confidence_threshold: 0.5
default_weight: 1.0
sources:
  fastnetmon:
    weight: 1.0
    type: detector
  alertmanager:
    weight: 0.8
    type: telemetry
```

With `min_sources: 1`, events flow through the correlation engine but mitigate immediately on the first signal — identical to pre-correlation behavior. Increase to 2+ to require corroboration from multiple detectors.

See [configuration.md#correlation](../reference/configuration.md#correlation) for full reference.

##### New database migration (007)

Migration 007 (`signal_groups`) runs automatically on startup. It adds:

- `signal_groups` table (group_id, victim_ip, vector, window, confidence, status)
- `signal_group_events` junction table
- `mitigations.signal_group_id` nullable FK column
- Two indexes for performance (victim/vector lookup, expiry sweep)

This historical migration adds tables and a nullable column. Current downgrade
safety still depends on every later migration and runtime contract; this entry
does not authorize running an old controller against current routing state.

##### New API endpoints

| Endpoint | Auth | Description |
|----------|------|-------------|
| `GET /v1/signal-groups` | Yes | List signal groups (cursor pagination, status/vector/date filters) |
| `GET /v1/signal-groups/{id}` | Yes | Signal group detail with contributing events |
| `POST /v1/signals/alertmanager` | Yes | Alertmanager v4 webhook adapter |
| `POST /v1/signals/fastnetmon` | Yes | FastNetMon native JSON webhook adapter |
| `GET /v1/config/correlation` | Yes | Correlation config (secrets redacted) |
| `PUT /v1/config/correlation` | Admin | Update correlation config (validates, writes YAML, hot-reloads) |

##### New API response fields

- `GET /v1/mitigations` and `GET /v1/mitigations/{id}` responses now include an optional `correlation` field on correlated mitigations. Contains `signal_group_id`, `derived_confidence`, `source_count`, `corroboration_met`, `contributing_sources`, and `explanation`. This field is `null` for mitigations created without correlation. **Backward-compatible** — clients that don't read this field are unaffected.

##### Signal adapter integration

If you use **Alertmanager**, point a webhook receiver at `POST /v1/signals/alertmanager`. The adapter maps Alertmanager labels/annotations to attack event fields:

| Alertmanager Field | Maps To |
|--------------------|---------|
| `labels.instance` or `annotations.victim_ip` | `victim_ip` |
| `labels.vector` or `annotations.vector` | `vector` |
| `labels.severity` (critical/warning/info) | `confidence` (0.9/0.7/0.5) |
| `annotations.bps`, `annotations.pps` | Traffic metrics |
| `fingerprint` | Dedup key (idempotent) |

If you use **FastNetMon**, point the webhook notify URL at `POST /v1/signals/fastnetmon`. The adapter classifies vector from the traffic breakdown and maps `action` to confidence (ban=0.9, partial_block=0.7, alert=0.5).

Both adapters feed events through the full pipeline (correlation → policy → guardrails → announce).

##### New Prometheus metrics

| Metric | Type | Description |
|--------|------|-------------|
| `prefixd_signal_groups_total` | Counter | Total signal groups created |
| `prefixd_signal_group_sources` | Histogram | Source count distribution per group |
| `prefixd_correlation_confidence` | Histogram | Derived confidence distribution |
| `prefixd_corroboration_met_total` | Counter | Groups that met corroboration threshold |
| `prefixd_corroboration_timeout_total` | Counter | Groups that expired without corroboration |

##### Dashboard: Correlation page

The dashboard adds a `/correlation` page with three tabs:

- **Signals** — Recent events with source, confidence, and group assignment
- **Groups** — Signal groups with status, source count, confidence, corroboration
- **Config** — Visual correlation configuration editor

Plus a signal group detail page at `/correlation/groups/[id]` and a correlation context section on the mitigation detail page.

##### Historical Docker change: writable configuration

That release changed the checkout bind mount to writable so dashboard config
editors could save. Current profiles instead use a writable named directory with
a read-only main-file overlay. Follow the [current Compose procedure](#docker-compose-upgrade)
for selected-profile operations.

##### Upgrade steps

1. Back up the database (as always)
2. Add `configs/correlation.yaml` if you want correlation (optional — omit to keep existing behavior)
3. Rebuild and restart using the [current profile procedure](#docker-compose-upgrade).
4. Migration 007 runs automatically
5. Verify the correlation configuration using an authenticated operator session.
6. If using Alertmanager/FastNetMon, point webhook URLs at the new adapter endpoints
7. Tune `min_sources` and `confidence_threshold` to taste

### v0.11.0 -> v0.12.0

#### Breaking: Offset pagination removed

`GET /v1/mitigations`, `GET /v1/events`, and `GET /v1/audit` no longer accept the `offset` query parameter. Use cursor-based pagination instead. See [ADR 016](../adr/016-cursor-pagination.md) for rationale.

**Before (v0.11.0):**

```bash
# Page 1
curl '/v1/mitigations?limit=50&offset=0'
# Page 2
curl '/v1/mitigations?limit=50&offset=50'
```

**After (v0.12.0):**

```bash
# Page 1 (no cursor = first page)
curl '/v1/mitigations?limit=50'
# Response includes: {"mitigations": [...], "next_cursor": "MjAyNi0w...", "has_more": true}

# Page 2 (pass next_cursor from previous response)
curl '/v1/mitigations?limit=50&cursor=MjAyNi0w...'
```

If you use **prefixdctl**, replace `--offset` with `--cursor` or omit it for the first page.

If you have **custom scripts or integrations** that page through results with `offset`, update them to use the `next_cursor` value from each response. The cursor is an opaque base64 string — do not construct it manually.

#### Breaking: Audit response shape changed

`GET /v1/audit` now returns a wrapped object instead of a bare array:

```json
// Before: [{"id": "...", "action": "...", ...}, ...]
// After:  {"entries": [...], "count": 5, "next_cursor": "...", "has_more": false}
```

#### Other changes

- **New migration (005):** Adds `acknowledged_at` and `acknowledged_by` columns to mitigations table. Runs automatically on startup. Uses `IF NOT EXISTS` so safe to re-run.
- **New migration (006):** Adds `notification_preferences` table for per-operator toast settings. Runs automatically. FK to `operators` table.
- **New endpoint:** `POST /v1/mitigations/acknowledge` for bulk acknowledging mitigations.
- **New endpoint:** `GET/PUT /v1/preferences` for notification preferences (muted events, quiet hours). Quiet hours require both `start` and `end` or both `null` — partial configuration is rejected (400).
- **New query params:** `?start=`, `?end=` (ISO 8601) for date range filtering on all list endpoints. `?acknowledged=true|false` on mitigations.
- **Per-destination event routing:** Alerting destinations now accept an optional `events` array to override the global event filter. Existing configs without per-destination events are unaffected (backward-compatible, see [ADR 017](../adr/017-notification-routing-preferences.md)).
- **Frontend:** API hooks now return response objects (`{mitigations, count, next_cursor, has_more}`) instead of bare arrays. If you have custom frontend code consuming these hooks, update accordingly.
- No config file changes required. Existing `alerting.yaml` files work as-is.

### v0.10.1 -> v0.11.0

- **CVE gate in CI:** `cargo audit` and `bun audit` now gate Docker publishing. CycloneDX SBOM generated on version tags.
- **Vendor capability matrix:** New `docs/reference/vendors.md`.
- **Security fixes:** Next.js 16.1.7, undici 7.24.4, quinn-proto 0.11.14, rollup 4.59.0.
- **New features:** Bulk withdraw (`POST /v1/mitigations/withdraw`), FlowSpec rule preview on mitigation detail page.
- No database migrations required.
- No breaking API changes.

### v0.10.0 -> v0.10.1

- **FastNetMon integration fix:** Deterministic event IDs replaced with UUIDs. Unban now queries `GET /v1/mitigations?victim_ip=X` then withdraws, instead of constructing a deterministic ID.
- **New query param:** `victim_ip` on `GET /v1/mitigations`.
- No database migrations required.

### v0.9.1 -> v0.10.0

- **Playbook editor:** New `PUT /v1/config/playbooks` endpoint (admin-only). Config page now has form-based and raw YAML editors for playbooks. Playbooks are saved with atomic write + `.bak` backup.
- **Interactive alerting config:** New `PUT /v1/config/alerting` endpoint (admin-only). Alerting configuration moved from `prefixd.yaml` to standalone `alerting.yaml` (backward-compatible fallback). Config page alerting tab now supports add/edit/remove destinations with type-specific forms. Secrets preserved via `***` sentinel on update.
- **SSRF protection:** Webhook destination URLs now require HTTPS and reject localhost/private IPs.
- **Event cross-links:** Mitigation detail page shows clickable triggering and last event links.
- **GHCR publishing:** CI publishes Docker images to `ghcr.io` on push to main and version tags.
- No database migrations required
- No breaking API changes

### v0.9.0 -> v0.9.1

- **Security fixes:** Login brute-force throttle hardened (atomic check, bounded state), CIDR validation uses `ipnet::IpNet`, generic webhook headers redacted in API, alerting test endpoint admin-only, CSV formula regex strengthened
- **Webhook alerting:** New `src/alerting/` module with 7 destination types (Slack, Discord, Teams, Telegram, PagerDuty, OpsGenie, generic). Fire-and-forget dispatch with bounded concurrency (64 tasks). New endpoints: `GET /v1/config/alerting`, `POST /v1/config/alerting/test`
- **Dashboard:** Alerting config tab, audit log detail expansion, customer/POP filters, timeseries range selector (1h/6h/24h/7d), active count sidebar badge, severity badges
- **New config section:** Optional `alerting:` in prefixd.yaml (see example in config file)
- No database migrations required
- No breaking API changes

### v0.8.5 -> v0.9.0

- **New table:** `schema_migrations` (migration 004) -- tracks applied migrations
- **Reconciliation loop** now pages through all active mitigations (previously capped at 1000)
- **New metrics:** `prefixd_reconciliation_active_count`, `prefixd_db_pool_connections`
- **New endpoints:** `GET /v1/stats/timeseries`, `GET /v1/ip/{ip}/history`
- **prefixdctl default endpoint** changed from `http://127.0.0.1:8080` to `http://127.0.0.1` (nginx)
- **Timeseries bucketing fix** -- sub-hour buckets now align correctly
- No config file changes required
