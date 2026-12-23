# Failover, backup and restore

Run **one active controller and one standby** for a POP. Both need the same
PostgreSQL database and the same speaker. This protects against loss of a
controller process. A single speaker and a single database server remain
points of failure.

## Set up the pair

1. Start one controller with the production configuration. Register the POP
   and speaker target on the intended database. Verify `GET /v1/ready` returns
   `200`. Record the speaker inventory before adding the standby.
2. Start the same release on a second host or in a separate container. Match
   `pop`, mode, backend, endpoint, lease settings, inventory, playbooks,
   safelist and credentials. Use the same `DATABASE_URL` writer endpoint.
   Give each process a distinct HTTP listener. The stock Compose profile runs
   one controller. A Unix socket path must reach the **same socket**, not a
   second local speaker at the same path. For separate hosts use a shared,
   secured speaker endpoint. Check the [speaker settings](../reference/configuration.md).
3. Connect directly to PostgreSQL or use PgBouncer **in session mode only**.
   Budget a dedicated connection per holder in addition to the application
   pools. The advisory lock belongs to a server session. Transaction pooling
   can leave the lock on one session and send the next probe to another.
4. Probe both listeners. Route detector and management traffic only to
   `GET /v1/ready` responders returning `200`. Use a probe interval shorter
   than `shutdown.drain_timeout_seconds`. With no ready backend, hold traffic.
   Do not restart a healthy standby for failing readiness.

| Probe | Active, not draining | Standby |
|---|---|---|
| `GET /v1/health` | `200` | `200` |
| `GET /v1/ready` | `200` | `503`, `standby` |
| Authenticated `GET /v1/health/detail` | Check for degradation | `status: standby` |
| `prefixd_controller_fence_active` | `1` | `0` |

A standby serves reads but refuses mutations with `503 standby`. No expiry,
repair, announcement or withdrawal runs there. A standby can renew a held
injection lease within the stored TTL bound. Renewal cannot add a rule.
Readiness says nothing about router enforcement.

Use **one database per POP group**. The lock key depends on the POP and the
registered speaker target. Two controllers on two databases cannot see each
other. Both can write to the same speaker. Different owner keys and direct
speaker tools also bypass mutual exclusion. Never run an old deployment
beside a restored copy. Follow [target transfer](upgrading.md#drained-target-transfer)
before changing the POP or target.

## Survive a database server loss

Use a managed PostgreSQL service with failover or a Patroni-style cluster
across failure domains. Provide one stable writer endpoint. Require a quorum
and a way to isolate the old primary before promotion. Test routing changes,
connection recovery and replication lag. An asynchronous replica can lack the
last acknowledged commits, including a withdrawal or credential revocation.
Choose synchronous replication where that loss is unacceptable. Check the
required acknowledgments and the effect of losing a synchronous replica on
write availability. Replication also copies mistakes. Keep separate backups.

A restart or promotion breaks the original sessions. Advisory locks do not
replicate. The holder probes every two seconds with a two-second timeout.
After a failed probe, both candidates compete for a new session lock at
five-second intervals. Either can win. A crashed host can leave a session
open until TCP keepalives detect the loss. Allow the probes through firewalls.

Expect a detection window of about four seconds plus an in-flight speaker
call. A canceled RPC can still land. The [controller fence](../adr/042-controller-fence.md)
does not guarantee zero overlap at the speaker. Check for one ready controller,
one matching lock holder and a fresh reconciliation pass after every promotion.
If both remain ready, isolate both writers and check the database endpoints,
POP and target before resuming.

### How long can a rule remain?

For a database outage with running controllers, use the latest leased deadline
`D` known to **any** renewing controller for the owner. Include leased FlowSpec
and leased blackholes. Let `L` be `blackhole.lease_seconds` and `interval` be
`timers.reconciliation_interval_seconds`. The removal bound at rustbgpd is:

```text
D + max(L, interval + L/3) + L
```

Allow for RIB queue lag. A shorter rule can outlive its own TTL. A standby
can miss a shortened [unban hold](../adr/036-unban-hold.md#5-bounds) just
before the outage. Use the original deadline in that case. A lost extension
reply or a standby missing a new admission can instead cause early lapse.
This is an upper bound, not a minimum protection time.

With **both controllers stopped**, leased rules lapse within one lease of
the last renewal, plus queue lag. GoBGP and unleased rustbgpd rules can stay
past expiry. See [injection lease](../reference/speaker-backends.md#injection-lease).

### Single-controller outages with the shipped timers

A 30-second FlowSpec rule stayed on rustbgpd **30 seconds past expiry**
when the controller stopped, but **177 seconds past expiry** when only
PostgreSQL stopped. In the second case the controller kept renewing the
shared lease against the later deadline.

Separate container runs on 2026-12-23 UTC used prefixd 0.30.0, PostgreSQL
16.16, rustbgpd 0.89.1 or GoBGP 4.10.0, a 30-second reconciliation interval
and a 60-second rustbgpd lease. Each stop used `SIGKILL`.

| Outage | Local speaker observation | After restart |
|---|---|---|
| Controller stopped, leased FlowSpec (30 and 300 s) and leased blackhole (30 s) | rustbgpd logged all three withdrawals together 59.61 s after stop. | Only the 300-second rule returned. |
| PostgreSQL stopped, leased FlowSpec (30 and 120 s) | rustbgpd withdrew both rules 86.63 s after the later deadline, within the 120-second bound. | prefixd marked both expired. Neither returned. |
| Controller stopped, GoBGP FlowSpec or an unleased rustbgpd blackhole (30 s each) | Both remained present after 66 s in separate runs. | prefixd withdrew each and marked it expired within 0.5 s of the start command. |

The measurements include command and sampling delays. They describe local
speaker state, not a recovery guarantee, route export or router enforcement.

## Back up a recoverable set

Choose a maximum acceptable loss of recent decisions. For example, take a
nightly full backup and archive WAL continuously for point-in-time recovery.
Alert on archive delay against the loss budget. With dumps alone, schedule
dumps at least as often as that budget requires. Take a final backup with
all writers stopped before a one-way upgrade. Save configuration on every
change. Keep encrypted copies off the database host and restrict access.

- Save the whole database, including migration history, registered targets,
  pending operations, audit history, identities and sessions. Save required
  cluster roles, grants, extensions and server settings separately.
- Save the actual mounted configuration, including named volumes, inventory,
  playbooks, correlation, speaker policy, service definitions and image pins.
  Record the release, PostgreSQL version, backup time and schema version.
- Back up secret-store versions, environment files, keys, certificates and
  credentials separately. Keep recovery keys available outside the failed site.

Example logical backup with PostgreSQL client tools and a protected libpq
service definition named `primary`. Use a new directory for each backup.

```bash
set -eu
umask 077
backup=$(mktemp -d ./prefixd-backup.XXXXXXXX)
pg_dump --dbname='service=primary' -Fc -f "$backup/prefixd.dump"
(cd "$backup" && sha256sum prefixd.dump > SHA256SUMS)
```

## Restore in order

1. Stop detector delivery, management writes and **both** controllers. Disable
   automatic restarts. Fence off the old primary and any other writers. Save
   the surviving database and a fresh speaker inventory, including owners,
   matches, actions and remaining leases. Record pending operation IDs.
2. Pick the recovery point. Restore roles and dependencies first. Restore into
   a new, empty database with matching encoding and locale, isolated from
   production. For a logical dump, point the `recovery` service only at that
   database. Never restore over a running controller's database.

   ```bash
   (cd "$backup" && sha256sum -c SHA256SUMS)
   pg_restore --exit-on-error --dbname='service=recovery' "$backup/prefixd.dump"
   psql 'service=recovery' -X -v ON_ERROR_STOP=1 <<'SQL'
   SELECT max(version) FROM schema_migrations;
   SELECT pop, status, count(*) FROM mitigations GROUP BY pop, status;
   SELECT pop, operation_id, mitigation_id, requested_at
   FROM withdrawal_requests WHERE completed_at IS NULL ORDER BY requested_at;
   SQL
   ```

3. Compare schema, counts, audit history and outstanding requests with backup
   records. Restore matching configuration and secrets. Use the matching
   release. Startup can migrate an older schema and refuses a newer one.
   `prefixdctl rollback` is only for the [historical release pair](upgrading.md#rollback-0300-to-0291),
   not a general restore command. Rehearse this procedure regularly and after
   upgrades on a disposable database with no production speaker access. Time
   recovery and verify known rows and credentials. A checksum alone cannot
   prove a usable backup.
4. Account for changes after the backup **before enabling writes**. A restore
   can revive revoked access, old sessions and withdrawn intent. A lost ban,
   pause or deduplication record can change the result of replay. Revoke stale
   access and resolve missing decisions from independent records. Prefer a
   later recovery point over replaying uncertain events. Keep the deployment
   isolated if the restored intent is unsafe to announce.
5. Compare the restored ledger with the live speaker. Restoring PostgreSQL
   sends no BGP update. With leased FlowSpec, an unexplained rule under the
   same injection owner blocks startup after a second ledger read. Check for
   another writer. Do not change the owner or disable leases to bypass the
   refusal. If loss of protection is acceptable, stop all renewers and observe
   lease expiry. This removes **all** leased rules for the owner. Otherwise
   recover the missing intent first. Never delete unknown or foreign rules.
6. Start one controller against the restored writer and original target. Keep
   external traffic paused. Check for an increase in
   `prefixd_reconciliation_runs_total{status="success"}`. Confirm fresh
   withdrawal samples and compare the following outputs with the saved state:

   ```bash
   prefixdctl status
   prefixdctl mitigations list --status active --all
   prefixdctl mitigations list --status withdrawing --all
   prefixdctl --format json speaker list-routes
   ```

   Check each pending operation through completion under
   the original ID. Investigate missing requests rather than assuming success.
   Reconciliation expires overdue intent and repairs missing, still-desired
   rules. Unknown FlowSpec rules stay on the speaker. A shared lease can keep
   them alive. Check blackholes separately in the speaker's local unicast
   table. See [speaker inventory](../reference/cli.md#speaker-routes) and
   [manual checks](troubleshooting.md#possible-late-flowspec-add). A failed or
   partial read is not an empty inventory. Verify export and router installation
   independently.
7. Start the standby. Verify the pair again before reopening traffic. Keep
   the old database isolated.

## Run the local drill

Run from the repository root on a trusted Linux host with Python 3.11+,
local Docker Engine, Compose and `grpcurl` 1.9.3. Leave loopback ports 21000
and 21001 free. The disposable APIs have authentication **off**. Do not
expose the ports. No router, production configuration or existing Compose
stack is needed. This drill is not part of CI.

```bash
export PREFIXD_IMAGE=prefixd-failover:$(git rev-parse --short=8 HEAD)
docker build --build-arg PREFIXD_BUILD_SHA="$(git rev-parse HEAD)" -t "$PREFIXD_IMAGE" .
python3 scripts/test-failover.py
```

[The script](../../scripts/test-failover.py) prints a unique
`prefixd-failover-` project name and removes the project's containers,
networks and volumes on exit. A failed assertion or timeout fails the drill.

1. Add two leased UDP rules. Start B after A. Pause rustbgpd, submit a
   withdrawal and wait for the pending database row. Send `SIGKILL` to A
   and resume the speaker. Check B's readiness, the surviving rule's owner
   and generation, and the completed request and audit entry under the
   original operation ID. Restart A.
2. Stop PostgreSQL until both controllers report standby. Check the rule
   for longer than one lease, then restart before TTL expiry. Stop again
   through the calculated bound. Read rustbgpd directly until removal.
   Restart PostgreSQL and check database expiry without a re-add.
3. Dump the database, add another rule, then stage the dump in a fresh
   database. Stop both controllers before swapping databases. Check the
   startup refusal and both retained rules. Wait for lease lapse and check
   that only the saved rule returns under a new generation.
4. Stream a base backup and WAL to a replica. Wait for replay through a
   recorded WAL position. Stop the primary and observe both controllers in
   standby. Promote the replica and move the writer alias. Check the lease
   generation and admit a new rule.

After each election with both processes running, compare readiness with the
granted advisory lock's client address. Check standby liveness, health detail
and write refusal. The speaker read uses `ListFlowSpecRoutes` with
`received_peer_address: "0.0.0.0"` for retained local injections.

### Local measurements, 2026-12-23 UTC

One run on Linux x86-64, AMD Ryzen Threadripper 7970X, 16 logical CPUs
available to the containers. Controller source `2bfad790`, rustbgpd 0.89.1,
PostgreSQL 16.16 Alpine, Docker 29.2.1, Compose 5.1.0, Python 3.12.3.
Lease 18 seconds, reconciliation every 2 seconds, surviving rule TTL 60
seconds. The upper bound was 36 seconds after the stored deadline.

| Event | Observed on this host |
|---|---|
| Kill A | B ready by 4.64 s. Original withdrawal and audit confirmed by 4.99 s. Surviving generation unchanged. |
| Short database stop | 19.21 s down. B held the lock again within 1.45 s of restart. Same generation. |
| Long database stop | 67.77 s down. Rule absent at 56.02 s, 24.39 s after TTL, before the 67.63 s bound from stop. B held the lock within 3.55 s of restart. |
| Restored database cutover | Refusal and both rules observed by 0.97 s after controller stop. Only the saved rule present by 18.02 s. |
| Streaming replica promotion | B held the new lock. New write confirmed by 16.16 s from the primary stop command. |

Times include command and sampling delays. No sample showed two ready
controllers. Sampling cannot exclude a gap or overlap between reads.
These results give no timing guarantee. The planned replica promotion did
not test a partition, lost commits, managed failover or Patroni. Local
speaker state proves neither export nor router enforcement.
