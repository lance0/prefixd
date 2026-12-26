# ADR 051: Upgrade a Compose install with one command

**Proposed, 2026-12-25. Not implemented.**

## Context

An upgrade by hand is about twenty copied commands. The dangerous part comes after
the stop: a migration is one-way, leased rules leave the speaker within 60 seconds, and
the way back is a long guide section that nobody should have to read during an attack.
Most releases before 1.0 have a migration.

`prefixdctl update verify` already checks a release and compares the host with its
Compose files. It changes nothing and needs cosign installed by hand.

## Decision

`prefixdctl update apply` upgrades the bundled Compose setup: one controller, the
bundled PostgreSQL, one direct step. `prefixdctl update back` returns to the old
version if the new one does not start. Both run on the host as the calling user.
The controller and the dashboard get no Docker access, and nothing starts by itself.

```text
running      verify, download, check config, back up, test the backup, rehearse
------------ typed confirmation ------------
stopped      stop, hold the rules, copy the database, pin the images, start
running      check, replace the dashboard, save the copy, list what is left
```

A failure before the stop leaves the old version running. A failure between the stop and
the pins starts the old container again: same version, unchanged database. After that the
command never goes back by itself. It names the state, the backup and one next command.

### 1. Cosign runs from its official image

If cosign 3.1.6 is not on `PATH`, `prefixdctl` runs
`ghcr.io/sigstore/cosign/cosign` by an index digest compiled into the binary, never by
a tag. The container gets no Docker socket, no capabilities, a read-only root and two
private mounts. It has a network only while it loads the Sigstore trusted root; the
signature check itself runs with `--network none`.

- **Trust.** The digest fixes the content, so the registry cannot swap it. What
  remains is `prefixdctl` itself, the local Docker daemon that already runs prefixd,
  and Sigstore. An installed cosign trusts the same without the digest.
- **Errors.** If Docker cannot run the image (exit 125), the result is "not verified",
  not "bad signature". Neither continues.
- **Offline.** `update apply` refuses at first. Offline `update verify` stays as it is.
- **Moving the pin.** Version and digest are two constants next to each other. A test
  compares the version with `cosign-release` in the release workflow, so both move in
  one PR. An old `prefixdctl` keeps its old pin. If that image disappears, it refuses.

Rejected: a Sigstore library in `prefixdctl` (a large dependency and a trusted root that
needs its own updates), and a fallback to `SHA256SUMS`, which does not say who made a file.

### 2. The new release upgrades to itself

`update apply` takes no target. It upgrades to the version of the `prefixdctl` that
runs it and refuses anything else. So the steps, manual points and known Compose
layouts of a release are compiled into its own `prefixdctl`. Only the image digests
come from the signed manifest, because they exist after the build. The manifest format
stays `v1`: the strict reader in 0.31.1 would refuse a new one.

Each release also publishes `prefixdctl-linux-amd64` and `prefixdctl-linux-arm64`, each
with its own signature bundle. From 0.31.1, which has no `update apply`, the operator
downloads both files and then runs one check:

```bash
curl -fL --remote-name-all \
  https://github.com/lance0/prefixd/releases/download/v0.32.0/prefixdctl-linux-amd64{,.sigstore.json}

docker run --rm -v "$PWD:/w:ro" ghcr.io/sigstore/cosign/cosign@sha256:<digest in the guide> \
  verify-blob --bundle /w/prefixdctl-linux-amd64.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/lance0/prefixd/.github/workflows/release.yml@refs/heads/main \
  /w/prefixdctl-linux-amd64 && chmod +x prefixdctl-linux-amd64
```

The first use trusts the guide on GitHub for this command, as the first install did. An
older signed file under a new name passes, but it only upgrades to its own version, which
is refused. Later, `prefixdctl update fetch` lets the installed version do both steps.

Rejected: a 0.31.2 only for this (one more upgrade by hand), an upgrade container with
the Docker socket (it owns the host), and a download script piped into a shell.

### 3. Files from the repository are not touched

The command writes two lines in `.env`: `PREFIXD_IMAGE` and `PREFIXD_DASHBOARD_IMAGE`,
by digest. It writes a new file with mode 0600 and renames it. It runs no Git command,
so local edits and uncommitted changes stay.

This works only if the new images run with the old Compose files. For each source
version, `release/upgrades.json` says `"compose": "images_only"` or `"files"`.
`images_only` is a tested claim: every release starts the unchanged files of each listed
source and upgrades them. A step with `files` is refused with the guide link.

Before the plan, the command renders the Compose files and compares the controller,
the initializer and PostgreSQL with the known layouts of the source and the target,
and with the running containers. Edits to other services do not matter. The
shipped inventory, HTTPS and router files are known. An own override file, another
database address or a published PostgreSQL port is refused, and the message names the
service and the setting, never its value. Without a published port no other host can
share the database; a second controller here shows up as a container or a session.

New alert rules, a new `docker-compose.yml` and a new speaker are listed at the end as
separate steps. **The next plain `docker compose up -d` with the new file restarts the
speaker**, so the list says that first.

Rejected: replacing the files (it loses edits and can restart the speaker), and an
override file with the images (Compose ignores it when `COMPOSE_FILE` is set).

### 4. Rules stay while prefixd is stopped

After the old controller has stopped, the command renews the lease **once**, for at
most 300 seconds. rustbgpd sets the deadline to exactly that time. The new controller
takes over the live lease and returns to the configured time with its first renewal.
If no controller comes back, rustbgpd removes the rules at that deadline.

- The time is `min(300 s, time until the last leased rule expires)`, and never less
  than what is left. A rule that expires earlier can stay up to five minutes
  too long, and nobody can withdraw a rule in that time. The plan says so.
- The renewal takes the controller fence first, so it cannot run beside a controller.
  It never creates a lease. If it fails, the command starts the old container again.
- Later commands (`update apply` again, `update back`) may each renew once, only while
  the lease is live and within the same limits. No process renews in the background.
- Leased blackholes share this lease. Unleased rules stay anyway; the plan counts them.

Refused before the stop: an enforced scrubber diversion that is pending, active or
withdrawing (its guarded window ends within 120 seconds and cannot be held), a
withdrawal still pending after 60 seconds, an overdue or unknown lease with leased
rules, and a speaker below the minimum version.

Live rules do not refuse the upgrade, because some networks always have them. The
plan shows them first, and a run without a terminal refuses.

Rejected: a longer `blackhole.lease_seconds` before the stop (it needs a restart of the
old version and keeps rules longer after every later crash), and a helper that renews
until the new version is up (if it hangs, no limit is left).

### 5. The database: rehearse, then copy

**Before the stop** the command writes a dump to a private folder outside the database
volume, restores it into a scratch database, and lets the new version migrate that
scratch database. This tests the backup, finds a migration that fails on this data, and
measures the time. `prefixd --rehearse-migrations <name>` accepts only names that start
with `prefixd_rehearsal_` and takes the password from its usual place, not from an
argument. The scratch database is removed before the stop.

**After the stop** the command runs
`CREATE DATABASE prefixd_before_0_32_0 TEMPLATE prefixd`. The copy holds the last state
before the migration, with its statistics. PostgreSQL makes it completely or not at
all, and refuses while anyone is still connected. It is on the same volume, so the
command dumps it to the private folder once the new version runs.

Disk needed: three times the database size on its volume and one time in the folder.

Rejected: a dump and a test restore after the stop. On 525 MB the restore took 13
seconds, the copy 5 to 7.

### 6. Manual points live with the release policy

Each source version in `release/upgrades.json` gets a list of points:

| `by` | Meaning | Example |
|---|---|---|
| `check` | The command checks it and refuses if it fails | A customer ID over 255 bytes |
| `before` | Shown before the confirmation | Scripts that read `operations.incident` need a change |
| `after` | Shown at the end | Send a test message to every alert destination: redirects are no longer followed |

A point has one sentence and a guide link. The release check compares the list with the
`Upgrade notes` of the new CHANGELOG section: a note whose guide link is neither a
point nor listed under `not_shown` with a reason refuses the release PR. A `check` point names
a check that must exist in the code.

Rejected: reading the guide at run time, because prose is not a contract, and one
question per point, which trains people to press `y`.

### 7. Confirmation, reruns and what is stored

The operator reads the plan and types the new version. Automation passes
`--confirm 0.32.0`; it refuses every case above and any live rule. `--plan` stops
before the downloads and the backup. No flag skips a check.

There is no journal. A rerun reads the schema version, the containers, `.env` and the
database names again. A small receipt in the backup folder keeps only what cannot be
read later: both versions, the old image digests and the time of the copy. A file lock
stops a second run. After the stop, the command ignores a closed terminal and Ctrl-C
until it reaches a named state, and writes its text to `update.log` in the folder.

Two rules make a rerun safe. **While the schema is still the old one, the copy is made
again. Once it is newer, the copy is never touched.**

### 8. `update back` is a command

Printed commands would be a swap of two databases, two edits and a start, in the right
order, during an outage. So this is one command, typed by the operator:

1. Require the copy at the old schema, the old images on this host and an old
   `prefixd --check` that passes on the current files.
2. **Refuse if the new version already did work**: an event, a new or withdrawn rule (an
   expired one does not count), or a token or operator change after the copy. Going back
   would lose it, and the old version does not start beside a leased rule it does not
   know. The message lists what was found and links the guide.
3. Stop the new controller and renew the lease once.
4. Pin the old images, then swap the names in one transaction: `prefixd` becomes
   `prefixd_failed_<time>`, the copy becomes `prefixd`. Nothing is deleted.
5. Start the old controller, wait until it is ready, then the old dashboard.

## The worst case

prefixd is stopped, the migration ran partly or fully, the new version does not start,
and an attack is running.

- **A half migration is a clean state.** Each migration commits together with its
  version row. The old version refuses the database, the new one continues at the next
  migration.
- **Slow is not failed.** The Compose health check gives up after about 90 seconds, so
  the command does not use `--wait`. It watches the schema version, the restart count
  and `/v1/ready`. It reports a failure after the second restart, or after three times
  the rehearsed migration time plus 120 seconds.
- **Existing rules stay until the time on the screen. New attacks get no rule.** Both
  come first in the message. `update back` needs no restore, so it is fast.
- If the old version does not start either, the message says so and links a new guide
  section for that case. Rules then belong on the router, not on the speaker: prefixd
  cannot take over a rule there that has no owner.

## After an interruption

`N` is the old schema.

| Interrupted during | What is true | Does prefixd run? | Next |
|---|---|---|---|
| Verify, download, check | Nothing changed; images may be cached | Old | Run `apply` again |
| Dump, test, rehearsal, also disk full | An unfinished dump or a scratch database may be left | Old | `apply` again removes both |
| Stop | Schema `N`, old images pinned, controller stopping or stopped | No | `apply` again, or `docker start prefixd` |
| Lease renewal | The same; rules stay 60 to 300 s | No | The same |
| Copy, also disk full | The same; the copy is complete or absent | No; on an error the command starts the old one | The same |
| Writing `.env` | The old or the new file, never a part | No | `apply` again |
| Start, before a migration | Schema `N`, new images pinned, copy present | No | `apply` again makes a new copy, or `back` |
| Migration | Schema between `N` and the target, copy present | No; Docker starts it again | `apply` again, or `back` |
| Start after the migration | Target schema, copy present | No, or not ready | `apply` again, or `back` |
| Checks, dashboard, final dump | Target schema, controller ready | New | `apply` again finishes |
| `back`: after the pins | Old images pinned, newer schema: the old version refuses it | No | `back` again |
| `back`: after the swap | Old images, schema `N` | No | `back` again |

Exit codes: 0 done, 7 refused, 8 not verified, 1 failed while prefixd runs, and a new
code 14 for "prefixd is not running".

## What the operator sees

A good run:

```text
Upgrade prefixd 0.31.1 to 0.32.0

  Release and downloads     ok, signature verified
  Your configuration        ok with 0.32.0
  Backup                    ok, tested: /home/ops/prefixd-backup/20261225-2110
  Database change           39 to 45, took 2 s on a copy
  Active rules              3 leased, 0 without a lease

prefixd will be stopped for about 40 seconds. The speaker keeps running with your rules.
A rule that ends in that time can stay up to 5 minutes longer.
New attacks get no rule until prefixd is back.

Before you continue:
  - Scripts that read operations.incident need a change.  <guide link>

Type 0.32.0 to start, or press Enter to stop: 0.32.0

  Old version stopped       21:14:10
  Rules held until          21:19:10
  Database copied           ok
  0.32.0 started            ok, ready at 21:14:41
  Rules                     3 of 3 still there
  Dashboard                 ok

Done. prefixd 0.32.0 is running. Still to do, no hurry:
  - Install the new alert rules.  <guide link>
  - Update the speaker to 0.90.1 when no attack is running. BGP sessions drop.  <guide link>
  - In a few days, delete the old copy:
    docker compose exec postgres dropdb -U prefixd prefixd_before_0_32_0
```

The worst case:

```text
  Old version stopped       21:14:10
  Rules held until          21:19:10
  Database copied           ok
  0.32.0 started            FAILED, it stopped twice

PREFIXD IS NOT RUNNING.

  Your 3 rules stay until 21:19:10 (4 minutes). Then they are removed.
  New attacks get no rule.
  Your data is safe. The state from before the upgrade is kept.

Go back to 0.31.1 now. This takes about a minute:

    ./prefixdctl-linux-amd64 update back

To look for the cause first:  docker logs --tail 30 prefixd
Backup: /home/ops/prefixd-backup/20261225-2110
```

## Slices

Each one can merge alone. 1 to 5 are the first version, for the `rustbgpd` profile.
GoBGP is refused at first: its step to 0.32 needs the new Compose file and restarts
GoBGP. 0.32.0 need not wait: a 0.32.1 that lists 0.31.1 as a source can bring the command.

| Slice | Passes when | Must fail (negative control) |
|---|---|---|
| 1. cosign image in `update verify` | A published release verifies on a host without cosign | One changed byte in the manifest; a wrong workflow; an unknown image digest reports "not verified", not "bad signature" |
| 2. Signed `prefixdctl` files | The two commands of the guide work on both architectures after a release | A changed binary; a bundle of the other architecture |
| 3. `update apply --plan` and points | It names every refusal and changes no file, container or database | A new `Upgrade notes` link without a point refuses the release; an edited controller mount and an own override file are refused; a seeded password appears nowhere |
| 4. `--rehearse-migrations`, `--extend-lease` | The scratch database reaches the target and the real one stays; a 300 s lease is back at 60 s after takeover | The real database name; a running controller; an expired lease; a rule limit below 300 s |
| 5. `update apply` and `update back` | The previous release with its own files, rules and a real database upgrades; rule IDs, deadlines and lease generation stay, repairs are 0, speaker and PostgreSQL are not recreated | Kill the command at each row of the table and continue; an image that exits after migration 41 leads to `back`; a rule created after the copy refuses `back`; a test with the copy step removed fails |
| 6. Later | `update fetch`; GoBGP; own override files; offline; the dashboard shows the command | Set with each one |

Slices 4 and 5 get a second review. Tests use a build with the `test-utils` feature that
accepts a test signature; the release workflow checks that a release does not contain it.
After publishing, the install contract runs the real signed upgrade.

## Evidence

Tried on 2026-12-25 with published images: Compose, PostgreSQL 16.16, rustbgpd 0.88.0,
prefixd 0.30.0 to 0.31.1 (schema 28 to 39), 500,000 events (525 MB), one leased rule, no
router, on a busy host.

- The cosign image verified the 0.31.1 manifest without a network and refused a changed
  one. A failed `initialize` deleted a trusted root that was already there, so each
  run needs a fresh folder.
- 0.31.1 ran with the unchanged Compose files of 0.30.0. Speaker and PostgreSQL
  containers were not recreated.
- prefixd was down for 77 seconds (stop 37, copy 6, start 32), longer than the 60-second
  lease. With one renewal to 300 seconds the rule stayed; the new controller repaired none.
- Going back: the swap took 0.1 seconds, the start 6. The rule was still there.
- Killing PostgreSQL during the copy left no copy and an intact database.
- Once, Docker took minutes to create a small container. So every helper container is
  created before the stop. Only the new controller cannot be.

Not tried: the step to schema 45, GoBGP, a large database, a router, PostgreSQL 18.

## Consequences

- The copy doubles the database on disk until someone deletes it. It holds the same
  customer data as the original.
- If the new version runs for a while, takes a report and then fails, the way back is still
  the guide. This is the largest gap that remains.
