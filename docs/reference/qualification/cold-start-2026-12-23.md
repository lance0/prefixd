# Cold start — 2026-12-23 UTC

This receipt follows the [quickstart](../../tutorials/quickstart.md) on tag
v0.30.0 from a clean machine: clone, bootstrap, stack, dry-run rehearsal, an
enforced event, the rule at the speaker, and withdrawal. The rustbgpd profile
ran twice from zero, GoBGP ran once, and the main quickstart was then run
against the released images.

**No router and no enforcement.** The sample peer `192.0.2.1` never reached
Established, no BGP session or router was involved, and no attack traffic
existed. The speaker checks are local read-back only: rustbgpd retained local
FlowSpec intent, and GoBGP accepted the local RIB. The dashboard was checked
over HTTP and its login API, not in a browser.

## Setup

| Item | Value |
| --- | --- |
| Tree | Tag v0.30.0 `4c9faffd280bb9bd5f45cedaa32a7d75e5a45a40`; the comparison run cloned main `066fc7a5dc690c113d809e9078a9b53311ef1507` (`v0.30.0-191-g066fc7a5`) |
| Controller | `ghcr.io/lance0/prefixd:0.30.0` `sha256:6bd9cf41ba89910905b4c9284b006c497b821628ad6519585878a6c0d563343d` |
| Dashboard | `ghcr.io/lance0/prefixd-dashboard:0.30.0` `sha256:a47f1a2d044d5763bc1fd7fba72834b0d378f043c53ff5ef9300d63f4409d56f` |
| Speakers | rustbgpd 0.88.0 `sha256:2b89d0e71678d4d951f3aeca89b5de1ade7b6eba7b631a6d257dcf8121376231`; GoBGP `jauderho/gobgp` `sha256:42b8d0017237e388c55936efe1f23632365b24a31751f6e8815f93e12c4d18c2`; main comparison rustbgpd 0.89.1 `sha256:4523d2ef3103273820e1b33c1a3a3b8c52fa6da203b0ae2f5f4131185502df11` |
| Database | PostgreSQL `16.16-alpine` `sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6`; main comparison `18.7-alpine` `sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5` |
| Other Compose images | nginx `1.31.11-alpine` `sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8`; Prometheus `v3.15.0` `sha256:efd719c99d83b060d9daefdcf00360461adf279f45ef5391f8d111892118753e`; Grafana `13.4.0` `sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2` |
| Machine | Fresh privileged Docker-in-Docker container from `docker:29.10.2-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c`: Docker 29.10.2 and Compose 5.8.1, Alpine 3.25 on host kernel 7.0.0-30-generic, limited to 16 CPU threads (cgroup `cpu.max` `1600000 100000`) and 12 GiB memory. Network: the container's default Docker bridge with NAT (`172.17.0.0/16` outer, `172.18.0.0/16` inner docker0); no host ports were published |
| Starting state | Fresh inner image store with no images, volumes or build cache; full clone of the public repository, then `git checkout v0.30.0` (the extra step is listed below). `bash`, `curl` and `python3` were added to the minimal dind image before the clock. Every printed command ran under bash; the hidden Admin password was entered through a pty |

The quickstart's first block prints `git clone https://github.com/lance0/prefixd.git`
without selecting a tag. To follow the v0.30.0 text, the clone was checked out
at `v0.30.0` after cloning (0.19 s and 0.22 s in the two rustbgpd runs).

## Time from a clean machine

Run 1 started at 07:31:00Z and run 2 at 07:33:18Z. Values are seconds measured
around each literal command; no best-of is taken and both runs are shown. For
`up`, the image download is measured from the start of `up` to the last Docker
image `pull` event; the rest covers container creation and health waits.

| Step | Run 1 | Run 2 |
| --- | ---: | ---: |
| Clone (literal full clone) | 3.43 | 3.53 |
| `git checkout v0.30.0` (not printed) | 0.19 | 0.22 |
| `compose-bootstrap.sh env rustbgpd` | 0.15 | 0.15 |
| `docker compose --profile rustbgpd up -d --pull always --no-build` | 38.20 | 51.27 |
| — image download portion | 17.66 | 16.48 |
| — rest of `up` | 20.54 | 34.79 |
| `docker compose --profile rustbgpd ps` | 0.07 | 0.08 |
| `curl http://localhost/v1/health` | 0.01 | 0.01 |
| `compose-bootstrap.sh rustbgpd` | 0.77 | 0.28 (failed) |
| Wait for health after bootstrap failure (extra) | — | 1.01 |
| `compose-bootstrap.sh rustbgpd` retry (extra) | — | 0.71 |
| `prefixdctl status` | 0.15 | 0.14 |
| Dashboard HTTP and login API | 0.06 | 0.09 |
| Edit `configs/prefixd.yaml` for dry-run | 0.00 | 0.00 |
| Recreate controller (dry-run) | 35.19 | 32.00 |
| Wait health loop (dry-run) | 2.02 | 2.01 |
| `prefixdctl status` (dry-run) | 0.32 | 0.12 |
| Dry-run ban, lists, routes, unban, list | 1.44 | 0.39 |
| Restore `configs/prefixd.yaml` | 0.38 | 0.04 |
| Recreate controller (enforced) | 31.15 | 30.46 |
| Wait health loop (enforced) | 2.01 | 2.01 |
| `prefixdctl status` (enforced) | 0.12 | 0.13 |
| Enforced ban event, to speaker rule observed | 0.14 | 0.14 |
| Enforced list, dashboard, unban, list, withdrawal poll | 0.39 | 0.37 |
| **Total, clone to rule accepted at speaker** | **115.82** | **124.80** |

Run 2's `up` included a 26.62 s pause between volume/network creation and the
first container creation; the inner Docker daemon emitted no events during it.
Run 1 had a 1.82 s pause there.

The GoBGP run started at 07:35:56Z and took **119.20 s** to the speaker rule:
clone 3.83, checkout 0.19, `env gobgp` 0.14, `up` 38.26 (17.29 s image
download, 20.97 s rest including an 8.03 s container-create pause), the literal
`compose-bootstrap.sh gobgp` failed in 0.99 s, an extra health wait took 3.08 s
and the bootstrap retry 0.99 s, status/dashboard/login 0.21, dry-run controller
recreate 35.55 plus wait 2.01 and status 0.12, dry-run event through unban 0.58,
restore 0.16, enforced recreate 30.76 plus wait 2.01 and status 0.11, the
enforced event was at the speaker 0.11 s after its response, and the lists,
dashboard and withdrawal took 0.58.

The main quickstart against released images started at 07:38:09Z and took
**262.86 s** to the speaker rule. Clone took 3.16, `env rustbgpd` 0.23, and
`up` 187.83: 12.38 s image download and 175.45 s rest, including a 157.10 s
pause between volume/network creation and the first container creation. The
remaining steps (status, dashboard/login 0.06, two ~32 s controller recreates
with 2 s waits, dry-run rehearsal, enforced event and withdrawal) matched the
v0.30.0 runs; the enforced event reached the speaker in 0.18 s, and the
post-rule list, dashboard and withdrawal steps took 0.48 s.

## Problems found and fixed

1. **Initial health check printed a 502 and exited 0; bootstrap could race
   startup migrations.** In both rustbgpd runs and the main run,
   `curl http://localhost/v1/health` immediately after `up` printed nginx's
   `<html><head><title>502 Bad Gateway</title></head>...` page and exited 0;
   `ps` showed the controller as `Up Less than a second (health: starting)`.
   In run 2 and the GoBGP run, `compose-bootstrap.sh` then exited 1 with
   `error: database error: error returned from database: relation "operators" does not exist at line 1449`.
   The bootstrap only checked that the container was running, then ran
   `prefixdctl operators list` directly against PostgreSQL before the
   controller's startup migrations had created the schema. A wait of about a
   second and a rerun succeeded. Main had the same commands and bootstrap.
   `scripts/compose-bootstrap.sh` now waits for the controller's `/v1/health`
   before it reads the database, and the quickstart no longer asks for a health
   check of its own.
2. **GoBGP had no start health check.** Its quickstart block went from `up`
   straight to `compose-bootstrap.sh gobgp`, so the same race failed in 0.99 s.
   The wait in the script fixes this too.
3. **Controller recreate paused about 30 seconds with no explanation.** Every
   controller recreate (eight across the runs) took 30.46 to 35.55 s before
   returning. The shipped config has
   `shutdown.drain_timeout_seconds: 30`, and the controller waits that drain on
   every shutdown. Main did not say so; the quickstart now states the pause and
   that the health wait starts after it.
4. **The clone command did not pin the tag being followed.** Main still prints
   only `git clone https://github.com/lance0/prefixd.git`; the quickstart now
   points release readers to `git fetch --tags && git checkout <tag>`.
5. **The GoBGP rehearsal said to run the CLI "there" without naming the
   substitutions.** The quickstart now names `--profile gobgp` and
   `prefixd-gobgp` for the rustbgpd commands.
6. **Main already changed other parts of the v0.30.0 text, and some describe
   unreleased behavior.** These were not changed back to 0.30.0:
   - main's dashboard navigation and page call the config page **Playbooks**;
     the released 0.30.0 dashboard has **Configuration** in the sidebar and
     page title, with a **Playbooks** tab;
   - main's Compose defaults select PostgreSQL 18 through
     `PREFIXD_POSTGRES_MAJOR=18` and `docker-compose.postgres.yml` with a guard
     script (the released 0.30.0 controller started, migrated and ran the
     quickstart event on PostgreSQL 18.7 in the main run);
   - main pins rustbgpd 0.89.1 instead of 0.88.0 and adds per-service logging
     limits;
   - main adds the `docker-compose.router.yml` peer overlay and the quickstart
     section about it, plus links to the controller stop and failure-behavior
     reference; the overlay file does not exist in v0.30.0;
   - main adds the confidence explanation and PostgreSQL 18 notes, which were
     accurate for the released images where exercised.

## The first rule

In the dry-run rehearsal, the ban answered `"status":"accepted"` with a
mitigation ID, the mitigation list showed it, `speaker list-routes` showed no
local rule, the unban answered `"status":"withdrawn"` and the list showed it
withdrawn. After restoring enforced mode, the rule at the speaker was observed
by `prefixdctl speaker list-routes` in all three profiles and additionally with
`gobgp global rib -a ipv4-flowspec` for GoBGP:

- **rustbgpd (both runs):** `203.0.113.10/32`, UDP, `police 5000000 bps`,
  observed through `prefixdctl speaker list-routes` as retained local FlowSpec
  intent, 0.11 s after the event response. The enforced unban answered
  `withdrawn`; the list showed it withdrawn, and the speaker reported no local
  rules.
- **GoBGP:** the same rule in the accepted local RIB, 0.11 s after the event
  response; GoBGP's own CLI showed `[destination: 203.0.113.10/32][protocol: ==udp]`
  with rate `625000.000000`, and `Network not in table` after the unban.
- **Dashboard:** `http://localhost/` returned HTTP 200 before and while a rule
  was active; the Admin login API returned HTTP 200 before the rule.

## What this does not prove

- No router, no BGP peer and no router enforcement: the sample peer stayed
  unconnected, and the checks read only the speaker's local read-back.
- No attack traffic, packet forwarding, drop counts or real detector timing.
- No scale or hardware claim: one disposable Docker host with a 16-thread CPU
  quota, 12 GiB memory and a fast network; the two rustbgpd runs differ by 9 s
  and include the pauses noted above.
- No browser rendering or keyboard-access check of the dashboard; only HTTP and
  the login API were exercised. The hidden password prompt was driven through a
  pty.
- No second GoBGP run and no volume or host-managed inventory edit.

## Fixed branch check

On a fresh disposable host with the branch's `scripts/compose-bootstrap.sh` and
quickstart, `up` took 45.94 s; running the bootstrap immediately after `up`
(exercising its wait, before the printed health loop) succeeded in 0.75 s with
no retry, and the health loop then returned the health JSON. That loop was
removed from the quickstart afterward, because the script waits itself. Status, dashboard
HTTP and login, enforced event, speaker rule and withdrawal all passed. A
controller recreate followed immediately by the bootstrap waited 1.0 s in the
bootstrap and succeeded. `python3 scripts/test-compose-bootstrap.py` passed 41
tests, including the new health-before-database ordering check.
