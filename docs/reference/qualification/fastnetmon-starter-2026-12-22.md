# FastNetMon starter kit — 2026-12-22 UTC

This receipt follows the [starter tutorial](../../tutorials/fastnetmon-starter.md)
from a clean machine: FastNetMon Community reads a synthetic flood, bans the
address, and runs the bundled notify script with a source-bound token. prefixd
picks a rule in dry-run, and FastNetMon's own unban withdraws it.

**No router and no enforcement.** Dry-run made no speaker calls, there was no
BGP peer, and no attack traffic existed. The run shows nothing about detection
quality, sizing or what a router would do. For rules received by a router, see
the [FastNetMon Community interop receipt](fastnetmon-community-2026-11-16.md).

## Setup

| Item | Value |
| --- | --- |
| Tree | The kit's change on main `25e7e753` |
| Controller and dashboard | `ghcr.io/lance0/prefixd:0.30.0` and `ghcr.io/lance0/prefixd-dashboard:0.30.0`, the released images Compose pins |
| Speaker | rustbgpd 0.88.0, as pinned in `docker-compose.yml`; its sample peer never connected |
| FastNetMon | Community 1.2.9, `ghcr.io/pavel-odintsov/fastnetmon-community:1.2.9@sha256:c154b5b5fd74286719c1c1b97d02157a559926b7749fb5afa958d5faccbd5a0e`, plus `curl 8.5.0-2ubuntu10.17`, `jq 1.7.1-3ubuntu0.24.04.4` and `python3 3.12.3-0ubuntu2.1` from Ubuntu |
| FastNetMon settings | [`fastnetmon.conf`](../../../lab/interop/configs/fastnetmon.conf): `threshold_pps = 1000`, `ban_time = 20`, ExaBGP and GoBGP off |
| prefixd settings | [`prefixd-dry-run.yaml`](../../../lab/compose/prefixd-dry-run.yaml), which is `configs/prefixd.yaml` with `mode: dry-run`, and the sample inventory and playbooks |
| Flood | [`netflow_v5.py`](../../../lab/interop/netflow_v5.py): 20 flows of 1000 packets/s to 203.0.113.10, UDP 53, for 15 seconds |

## Time from a clean machine

Run at 02:29:45Z in a disposable Docker 29.10.2 host with Docker Compose 5.8.1,
limited to 16 CPU threads. It held no images, volumes or build cache, so every
image was downloaded. The commands were the tutorial's, except that the clone
came from a local copy of the repository.

| Step | Seconds |
| --- | --- |
| Clone (local copy) | 5.5 |
| `compose-bootstrap.sh env rustbgpd` | 0.2 |
| Start the controller, speaker, database and dashboard, with five image downloads | 37.3 |
| `compose-bootstrap.sh rustbgpd`, with the password typed by a script | 3.9 |
| Download, build and start FastNetMon | 26.0 |
| `fastnetmon-demo.sh`, to the withdrawn rule | 40.2 |
| **Total** | **113.1** |

That is under two minutes against a target of 15. It is one run on a fast
connection; the images are about 2.4 GB on disk, so a slower link takes longer.
Someone reading and typing takes longer too. A second demo right after took
40.9 seconds and also passed. `docker compose down --volumes --rmi local` left
no container or volume.

## The rule and the flood

FastNetMon measured 3625 packets/s, its own average, and the script sent
`udp_flood` without destination ports. prefixd 0.30.0 answered with outcome
`dry_run` and police at 5 Mbit/s for `203.0.113.10/32`, UDP, on every
destination port, for 120 seconds. That covers the flood on UDP 53. The demo
checks the protocol, prefix and ports, and fails if the rule misses the flood.

The unban arrived about 37 seconds after the ban. The mitigation ended as
`withdrawn` with the reason `Detector unban: fastnetmon`, before its expiry.

## Controls

Run from 02:35:25Z directly on a Linux machine with Docker 29.2.1 and Compose
5.1.0, from another fresh clone, in a project named `prefixd-fnm`. An override
chose a free dashboard port and removed the fixed container names. Images were
cached. Every command in the table exited 1.

| Control | Result |
| --- | --- |
| Token file missing | `docker compose up -d fastnetmon` fails: `bind source path does not exist: .../.prefixd/fastnetmon.token` |
| Demo before the bootstrap | `cannot read .prefixd/cli.token; run scripts/compose-bootstrap.sh rustbgpd first` |
| Controller recreated in enforced mode | `the controller runs in 'enforced' mode, not dry-run; refusing to send a synthetic attack to it`; no flood sent |
| FastNetMon stopped | `FastNetMon is not running; start it with: docker compose up -d fastnetmon` |
| 200 packets/s, under the threshold | `FastNetMon did not ban 203.0.113.10 within 45 seconds; ...` |
| A wrong token of the right form | `FastNetMon called the notify script, but prefixd recorded no completed ban ...`, with the script's `ERROR (401, ...)` line |
| Token file emptied | The same message, with the script's `ERROR: no token` line |

With the token restored, the demo passed again. Two runs in a row passed, and
in an earlier run so did one started right after an interrupted one. Neither
token appeared in `docker inspect`, `docker compose config`, any container's
log, FastNetMon's logs or its environment.

With one setting changed in `prefixd-dry-run.yaml`, the Compose test that
compares it with `configs/prefixd.yaml` failed. `docker compose config` without
the overlay is identical to main for both speaker profiles.

After these runs the demo changed: it now waits while an event's outcome is
`not_recorded` or `failed`, and caps `FLOOD_PACKETS` at 8388607. From 03:00:48Z
the new version refused an enforced controller and then passed in dry-run, on
the same images. The other controls above were not repeated live.

## Your own traffic

The tutorial's settings were tried with a replacement inventory, network list
and listen address. A synthetic NetFlow v5 flood sent from the host to the
published port produced a dry-run mitigation for an address in the new prefix.
FastNetMon opened its sFlow port with `sflow = on`; no sFlow sample was sent. No
real router exported flows, and mirrored traffic was not tested.
