# Attack walkthrough — 2026-12-23 UTC

This receipt follows the [attack walkthrough](../../cookbook/attack-to-review.md)
on a fresh Compose stack, from a detector report through an extension, a
withdrawal, the next morning's history and the two stuck cases. Every command on
the page was run on the final stack; the export evidence read was repeated while
waiting for the first reconciliation pass.

**No router and no enforcement.** The run used the FRR lab overlay as the
receiving BGP peer. FRR holds received FlowSpec routes in its BGP table and does
not program a dataplane; prefixd observes export to the peer's Adj-RIB-Out, not
receipt, installation or enforcement. No attack traffic existed.

## Setup

| Item | Value |
| --- | --- |
| Tree | Main `73e3e3225a227135adf4910373631a7c0c57f5ca`; the page and this receipt are the only changes above it |
| Controller | Local image `prefixd:attack-recipe`, digest `sha256:f32cacb4919955a856e1d40e24ec7bc1ceda0411d1782387486c80c371735e5a`, built from that tree with the repository `Dockerfile`; runtime reported `prefixd 0.30.0`, build `main 73e3e3225a22 clean` |
| Dashboard | `ghcr.io/lance0/prefixd-dashboard:main@sha256:bd0398c797c31f195723bf57576126b626bdf25f4ff26c8ead20346e941acb0b`, revision `0943de8266f9`; not under test |
| Speaker | rustbgpd 0.89.1, `ghcr.io/lance0/rustbgpd:0.89.1@sha256:4523d2ef3103273820e1b33c1a3a3b8c52fa6da203b0ae2f5f4131185502df11`, as pinned in `docker-compose.yml` |
| Peer | FRR 10.7.1, `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`, from `docker-compose.lab.yml` |
| Host | Linux 7.0.0-30-generic x86_64, Docker Compose v5.1.0 |
| Configuration | Shipped `configs/prefixd.yaml`, inventory, playbooks and correlation; PostgreSQL 18 profile from the bootstrap |

The stack used a unique Compose project name and loopback ports for nginx
(`18080`), Prometheus (`19091`) and Grafana (`13001`), with fixed container names
removed by an override outside the repository. The controller image was local,
so `up` used `--pull missing --no-build`; page commands addressed
`http://127.0.0.1:18080` instead of `http://localhost`. All other commands and
arguments matched the page. The run started at 05:59:17Z, and the stack was
removed afterwards by its project name with `down -v`.

## Results

| Step | Command | Result |
| --- | --- | --- |
| Start | `compose-bootstrap.sh env rustbgpd`, overlay in `.env`, `up`, bootstrap, FRR neighbor check | PostgreSQL 18, controller, speaker, FRR and the other services started; FRR printed `BGP state = Established`; the bootstrap created the Admin and the `fastnetmon` and operator token files with modes 0700/0600 |
| 1 | Scoped detector `POST /v1/events` | `202`, `event_id` `19fe3d9a-d668-4196-a8f6-0e48e8911ded`, `status` `accepted`, `mitigation_id` `4c38867c-b18a-461c-a56f-a4a492c42708` |
| 2 | `prefixdctl events list`, JSON event, `mitigations list --status active`, `mitigations get` | Event `outcome` `mitigated` with `outcome_mitigation_ids` naming the mitigation; rule `203.0.113.10/32`, `udp dst 53`, `police`, `5000000` bps, customer `cust_example`, playbook `udp_flood_police_first`; created 05:59:34.921209Z, expires 06:01:34.921209Z |
| 3 | `prefixdctl speaker list-routes`, FRR `show bgp ipv4 flowspec`, authenticated `GET /v1/mitigations/{id}` `jq .export_evidence` | Speaker listed `203.0.113.10/32 udp dst 53 police 5000000 bps` with the controller owner; FRR listed `to 203.0.113.10/32 proto = 17 dstp = 53`; export evidence at 05:59:55.255820999Z showed peer `192.0.2.1` `committed`, detail `in the peer's Adj-RIB-Out`, counts `committed: 1` |
| 4 | `prefixdctl mitigations extend … --ttl-seconds 600 --reason "attack continues"` | `Lifetime: extended`; previous expiry `2026-12-23T06:01:34.921209Z`, saved expiry `2026-12-23T06:09:57.405045+00:00`; match, action, rate and ID unchanged |
| 5 | `prefixdctl mitigations withdraw … --reason "attack is over"`, `mitigations get`, `speaker list-routes`, FRR table | `Withdrawn mitigation 4c38867c-…`; status `withdrawn`; speaker printed `No local FlowSpec rules observed.`; FRR printed `No BGP prefixes displayed, 0 exist` |
| 6 | `prefixdctl audit list --target-type mitigation --target-id …`, `GET /v1/ip/203.0.113.10/history`, `GET /v1/reports/incident?mitigation_id=…` | Audit listed `create` by `token:fastnetmon-…`, `extend` and `withdraw` by `token:cli-…` with the recorded reasons; history returned customer, service, one event and one withdrawn mitigation; incident report returned markdown with summary, timeline, events, mitigation, correlation and audit trail, and stated router enforcement is unobserved |
| 7, setup | Two detector events for `203.0.113.10` and `203.0.113.11`, then `docker compose stop rustbgpd` | Mitigations `7059e046-72f4-444e-b01a-1dd6490357fb` and `28204280-b998-4100-a72e-88d94216a731` active |
| 7, pending | Withdraw `7059e046-…` while the speaker was down | Exit 1: `error: withdrawal pending for 7059e046-… (operation_id ec086fa2-50db-495b-b90c-f3fa2db45493). Saved; prefixd retries until completion. Don't create the rule again. Last known status: active.` |
| 7, pending state | `mitigations list --status withdrawing`, `mitigations get` on the other rule | Row showed `active*` with `withdrawal pending since 2026-12-23T06:00:03.900663+00:00: token:cli-…: attack is over`; the other rule stayed `active` |
| 7, speaker down | `prefixdctl status`, `speaker list-routes` | `Status: degraded` with `peer_observation_failed` and `daemon_observation_failed`, `Active Mitigations: 2 (active intent; not confirmed by the router)`, `Pending withdrawals: 1`, and the `ListNeighbors` `no such socket` error; `speaker list-routes` exited 1 with `502 Bad Gateway: Local FlowSpec observation failed; inventory is unavailable` |
| 7, recovery | `docker compose start rustbgpd`, then list, get and speaker routes | At 06:00:12Z `7059e046-…` was `withdrawn`, `mitigations list --status withdrawing` printed `No mitigations found.`, `28204280-…` was `active`, and speaker routes listed only `203.0.113.11/32 udp dst 53 police 5000000 bps`; logs recorded `repairing local announcement` for `28204280-…` with `reason: "missing"` |

## Corrections found by the run

The first draft read export evidence through
`prefixdctl -f json mitigations get`. That CLI output is a typed subset that
omits `export_evidence`, so `jq .export_evidence` printed `null` even after the
controller had observed a `committed` peer. The page now reads the authenticated
API for that field. The final run above used the corrected command.

A speaker stopped within one lease interval reported `peer_observation_failed`
and `daemon_observation_failed` without `lease_renewal_failing`; the lease
reason appeared only after the speaker stayed down longer. The page now says
that the lease reason is added after a renewal fails.

## Scope

The run covers controller and speaker state, one FRR peer's BGP receipt,
withdrawal completion and recovery after a speaker restart. It does not cover
router dataplane enforcement, GoBGP, scale, browser rendering, a speaker outage
longer than the rule TTL, or an actual expiry that completes a pending
withdrawal as `expired`. The dashboard page names were taken from the running
navigation source; the pages were not exercised in a browser.
