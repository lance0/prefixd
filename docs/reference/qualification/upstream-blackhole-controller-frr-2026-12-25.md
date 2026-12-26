# Upstream blackholes from prefixd to FRR — 2026-12-25 UTC

After a silent break between rustbgpd and the edge, an Admin withdrew the
blackhole through prefixd. The API call finished in 0.027 s. With Graceful
Restart (GR) on, the edge noticed the lost session after 14.8 s but kept the
route for another 120 s. Both provider routers still had the route until about
135 s after the break. With GR off on that speaker neighbor, the edge and both
providers lost the route within 15.2 s.

The speaker's session state did not tell the operator when the route was gone.
In both runs rustbgpd first reported `Idle` at about 30 s. By then the route
was gone with GR off and still present with GR on.

A repeat with rustbgpd 0.90.2 and the controller from `317ff48b`, GR on, passed
12 of 12 steps at 2026-12-26T02:39:18Z. A repeat with rustbgpd 0.90.3 and the
controller image from `72390cee`, GR on, passed all 17 steps of the driver at
`0887f156` at 2026-12-26T13:46:02Z. The times below are from the 0.90.1 runs.

## Setup

| Item | Value |
| --- | --- |
| Runs | 2026-12-25T23:46:06Z, GR on (default), 314 s; 2026-12-25T23:53:59Z, `graceful_restart = false` on the speaker's edge neighbor, 204 s. Both passed 12 of 12 steps. |
| Controller | prefixd and prefixdctl from `c857de09` over the 0.31.1 runtime image, PostgreSQL 16. The version string alone (`0.31.1`) does not identify the tested code. |
| Speaker and routers | rustbgpd 0.90.1, FRR 10.7.1, containerlab 0.74.3, Linux 7.0.0-30-generic |
| Topology | The [FRR recipe lab](upstream-blackhole-frr-2026-12-25.md#setup) plus the [controller and database](../../../lab/interop/configs/rtbh/controller.yml). IPv4 and IPv6 unicast over IPv4 transport. The edge peers with A, B, an unselected neighbor and a second border over iBGP. That border has its own unselected eBGP neighbor. |
| Driver | [`rtbh_prefixd_frr.py`](../../../lab/interop/rtbh_prefixd_frr.py) at `9368adec8b`, [lab settings](../../../lab/interop/configs/rtbh/prefixd.yaml), enforced mode, 60 s injection lease, 5 s reconciliation interval |

An Admin created each blackhole through `POST /v1/mitigations`. The driver
checked the speaker's local route, the edge's BGP table, zebra RIB and kernel
discard route, and the receivers' BGP tables. Pre-import `received-routes`
checks at eBGP receivers caught exports even if an import filter rejected them.
A fresh unmarked route from the edge checked reachability before absence tests.

## Results and controls

| Case | Result in both runs | Control |
| --- | --- | --- |
| A only, IPv4 and IPv6 | A received `65535:666` without a marker. B and both unselected neighbors received nothing. | A separate live run with the markers swapped failed at step 02: the speaker held `64500:900:2` instead of `64500:900:1`. |
| Both providers and local only | A received `65535:666` and B received `64503:666`, each without markers. The guarded iBGP link carried both markers. No external neighbor received the local blackhole. | The local route still installed a discard at the edge. Unit controls rejected a missing B marker and a wrong provider selection. |
| Withdrawal and TTL | Operator withdrawal and a 20 s TTL each removed a previously observed route from the speaker, edge and receivers. | A live route failed the absence check. A missing speaker view did not count as an empty RIB. |
| Refusals | Operator token `403`; unknown provider and missing confirmation `400`; owned address outside A's prefixes and 3,601 s TTL `422`. No route appeared. | The local TTL cap was 7,200 s. An Admin request with the exact confirmation for untested B succeeded. |
| Detector overlap | A ban for the same host blackhole returned `covered`; unban returned `rule_kept`. The ID, expiry, route and providers stayed the same. | A separate UDP/53 police playbook created a distinct FlowSpec rule. The [tested playbook](../../../lab/interop/configs/rtbh/playbooks.yaml) selects a host blackhole. |
| Controller and speaker restarts | The route kept its attributes through a controller restart. After a speaker restart, prefixd restored both markers and both providers received their own communities again. | The repair counter increased and the audit recorded `created` twice for the same ID. A stale counter or one add failed the unit check. |
| Controller stopped | With BGP sessions up, the route disappeared from all four views within 60 s. | With the controller left renewing, the separate lease control failed at 90 s at the speaker, edge, A and B. |
| Session loss and recovery | A route created during administrative shutdown arrived after reconnect. Neither silent cut brought the withdrawn route back on reconnect. | After each silent cut the driver checked absence on reconnect and again after a fresh API blackhole reached both providers. |

## Session loss and withdrawal

The silent cuts dropped TCP port 179 in both directions on one edge link,
leaving carrier and the speaker API up. The driver withdrew the route as soon
as the filters were in place. Both links negotiated a 30 s hold time. The GR
setting below applies only to the speaker's neighbor, not the provider session.

Times are seconds from filter installation. Session columns show the first
sample outside `Established`. Route columns show the first sample without the
route. The far end is rustbgpd for the first two rows and A for the last two.

| Cut | Speaker GR | Withdrawal complete | Edge session | Far-end session | Edge route gone | A route gone | B route gone |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Speaker to edge | On | 0.027 | 14.769 | 29.865 | 134.726 | 134.781 | 134.835 |
| Speaker to edge | Off | 0.020 | 14.932 | 29.979 | 15.137 | 15.194 | 14.377 |
| Edge to A | On | 0.020 | 8.212 | 30.287 | 0.328 | 30.350 | 0.434 |
| Edge to A | Off | 0.028 | 7.887 | 30.098 | 0.360 | 30.154 | 0.478 |

On the speaker link, FRR reported `receivedRestartTimer` of 120 s with GR on
and 0 s with GR off. Its own configured restart timer was 120 s in both runs.
The hold timer was already running when the cut began. The edge retained the
route for the remainder of that timer plus the received restart time with GR
on. On the provider link, A kept the route for about 30 s while B lost it in
under half a second in both runs.

Administrative shutdown gave a different result. With a BGP notification,
the first absence samples at A and B came at 0.299 and 0.213 s with GR on,
and 0.303 and 0.220 s with GR off, measured from the shutdown command.

## Controller stop with sessions up

Seconds from the start of controller termination to first observed absence:

| Speaker GR | Speaker | Edge | A | B |
| --- | ---: | ---: | ---: | ---: |
| On | 59.130 | 59.274 | 59.330 | 59.385 |
| Off | 59.243 | 59.401 | 58.643 | 58.685 |

The lease limits how long rustbgpd retains local intent without renewal. It
does not bound stale routes at disconnected routers.

## Not proven

- Two silent-loss runs per setting, FRR only. No test traffic, real transit
  provider, provider discard or forwarding-plane measurement. The silent cuts
  used IPv4 host routes. These results do not qualify other routers or LLGR.
- The driver sampled nodes in sequence with 0.5 s between polling rounds plus
  command time. Differences within a round do not establish event order.
  Snapshots cannot exclude a transient between reads or predict worst-case
  retention on another network.

## Rerun

With the controller image built from the checkout and tagged `prefixd:interop`:

```bash
lab/interop/run-frr.sh rustbgpd rtbh-prefixd
RTBH_NO_GR=1 lab/interop/run-frr.sh rustbgpd rtbh-prefixd
# Expected failure: the controller keeps renewing for the whole observation.
RTBH_LEASE_CONTROL=1 lab/interop/run-frr.sh rustbgpd rtbh-prefixd
```

The original second run changed the speaker neighbor setting directly. The
switch applies the same change to the per-run copy. The subsequent timing
check allows the edge one negotiated hold time plus the received restart time
and 3 s for sampling. It checks an upper bound, not a minimum retention time.
With the switch and that check (`d23c3d0b`), both settings passed again,
12 of 12 steps each: the edge lost the route 134.766 s after the cut with GR on
and 13.565 s with GR off.
CI sets `RTBH_SKIP_TIMINGS=1` and omits the outage and lease measurements.
The [runner](../../../lab/interop/run-frr.sh) saves `receipt.json`, raw views
and logs in `target/interop/frr-rustbgpd-rtbh-prefixd-<UTC stamp>/`.
