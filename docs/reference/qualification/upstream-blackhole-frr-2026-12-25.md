# Upstream blackhole router recipe at FRR — 2026-12-25 UTC

This receipt qualifies the FRR edge and border router recipe in the
[ADR 029 amendment](../../adr/029-upstream-blackholing.md#amendment-2026-12-25-edge-router-first-and-selected-providers).
Routes were injected directly at rustbgpd 0.90.0; no prefixd code participated,
and **prefixd cannot send marked routes yet**. Every claim below is scoped to the
versions, addresses and topology listed here. It is BGP, zebra RIB and container
kernel FIB evidence inside FRR containers: no packets were forwarded, and it
says nothing about any commercial provider's acceptance, discard or stale-route
retention.

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-25T13:38:14Z, local run, Linux 7.0.0-30-generic, containerlab 0.74.3 |
| Speaker | rustbgpd 0.90.0, `ghcr.io/lance0/rustbgpd:0.90.0@sha256:59982e146b0df660442ba9402ab3276355321cba4e27d357d74ca8448c82f741` |
| Router | FRR 10.7.1, `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2` |
| Topology | [`lab/interop/rtbh-frr.clab.yml`](../../../lab/interop/rtbh-frr.clab.yml): speaker AS 64500 at 198.51.100.1; FRR edge AS 64501 at 198.51.100.2; provider A AS 64502 at 198.51.100.6; provider B AS 64503 at 198.51.100.10; unselected eBGP peer AS 64504 at 198.51.100.14; second border AS 64501 at 198.51.100.18 over iBGP; its unselected eBGP peer AS 64505 at 198.51.100.22 |
| Families | IPv4 and IPv6 unicast over IPv4 transport on every session; the speaker sets `local_ipv6_nexthop` and the edge rewrites the next hop to a static discard route |
| Provider triggers | Provider A keeps `65535:666`; provider B replaces it with its own `64503:666`; internal markers are large communities `64500:900:1` and `64500:900:2` |
| Config files | [`lab/interop/configs/rtbh/`](../../../lab/interop/configs/rtbh/) (`edge.conf`, `border2.conf`, provider and unselected receiver configs, `rustbgpd.toml`) |
| Driver | [`lab/interop/rtbh_frr.py`](../../../lab/interop/rtbh_frr.py), run through `lab/interop/run-frr.sh rustbgpd rtbh`; 18 steps passed in 79 s end to end (deploy, test, collect, destroy) |

The provider receivers carry lab-only import maps: each denies any wire route
that already has `no-export`, accepts its expected trigger, and permits
unmarked normal routes. The unselected peers have no import policy. A receiving
FRR adds `NO_EXPORT` itself after import when it accepts `65535:666`; that is
expected and is distinguished from a `no-export` on the wire by the provider's
`received-routes` view and import policy.

Every "must not arrive" assertion was made only after a fresh unmarked control
route, originated at the edge, reached that receiver (positive signal); edge
absence checks followed a fresh route from the speaker. No absence check relied
on a sleep.

## Results

| Bar | IPv4 and IPv6 evidence |
| --- | --- |
| FRR import leaves no `no-export` despite `65535:666`; second border over iBGP reaches no unselected eBGP peer | Step 05: the edge import term `RTBH-IN-V4/V6 permit 10` matched the marker and host prefix, set `community none` (dropping `65535:666` before FRR's own check) and set the static discard next hop. Edge paths had no standard communities, kept the marker, and were installed as `blackhole` in zebra and the kernel. Provider A's raw `received-routes` carried only `65535:666` (no `no-export`, no marker); its stored path carried `65535:666` and `no-export` added by its own FRR. Provider B had no route for the marker-A prefix in step 05; with its own marker in step 12 its raw and stored paths carried only `64503:666`. The edge's `advertised-routes` showed provider A's route with `65535:666` and no large community, and provider B and the unselected edge peer with no route. Border2 received the marker over iBGP as a valid path and advertised nothing to its unselected eBGP peer. |
| Each install step in order leaks nothing; no `no-export` reaches provider import; router without recipe keeps routes local | Steps 01–05 installed the ADR order: 01 with no recipe bindings, the edge received marked routes with FRR's automatic `no-export` and no eBGP peer learned them; 03 bound `RTBH-REJECT-MARKED out` on every edge eBGP peer and on border2's eBGP peer, still with no eBGP receiver; 04 bound the provider marker permits ahead of the generic reject, still suppressed by `no-export`; 05 bound the edge import term, after which only provider A learned marker A and the edge discarded it. Provider import maps never accepted a wire `no-export`. |
| One, other, or both providers each see only their communities, no marker; local blackholes stay local | Steps 05, 12, 13: marker A only reached provider A; marker B only reached provider B; markers A and B reached both providers with each receiving only its own community list and no large community. Step 11: an unmarked `65535:666` local blackhole was discarded at the edge and stayed there; no provider, unselected peer, or border2 eBGP peer received it. |
| Withdrawal and expiry remove the route at both; adding marker B leaves A's route and reaches B | Steps 15, 16 and 14: a both-markers route was present at both providers before withdrawal, then absent at the edge and all receivers after removal and a fresh speaker control route. A 3 s expiry deadline was represented by the same speaker withdrawal (no product TTL worker exists in this slice). Adding marker B to a marker-A prefix kept provider A's route and reached provider B; replacing the marker set with B alone removed provider A's route. |
| IPv6 over IPv4 session delivers the route | Step 05 and the IPv4 entries above cover IPv6 unicast delivered over the IPv4-transport session to the edge and onward to both providers; edge discard was verified in the IPv6 kernel table. Step 17 removed `local_ipv6_nexthop` from the speaker config and restarted it: a fresh IPv4 route arrived at the edge and provider A, an edge-originated IPv6 control route still reached every receiver, and the IPv6 marked route was absent at the edge and every receiver. Restoring the setting and restarting the speaker returned IPv6 delivery. |

## Negative controls

- **No recipe keeps routes local (step 01):** with all recipe bindings removed,
  the edge held the marked route with FRR's automatic `no-export`; a fresh
  unmarked control route reached every receiver, while providers, unselected
  peers and unselected2 had no marked route.
- **Skip step 1 (step 02):** binding only the edge import/discard term leaked
  the marked route to the edge's unselected eBGP peer and to both providers.
- **Remove import community removal (step 07):** leaving `65535:666` in the
  marked import term made FRR add `no-export`; provider A's route disappeared,
  and the control route still arrived.
- **Add `no-export` on marked import (step 08):** setting the marked import term
  to `community no-export` suppressed delivery to providers even though the
  export map replaces communities; the control route still arrived.
- **Drop marker match (step 06):** removing `match large-community MARKER-B`
  from provider B's permit leaked the marker-A route to provider B.
- **Remove the edge unselected reject (step 09):** unbinding
  `RTBH-REJECT-MARKED out` on the edge's unselected peer leaked the marked route
  there; rebinding restored absence.
- **Remove the border2 reject (step 10):** unbinding the reject on border2's
  eBGP peer leaked the iBGP-carried marked route to unselected2; rebinding
  restored absence.
- **Remove unmarked local `no-export` (step 11):** adding `set community none`
  to the local blackhole import term removed the automatic block and leaked the
  local blackhole to providers; restoring the term removed it again.
- **Replace instead of append (step 14):** changing a marker-A prefix to marker
  B only removed provider A's route while provider B kept it.
- **Skip withdrawal (step 15):** both providers held the route before the
  withdraw call; after the call and a fresh speaker route, the target was absent.
- **Remove `local_ipv6_nexthop` (step 17):** IPv6 delivery stopped while IPv4
  over the same session and edge-originated IPv6 export stayed up.
- **Oracle unit tests:** `python3 -m unittest discover -s lab/interop -p
  'test_*.py'` rejects wrong or extra communities (including a wire
  `no-export`), a marker on a provider path, a wrong peer, an invalid path,
  duplicate paths, missing views, an uninstalled zebra route and a non-blackhole
  kernel route.

## Behavior recorded during qualification

- **FRR 10.7.1 adds `no-export` after the input route-map.** In
  `bgpd/bgp_route.c` the input modifier runs first, then the BLACKHOLE check
  adds `NO_EXPORT`; the export NO_EXPORT filter runs before the output
  route-map. An import term that leaves `65535:666` therefore cannot be rescued
  by `set comm-list ... delete` or by an export map that replaces communities.
  Setting `community none` in the marked import term removes `65535:666` before
  FRR's check, so no `NO_EXPORT` is added and the route can leave toward its
  provider. The FRR manual says `NO_ADVERTISE` is added automatically; this
  release's source and lab output show `NO_EXPORT`.
- **The local blackhole term must stay separate.** It keeps `65535:666`, so FRR
  adds `no-export` and keeps unmarked blackholes local. The marked term must be
  matched before it; adding `no-export` on the marked term blocks provider
  delivery.
- **iBGP border IPv6 needs `next-hop-self` in the IPv6 address family.** The
  edge's IPv6 route to the iBGP border was invalid until `neighbor ...
  next-hop-self` was configured under `address-family ipv6 unicast`; the
  border then saw the edge's IPv6 link address and could evaluate its eBGP
  export guard.
- **A provider's own FRR adds `no-export` to `65535:666`.** Provider A stores
  `65535:666 no-export` after accepting a wire route with only `65535:666`;
  provider B stores only `64503:666`. The raw `received-routes` view and the
  provider import map distinguish wire attributes from the receiver's own
  addition.

## Not proven

- prefixd does not send marked routes yet. There is no `blackhole.upstreams`
  configuration, admission, quota, API or TTL worker in this slice; the lab
  injected routes directly at rustbgpd with `rbgp`, and the expiry step used a
  speaker withdrawal at a deadline as a stand-in.
- No packets were forwarded and no edge-router dataplane was measured. Zebra
  and kernel discard state are control-plane and FIB evidence only.
- Provider acceptance, provider discard, provider FIB installation, route-server
  membership and stale-route retention after session loss were not tested.
  Graceful Restart and LLGR were not configured or measured.
- Only FRR 10.7.1 is tested. The Junos recipe is a separate part of the
  delivery.
- The lab permits unmarked control routes originated at the edge for positive
  signals; the documented recipe defines the marked and local-blackhole terms
  and assumes the operator's normal policy for other routes.

## Rerun

```bash
just interop-frr-rtbh
# or:
lab/interop/run-frr.sh rustbgpd rtbh
```

The receipt lands in `target/interop/frr-rustbgpd-rtbh-<UTC stamp>/` with
`receipt.json`, `summary.md`, `commands.log`, raw per-step BGP, zebra, kernel,
received-routes and advertised-routes JSON under `frr/`, and container logs
under `logs/`. The script removes its containers and per-run secrets on exit.
CI runs the same command in the Interop workflow's RTBH job and keeps the
receipt as an artifact.
