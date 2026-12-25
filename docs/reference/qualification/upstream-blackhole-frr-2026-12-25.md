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
| Run | 2026-12-25T14:48:11Z, local run, Linux 7.0.0-30-generic, containerlab 0.74.3 |
| Speaker | rustbgpd 0.90.0, `ghcr.io/lance0/rustbgpd:0.90.0@sha256:59982e146b0df660442ba9402ab3276355321cba4e27d357d74ca8448c82f741` |
| Router | FRR 10.7.1, `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2` |
| Topology | [`lab/interop/rtbh-frr.clab.yml`](../../../lab/interop/rtbh-frr.clab.yml): speaker AS 64500 at 198.51.100.1; FRR edge AS 64501 at 198.51.100.2; provider A AS 64502 at 198.51.100.6; provider B AS 64503 at 198.51.100.10; unselected eBGP peer AS 64504 at 198.51.100.14; second border AS 64501 at 198.51.100.18 over iBGP; its unselected eBGP peer AS 64505 at 198.51.100.22 |
| Families | IPv4 and IPv6 unicast over IPv4 transport on every session; the speaker sets `local_ipv6_nexthop` and the edge rewrites the next hop to a static discard route |
| Provider triggers | Provider A keeps `65535:666`; provider B replaces it with its own `64503:666`; internal markers are large communities `64500:900:1` and `64500:900:2` |
| Policy shape | Export terms sit at the top of each operator own-prefix map on the edge and border2, with the operator's own-prefix permit after them and the implicit deny; no permit-all is used. `bgp ebgp-requires-policy` stays at the FRR 10.7.1 default (enabled), so every eBGP session has explicit inbound and outbound maps. Every non-speaker eBGP import refuses routes with an internal marker; each provider permit also matches the authorized host prefix list |
| Config files | [`lab/interop/configs/rtbh/`](../../../lab/interop/configs/rtbh/) (`edge.conf`, `border2.conf`, provider and unselected receiver configs, `rustbgpd.toml`) |
| Driver | [`lab/interop/rtbh_frr.py`](../../../lab/interop/rtbh_frr.py), run through `lab/interop/run-frr.sh rustbgpd rtbh`; 20 steps passed in 131 s end to end (deploy, test, collect, destroy; 122.4 s in the driver) |

The provider receivers carry lab-only import maps: each denies any wire route
that already has `no-export`, accepts its expected trigger, and permits
documentation prefixes; no permit-all is used. Their lab outbound maps attach
an internal marker to rogue test routes (marker B from provider A; marker A
from provider B and both unselected peers). The unselected peers have lab
import maps over documentation prefixes and the same rogue outbound map. A
receiving FRR adds `NO_EXPORT` itself after import when it accepts `65535:666`;
that is expected and is distinguished from a `no-export` on the wire by the
provider's `received-routes` view and import policy.

Every "must not arrive" assertion was made only after a fresh unmarked control
route, originated at the edge inside the operator's own prefixes, reached that
receiver; edge absence checks followed a fresh route from the speaker. No
absence check relied on a sleep.

## Results

| Bar | IPv4 and IPv6 evidence |
| --- | --- |
| FRR import leaves no `no-export` despite `65535:666`; second border over iBGP reaches no unselected eBGP peer | Step 05: the edge import term matched the marker and host prefix, set `community none` (dropping `65535:666` before FRR's own check) and set the static discard next hop. Edge paths had no standard communities, kept the marker, and were installed as `blackhole` in zebra and the kernel. Provider A's raw `received-routes` carried only `65535:666` (no `no-export`, no marker); its stored path carried `65535:666` and `no-export` added by its own FRR. Provider B had no route for marker A in step 05; with its own marker in step 14 its raw and stored paths carried only `64503:666`. The edge's `advertised-routes` showed provider A with `65535:666` and no marker, and provider B and the unselected edge peer with no route. Border2 received the marker over iBGP as a valid path and advertised nothing to unselected2. |
| Each install step in order leaks nothing; no `no-export` reaches provider import; router without recipe keeps routes local | Steps 01–05 used the operator's own maps at baseline: the edge received marked routes with FRR's automatic `no-export` and no eBGP peer learned them. Step 03 bound the import guard on every non-speaker eBGP session; step 04 added the provider marker/host permits; step 05 bound the trusted speaker import term. Provider import maps never accepted a wire `no-export`. |
| Export terms at the top of the operator's own outbound map; no permit-all or replacement binding; an unmarked route outside the operator's prefixes reaches no provider or peer, on the edge and border2 | Step 11: an unmarked route outside `203.0.113.0/24` / `2001:db8:113::/48` originated at the edge was absent at every receiver and from edge advertised-routes to every peer; the equivalent route originated at border2 was absent at unselected2. Positive control routes inside the operator prefix reached every receiver. Control: rebinding an open-permit temporary map as a replacement leaked the edge outside route to provider A and the unselected peer, and rebinding it on border2 leaked the border2 outside route to unselected2. |
| Every non-speaker eBGP import refuses marked routes; each provider permit also matches the host prefix list; a marked route from a provider or unselected peer, inside or outside customer space, is not exported as a blackhole | Step 12: all four non-speaker eBGP sessions sent four marked routes each (16 total, IPv4/IPv6, inside and outside customer space): `unselected`, `provider-b` and `provider-a` (marker B) toward the edge, and `unselected2` (marker A) toward `border2`. Sender `advertised-routes` showed the marker; the guarded router's `received-routes` showed the prefix arrived, while its BGP table had no path (guard refused it); every receiver except the sender had no route. Controls: removing each session's own inbound guard alone (one session at a time, keeping the other three guarded) made all four of that session's routes appear in its router's BGP table and leaked its two inside-customer-block routes to the marked provider (`provider-a` with `65535:666` for `unselected`, `provider-b` and `unselected2` via iBGP; `provider-b` with `64503:666` for `provider-a`), while the other three sessions stayed guarded; restoring each guard returned absence. Also dropping provider A's host-prefix match leaked `unselected`'s two outside-customer-block routes to `provider-a` as blackholes with `65535:666`. |
| One, other, or both providers each see only their communities, no marker; local blackholes stay local | Steps 05, 14, 15: marker A only reached provider A; marker B only reached provider B; markers A and B reached both providers with each receiving only its own community list and no large community. Step 13: an unmarked `65535:666` local blackhole was discarded at the edge and stayed there; no provider, unselected peer, or border2 eBGP peer received it. |
| Withdrawal and expiry remove the route at both; adding marker B leaves A's route and reaches B | Steps 17, 18 and 16: a both-markers route was present at both providers before withdrawal, then absent at all receivers and absent across BGP, zebra and the kernel on the edge (`classify_discard` returned `absent`, with BGP, zebra and kernel JSON saved beside the receiver views) after removal and a fresh speaker control route. A 3 s expiry deadline was represented by the same speaker withdrawal (no product TTL worker exists in this slice). Adding marker B to a marker-A prefix kept provider A's route and reached provider B; replacing the marker set with B alone removed provider A's route. |
| IPv6 over IPv4 session delivers the route | Step 05 and the other IPv4 entries cover IPv6 unicast delivered over the IPv4-transport session to the edge and onward to both providers; edge discard was verified in the IPv6 kernel table. Step 19 removed `local_ipv6_nexthop` from the speaker config and restarted it: a fresh IPv4 route arrived at the edge and provider A, an edge-originated IPv6 control route still reached every receiver, and the IPv6 marked route was absent at the edge and every receiver. Restoring the setting and restarting the speaker returned IPv6 delivery. |

## Negative controls

- **No recipe terms (step 01):** with the operator's own maps bound and no
  RTBH terms, the edge held the marked route with FRR's automatic `no-export`;
  a fresh unmarked control route reached every receiver, while eBGP receivers
  had no marked route.
- **Skip step 1 (step 02):** binding only the edge speaker import/discard term
  with the operator's own outbound maps leaked the marked route to the edge's
  unselected eBGP peer and both providers.
- **Remove import community removal (step 07):** leaving `65535:666` in the
  marked import term made FRR add `no-export`; provider A's route disappeared,
  and the control route still arrived.
- **Add `no-export` on marked import (step 08):** setting the marked import term
  to `community no-export` suppressed delivery to providers even though the
  export map replaces communities; the control route still arrived.
- **Drop marker match (step 06):** removing `match large-community MARKER-B`
  from provider B's permit leaked the marker-A route to provider B.
- **Remove the edge unselected reject (step 09):** rebinding the edge's
  unselected outbound map to the operator's own-prefix map without the marker
  guard leaked the marked route there; rebinding the guarded map restored
  absence.
- **Remove the border2 reject (step 10):** rebinding border2's eBGP map to its
  operator own-prefix map without the marker guard leaked the iBGP-carried
  marked route to unselected2; rebinding the guarded map restored absence.
- **Open-permit replacement (step 11):** a temporary replacement outbound map
  with a permit-all term leaked the outside-own-prefix control route to
  provider A, the unselected peer, and (on border2) unselected2; restoring the
  term-carrying own-prefix maps restored absence.
- **Remove each inbound guard individually and drop the prefix match (step 12):**
  removing only one session's inbound guard at a time (`unselected`,
  `provider-b`, `provider-a` on the edge; `unselected2` on `border2`) caused
  all four of that session's marked routes to enter its router's BGP table and
  leaked its two inside-customer-block routes to the marked provider
  (`provider-a` with `65535:666`, or `provider-b` with `64503:666` for
  `provider-a`), while the other three sessions stayed guarded; restoring each
  guard dropped them again. Also removing provider A's host-prefix match leaked
  `unselected`'s two outside-customer-block routes to `provider-a` as
  blackholes with `65535:666`; restoring both dropped them again.
- **Remove unmarked local `no-export` (step 13):** adding `set community none`
  to the local blackhole import term removed the automatic block and leaked the
  local blackhole to providers; restoring the term removed it again.
- **Replace instead of append (step 16):** changing a marker-A prefix to marker
  B only removed provider A's route while provider B kept it.
- **Skip withdrawal (step 17):** both providers held the route before the
  withdraw call; after the call and a fresh speaker route, BGP, zebra and the
  kernel on the edge and all receivers showed the target absent.
- **Remove `local_ipv6_nexthop` (step 19):** IPv6 delivery stopped while IPv4
  over the same session and edge-originated IPv6 export stayed up.
- **Oracle unit tests:** `python3 -m unittest discover -s lab/interop -p
  'test_*.py'` (62 tests) rejects wrong or extra communities (including a wire
  `no-export`), a marker on a provider path, a wrong peer, an invalid path,
  duplicate paths, missing views, an uninstalled zebra route, a non-blackhole
  kernel route, and removal checks where only the kernel, only zebra or only
  BGP still holds the route.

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
- **FRR 10.7.1 defaults `bgp ebgp-requires-policy` to enabled in the
  traditional profile.** The lab drops all `no bgp ebgp-requires-policy`
  overrides and gives every eBGP neighbor explicit inbound and outbound maps;
  sessions and routes work with the default.
- **Import marker guard: deny, not marker deletion.** FRR supports deleting
  matched large communities with `set large-comm-list ... delete`, but that
  accepts the route into the RIB; the operator's own outbound terms could then
  announce it normally, and another policy could still match it. The recipe's
  `deny` term at the top of the inbound map refuses the route before selection
  and is fail-closed.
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
  signals and maps its receiver oracles to documentation prefixes; the
  documented recipe defines the mapping and blackhole terms, and the operator's
  existing inbound and outbound terms follow them.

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
