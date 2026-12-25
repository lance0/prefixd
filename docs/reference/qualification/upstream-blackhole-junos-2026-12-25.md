# Upstream blackhole router recipe at Junos — 2026-12-25 UTC

This receipt qualifies the Junos edge and border router recipe in the
[ADR 029 amendment](../../adr/029-upstream-blackholing.md#amendment-2026-12-25-edge-router-first-and-selected-providers)
and [Vendor compatibility](../vendors.md#juniper-junos--guarded-upstream-blackhole-recipe).
Routes were injected directly at rustbgpd 0.90.1; no prefixd code participated,
and **prefixd cannot send marked routes yet**. Every claim below is scoped to the
versions, addresses and topology listed here. It is control-plane, routing-table
and forwarding-table evidence on one virtual router running Junos 25.4R1.12: no
packets were forwarded, no MX hardware was tested, and it says nothing about any
commercial provider's acceptance, discard or stale-route retention.

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-25T18:16:52Z, local run, Linux 7.0.0-30-generic; 16 steps passed in 660.6 s (every published Junos block extracted directly from `docs/reference/vendors.md`) |
| Speaker | rustbgpd 0.90.1, AS 64500 at 198.51.100.1 and on-link IPv6 2001:db8:10::1 (`local_ipv6_nexthop`) |
| Edge router | One virtual router running Junos 25.4R1.12 (model `vmx`), AS 64501, router ID 198.51.100.2 |
| Peer routers | FRR 10.7.1 peers: provider A (AS 64502, 198.51.100.6 / 2001:db8:11::2), provider B (AS 64503, 198.51.100.10 / 2001:db8:12::2), unselected eBGP peer (AS 64504, 198.51.100.14 / 2001:db8:13::2), iBGP border2 (AS 64501, 198.51.100.18 / 2001:db8:14::2), and border2's unselected eBGP peer (AS 64505, 198.51.100.22 / 2001:db8:15::2) |
| Families | IPv4 and IPv6 unicast over one IPv4 eBGP session from the speaker; native IPv4 and IPv6 sessions from the edge to provider A, provider B, unselected peer and border2, and from border2 to unselected2 |
| Provider triggers | Provider A keeps `65535:666`; provider B replaces it with `64503:666`; internal markers are `large:64500:900:1` and `large:64500:900:2` |
| Policy shape | Recipe policies chain ahead of `OPERATOR-IN`, `OPERATOR-OUT`, `OPERATOR-IBGP-OUT` and `PREFIXD-IN` via `set` and `insert ... before ...`, keeping `PREFIXD-RTBH-GUARD-OUT` behind `PREFIXD-RTBH-TO-PROVIDER-*` and behind optional `PREFIXD-RTBH-IBGP-OUT`; no replacement binding and no accept-all term are used |

The provider receivers carry lab-only import maps: each refuses any wire route
that already carries `no-export`, accepts its expected trigger and permits
documentation prefixes with no permit-all term. Their lab outbound maps attach
an internal marker to rogue test routes (`64500:900:2` from provider A;
`64500:900:1` from provider B and both unselected peers). A receiving FRR adds
`no-export` itself after import when it accepts `65535:666`; pre-import
`received-routes` and the provider import map distinguish wire attributes from
that receiver addition.

Every "must not arrive" assertion at a receiver reads both its BGP table and its
pre-import `received-routes` view, where FRR lists a filtered prefix key with an
empty entry. Every receiver absence check ran only after a fresh unmarked static
probe route, originated at the Junos edge inside `203.0.113.0/24` or
`2001:db8:113::/48`, reached every receiver; post-withdrawal edge absence checks
also followed a fresh speaker probe route. No absence check relied on a sleep.

## Results

| Bar | IPv4 and IPv6 evidence |
| --- | --- |
| Marker A reaches only provider A with exact communities and no markers; same for B and for both | Steps 05, 06 and 13: marker A (`203.0.113.50/32`, `2001:db8:113::50/128`) reached only provider A, with wire `received-routes` carrying only `65535:666` (no `64500:666`, no `no-export`, no large communities) and `advertising-protocol` matching; provider B, unselected and unselected2 were absent in both table and `received-routes`. Marker B (`203.0.113.51/32`, `2001:db8:113::51/128`) reached only provider B with wire and stored `64503:666` and no markers; provider A, unselected and unselected2 were absent. Both markers (`203.0.113.52/32`, `2001:db8:113::52/128`) reached both providers, each with only its own community and no markers; unselected and unselected2 were absent. |
| No marker stays local; iBGP guarded by default; optional iBGP permit isolates unselected peers | Step 12: an unmarked `65535:666` blackhole (`203.0.113.53/32`, `2001:db8:113::53/128`) fell through `PREFIXD-RTBH-IN` to `PREFIXD-IN`, installed `Discard` / `dscd` with `no-export`, and was absent in table and `received-routes` at provider A, provider B, unselected and unselected2. Step 05: with step 1's `PREFIXD-RTBH-GUARD-OUT` active on `IBGP`, border2 stayed absent even after step 3. Step 06: installing the optional `PREFIXD-RTBH-IBGP-OUT` ahead of `PREFIXD-RTBH-GUARD-OUT` delivered authorized marked host routes to border2 while border2's eBGP guard blocked them from unselected2; step 09 confirmed Junos `PREFIXD-RTBH-GUARD-OUT` blocked reverse iBGP marked routes from border2 toward unselected. |
| Edge discards the address locally | Steps 05, 12 and 13: active routes in `inet.0` and `inet6.0` showed `Next hop type: Discard`, and `show route forwarding-table` showed `dscd` for both IPv4 and IPv6. Step 13 control: removing `next-hop discard` cleared `dscd` from the forwarding table; restoring it returned `dscd`. |
| Marked routes from non-speaker eBGP peers refused at import; invalid speaker routes refused | Step 11: all four non-speaker eBGP sessions sent four marked routes each (16 total, IPv4 and IPv6, inside and outside customer space). Junos hid all 12 peer routes with `Hidden reason: Rejected by import policy`, border2 refused unselected2's four, and no other peer learned them. Speaker routes outside customer space (`192.0.2.80/32`, `2001:db8:200::80/128`) and non-host routes inside customer space (`203.0.113.128/25`, `2001:db8:113:8000::/64`) were all hidden with `Hidden reason: Rejected by import policy` and absent at every receiver. |
| Recipe sits on top of existing export policy without replacing or widening it; no accept-all | Step 10: unmarked outside-prefix routes (static `192.0.2.100/32`, `2001:db8:200::100/128` on the edge and eBGP-learned `192.0.2.102/32`, `2001:db8:200::102/128` from unselected) were absent at all non-originating receivers while positive probes inside customer space arrived. Chaining `export [ PREFIXD-RTBH-TO-PROVIDER-A PREFIXD-RTBH-GUARD-OUT OPERATOR-OUT ]` kept `OPERATOR-OUT`'s `reject-all` intact. |
| Install order, read-back line counts and neighbor chains verified; adding marker B keeps A | Steps 01, 03, 04, 05 and 06: each published block extracted from `vendors.md` produced the documented `show \| display set \| match` line count (15, 29/43, 61, 74), passed `commit check` with zero warnings (output saved), showed `rollback pending` under `commit confirmed 10` before explicit `commit`, and matched `show bgp neighbor` effective policy order. Step 13: re-injecting `203.0.113.54/32` and `2001:db8:113::54/128` with markers A and B kept provider A's route and delivered it to provider B; replacing with marker B alone removed it from provider A. |
| `defaults ebgp no-policy reject` and `remove-private` verified | Step 14: with `defaults ebgp no-policy receive reject` and `advertise reject`, an unconfigured eBGP session refused both directions (`Hidden reason: Rejected by import policy` inbound, empty outbound), and binding only `PREFIXD-RTBH-GUARD-IN` / `PREFIXD-RTBH-GUARD-OUT` kept both directions closed, while removing `defaults` caused the same guard-only bindings to accept and advertise unmarked routes. Switching the speaker to private AS 64512 showed `AS path: [64501] 64512 I` without `remove-private` and `AS path: [64501] I` with `set protocols bgp group PROVIDER-A remove-private`. |
| Withdrawal and speaker session loss remove routes everywhere | Step 15: after explicit withdrawal (`203.0.113.55/32`, `2001:db8:113::55/128`) and fresh speaker and edge probes, both prefixes were absent from Junos `inet.0`/`inet6.0`, the forwarding table and every receiver's table and `received-routes`. Stopping the speaker container (`203.0.113.56/32`, `2001:db8:113::56/128`) dropped the speaker session and removed both prefixes from Junos RIB, forwarding table and all receivers; restarting the speaker restored the session. |
| IPv6 over IPv4 session delivers the route | Steps 05 and 15: IPv6 unicast routes traveled over the IPv4 speaker session (`local_ipv6_nexthop` set to `2001:db8:10::1`), installed `dscd` in `default.inet6`, and reached provider A over IPv6 eBGP. |
| Per-step literal rollback and clean re-apply from `vendors.md` | Step 16: each of the four published rollback blocks ran in its own `commit check` and `commit` with zero warnings (all four outputs saved), verifying `show bgp neighbor` reverted one layer at a time (`IBGP`, `PREFIXD`, `PROVIDER-A`/`PROVIDER-B`, then all guards). `show configuration \| display set \| match "PREFIXD-RTBH\|PREFIXD-MARKER\|PREFIXD-PROVIDER"` printed nothing and baseline local-only behavior returned. Re-applying all extracted blocks passed `commit check` with zero warnings and restored delivery. |

### Raw CLI excerpts from the passing run

Edge RIB and forwarding table after step 3 (step 05 capture, IPv4 and IPv6):

```text
203.0.113.50/32 (1 entry, 1 announced)
TSI:
KRT in-kernel 203.0.113.50/32 -> {}
Page 0 idx 0, (group PROVIDER-A type External) Type 1 val 0x9d25720 (adv_entry)
   Advertised metrics:
     Flags: Nexthop Change
     Nexthop: Self
     AS path: [64501] 64500 I
     Communities: 65535:666
...
        *BGP    Preference: 170/-101
                Next hop type: Discard, Next hop index: 0
                Source: 198.51.100.1
                AS path: 64500 I
                Communities: 64500:666 large:64500:900:1

Destination        Type RtRef Next hop           Type Index    NhRef Netif
203.0.113.50/32    user     0                    dscd       34     2
2001:db8:113::50/128 user     0                  dscd       42     3
```

Refused rogue peer route (`203.0.113.71/32` from unselected AS 64504) and
refused outside-block speaker route (`192.0.2.80/32` from speaker AS 64500)
from step 11:

```text
203.0.113.71/32 (1 entry, 0 announced)
                Source: 198.51.100.14
                AS path: 64504 I
                Communities: large:64500:900:1
                Hidden reason: Rejected by import policy

192.0.2.80/32 (1 entry, 0 announced)
                Source: 198.51.100.1
                AS path: 64500 I
                Communities: 64500:666 65535:666 large:64500:900:1
                Hidden reason: Rejected by import policy
```

`remove-private` on `PROVIDER-A` with private speaker AS `64512` (step 14,
enabled then removed):

```text
* 203.0.113.50/32 (1 entry, 1 announced)
 BGP group PROVIDER-A type External
     AS path: [64501] I
     Communities: 65535:666

* 203.0.113.50/32 (1 entry, 1 announced)
 BGP group PROVIDER-A type External
     AS path: [64501] 64512 I
     Communities: 65535:666
```

## Negative controls

Each control below removed or altered one named policy, term or setting,
verified that the matching check failed, and restored it to green:

- **Skip step 1 (step 02):** installing `PREFIXD-RTBH-IN` without
  `PREFIXD-RTBH-GUARD-OUT` leaked marked IPv4 and IPv6 routes to unselected,
  provider A and provider B carrying `64500:900:1`.
- **Remove `PREFIXD-RTBH-GUARD-OUT` behind `PREFIXD-RTBH-TO-PROVIDER-B` (step 07):**
  deleting `PREFIXD-RTBH-GUARD-OUT` from `group PROVIDER-B export` leaked
  marker-A routes to provider B carrying `64500:666` and `large:64500:900:1`;
  restoring it ahead of `OPERATOR-OUT` cleared them.
- **Drop marker match on provider B (step 07):** deleting
  `from community PREFIXD-MARKER-B` from `PREFIXD-RTBH-TO-PROVIDER-B` leaked
  marker-A routes to provider B rewritten with `64503:666`; restoring it
  cleared them.
- **Wire `no-export` leak toward provider A (step 08):** prepending a temporary
  export policy `LAB-NOEXPORT-OUT` setting `community set PREFIXD-NO-EXPORT`
  for `203.0.113.59/32` and `2001:db8:113::59/128` left provider A's BGP table
  empty for those prefixes (filtered by provider A's import map), while
  pre-import `received-routes` listed both prefix keys and failed the absence
  check; withdrawing the prefixes and removing the temporary policy restored
  both views to absent for `203.0.113.59/32` and `2001:db8:113::59/128`.
- **Add `no-export` on marked import (step 08):** adding
  `community add PREFIXD-NO-EXPORT` to `PREFIXD-RTBH-IN` suppressed eBGP
  delivery to provider A even though `PREFIXD-RTBH-TO-PROVIDER-A` runs
  `community set PREFIXD-PROVIDER-A`; removing it restored provider A delivery.
- **Remove edge unselected export guard (step 09):** deleting
  `PREFIXD-RTBH-GUARD-OUT` from `group UNSELECTED export` leaked marked routes
  to unselected; restoring it cleared them.
- **Remove border2 FRR outbound guard and Junos reverse-iBGP guard (step 09):**
  switching only border2's FRR outbound route-map on `unselected2` from
  `RTBH-OWN-OUT` to `OPERATOR-OWN-OUT` (keeping its inbound guard active)
  leaked iBGP-carried marked routes to unselected2. Originating a marked route
  on border2 over iBGP to Junos confirmed Junos's `PREFIXD-RTBH-GUARD-OUT` on
  `UNSELECTED` blocked it, and deleting that guard leaked the iBGP-carried
  route to unselected; restoring it cleared it.
- **Replace export policy or add accept-all (step 10):** binding
  `PREFIXD-RTBH-TO-PROVIDER-A` alone without `PREFIXD-RTBH-GUARD-OUT` and
  `OPERATOR-OUT` triggered Junos's BGP default accept-all export and leaked
  eBGP-learned outside-prefix routes (`192.0.2.102/32`, `2001:db8:200::102/128`)
  to provider A. Changing `OPERATOR-OUT`'s `term reject-all` to `then accept`
  leaked both static and eBGP outside-prefix routes; restoring the chain and
  `then reject` cleared them.
- **Remove each non-speaker inbound guard individually (step 11):**
  deleting `PREFIXD-RTBH-GUARD-IN` from one Junos group at a time
  (`UNSELECTED`, `PROVIDER-B`, `PROVIDER-A`), and switching only border2's FRR
  inbound route-map on `unselected2` from `RTBH-GUARD-IN` to `OPERATOR-IN`
  (keeping border2's outbound guard active), leaked that session's
  inside-customer-block marked routes to the target provider while
  outside-customer-block routes from every one of the four sessions (including
  `unselected2`) remained blocked by the provider `route-filter`.
- **Remove `UNSELECTED` import guard and provider A `route-filter` together (step 11):**
  deleting `PREFIXD-RTBH-GUARD-IN` from `group UNSELECTED import` together with
  the `route-filter` lines in `PREFIXD-RTBH-TO-PROVIDER-A` leaked `unselected`'s
  outside-block routes (`192.0.2.71/32`, `2001:db8:200::71/128`) to provider A
  with `65535:666`; restoring both returned `Rejected by import policy` and
  provider A absence.
- **Drop `route-filter` in `PREFIXD-RTBH-IN` (step 11):** deleting the
  `route-filter` lines in `PREFIXD-RTBH-IN` caused Junos to accept and discard
  the speaker's outside-block and non-host routes (`192.0.2.80/32`,
  `203.0.113.128/25`, `2001:db8:200::80/128`, `2001:db8:113:8000::/64`);
  restoring them returned `Rejected by import policy`.
- **Remove `no-export` on unmarked local blackhole (step 12):** deleting
  `community add PREFIXD-NO-EXPORT` from `PREFIXD-IN` leaked unmarked local
  blackholes to provider A and unselected; restoring it returned eBGP absence.
- **Remove `next-hop discard` on marked import (step 13):** deleting `next-hop`
  from `PREFIXD-RTBH-IN` cleared `dscd` from the Junos forwarding table;
  restoring `next-hop discard` returned `dscd`.
- **Replace instead of append markers (step 13):** updating a dual-marked
  prefix to marker B alone removed provider A's route while provider B kept it.
- **Remove `defaults ebgp no-policy` with guard-only bindings (step 14):**
  deleting `protocols bgp defaults` while `UNSELECTED` carried only
  `PREFIXD-RTBH-GUARD-IN` / `PREFIXD-RTBH-GUARD-OUT` switched unmarked inbound
  and outbound routes from rejected to accepted/advertised.
- **Remove `remove-private` with private speaker AS 64512 (step 14):**
  deleting `remove-private` from `PROVIDER-A` restored `64512` in the
  advertised AS path (`[64501] 64512 I`).
- **Skip withdrawal and drop speaker session (step 15):** both providers held
  the routes before withdrawal and before stopping the speaker; both removal
  paths cleared Junos RIB/FIB and all receivers.
- **Remove `local_ipv6_nexthop` (step 15):** restarting the speaker without
  `local_ipv6_nexthop` suppressed IPv6 marked delivery at Junos and all
  receivers while IPv4 marked delivery over the same session and edge-originated
  IPv6 control routes stayed up; restoring the setting returned IPv6 delivery.

## Behavior recorded during qualification

- **Junos 25.4R1.12 does not add `no-export` automatically on `65535:666`.**
  Step 12 confirmed that removing `community add PREFIXD-NO-EXPORT` from
  `PREFIXD-IN` allowed unmarked `65535:666` routes to export over eBGP.
- **Import `no-export` blocks eBGP export even when export runs `community set`.**
  Step 08 confirmed on Junos 25.4R1.12 that a route carrying `no-export` in
  `inet.0`/`inet6.0` is withheld from eBGP peers before export policy runs,
  matching the operator report noted in ADR 029.
- **`community set` clears both standard and large communities.** In steps 05
  and 13, `then community set PREFIXD-PROVIDER-A` (or `B`) removed both
  `64500:666` and all `large:64500:900:*` markers from `advertising-protocol`
  and from receiver pre-import `received-routes`.
- **Deleting `65535:666` in `PREFIXD-RTBH-IN` keeps mixed-vendor iBGP clean.**
  Removing `PREFIXD-BLACKHOLE` on marked speaker import prevented FRR 10.7.1 on
  `border2` from attaching automatic `no-export` to iBGP-learned marked routes.
- **BGP default export in Junos is accept for active BGP routes, unless
  `defaults ebgp no-policy` is set to `reject`.** Step 10 confirmed that
  binding `PREFIXD-RTBH-TO-PROVIDER-A` alone exported unrelated eBGP routes to
  provider A under the default `accept` mode; step 14 confirmed that under
  `defaults ebgp no-policy receive/advertise reject`, binding only
  `PREFIXD-RTBH-GUARD-IN`/`OUT` kept unmatched routes rejected in both
  directions.
- **`show | display set` expands bracketed community lists onto one line per
  member.** Step 03–06 read-backs printed 15, 29/43, 61 and 74 lines matching
  `PREFIXD-RTBH|PREFIXD-MARKER|PREFIXD-PROVIDER`, and every `commit check`
  passed with zero warnings.
- **`commit check` confirms a pending `commit confirmed`.** Verified on Junos
  25.4R1.12 before the main run: `rollback pending` in `show system commit`
  cleared immediately upon `commit check`.
- **`show route ... extensive` prints advertised metrics in `TSI:` above `*BGP`.**
  When checking that a route in `inet.0`/`inet6.0` carries no `no-export`,
  inspect the `Communities:` line under `*BGP`, not the `TSI:` header.

## Not proven

- prefixd does not send marked routes yet. No `blackhole.upstreams`
  configuration, admission, quota, API or TTL worker was run; routes were
  injected directly at rustbgpd.
- Expiry was not tested with a TTL worker; explicit speaker withdrawal and
  speaker session loss were tested as the route-removal paths instead.
- `commit confirmed` automatic rollback on timer expiry was not tested; each
  install step ran `commit confirmed 10`, confirmed `rollback pending` in
  `show system commit`, and confirmed with `commit`.
- FlowSpec on the same speaker session was not tested in this run; the lab
  negotiated IPv4 and IPv6 unicast only, without FlowSpec rules alongside
  marked blackholes on `PREFIXD-IN`.
- `term reject-marked` inside `PREFIXD-RTBH-IN` was not removed in a standalone
  negative control because `PREFIXD-IN` also ends in `term reject-all then reject`.
- No packets were forwarded and no dataplane rate or drop behavior was measured.
  `Next hop type: Discard` and `dscd` are routing-table and forwarding-table
  evidence on a virtual router only.
- No physical Juniper MX hardware, line-card PFE, TCAM or scale was tested.
- Commercial provider acceptance, provider discard, route-server membership and
  stale-route retention under Graceful Restart or LLGR were not tested.
- All policies were set on BGP groups in the main routing instance. Policies on
  single neighbors, globally under `protocols bgp`, under `family <nlri>`,
  inherited via `apply-groups`, or inside routing instances or logical systems
  were not tested.
- Only Junos 25.4R1.12 on one virtual router was tested; other Junos releases
  and Junos Evolved were not tested here.
