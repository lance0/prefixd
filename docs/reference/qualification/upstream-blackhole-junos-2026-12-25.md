# Upstream blackhole router recipe at Junos — 2026-12-25 UTC

This receipt qualifies the Junos edge and border router recipe in the
[ADR 029 amendment](../../adr/029-upstream-blackholing.md#amendment-2026-12-25-edge-router-first-and-selected-providers)
and [Vendor compatibility](../vendors.md#juniper-junos--guarded-upstream-blackhole-recipe).
Routes were injected directly at rustbgpd 0.90.0; no prefixd code participated,
and **prefixd cannot send marked routes yet**. Every claim below is scoped to the
versions, addresses and topology listed here. It is control-plane, routing-table
and forwarding-table evidence on one virtual router running Junos 25.4R1.12: no
packets were forwarded, no MX hardware was tested, and it says nothing about any
commercial provider's acceptance, discard or stale-route retention.

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-25T17:31:53Z, local run, Linux 7.0.0-30-generic; 19 steps passed in 553.1 s |
| Speaker | rustbgpd 0.90.0, AS 64500 at 198.51.100.1 and on-link IPv6 2001:db8:10::1 (`local_ipv6_nexthop`) |
| Edge router | One virtual router running Junos 25.4R1.12 (model `vmx`), AS 64501, router ID 198.51.100.2 |
| Peer routers | FRR 10.7.1 peers: provider A (AS 64502, 198.51.100.6 / 2001:db8:11::2), provider B (AS 64503, 198.51.100.10 / 2001:db8:12::2), unselected eBGP peer (AS 64504, 198.51.100.14 / 2001:db8:13::2), iBGP border2 (AS 64501, 198.51.100.18 / 2001:db8:14::2), and border2's unselected eBGP peer (AS 64505, 198.51.100.22 / 2001:db8:15::2) |
| Families | IPv4 and IPv6 unicast over one IPv4 eBGP session from the speaker; native IPv4 and IPv6 sessions from the edge to provider A, provider B, unselected peer and border2, and from border2 to unselected2 |
| Provider triggers | Provider A keeps `65535:666`; provider B replaces it with `64503:666`; internal markers are `large:64500:900:1` and `large:64500:900:2` |
| Policy shape | Recipe policies chain ahead of the existing `OPERATOR-IN`, `OPERATOR-OUT`, `OPERATOR-IBGP-OUT` and `PREFIXD-IN` policies with `set` and `insert ... before ...`; no replacement binding and no accept-all term are used. Every non-speaker eBGP import refuses marked routes; each provider permit matches both its marker and the authorized host `route-filter` |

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
| Marker A reaches only provider A with exact communities and no markers; same for B and for both | Steps 05, 14 and 15: marker A (`203.0.113.50/32`, `2001:db8:113::50/128`) reached only provider A, with wire `received-routes` carrying only `65535:666` (no `64500:666`, no `no-export`, no large communities) and `advertising-protocol` matching; provider B, unselected and unselected2 were absent in both table and `received-routes`. Marker B (`203.0.113.51/32`, `2001:db8:113::51/128`) reached only provider B with wire and stored `64503:666` and no markers; provider A, unselected and unselected2 were absent. Both markers (`203.0.113.52/32`, `2001:db8:113::52/128`) reached both providers, each with only its own community and no markers; unselected and unselected2 were absent. |
| No marker stays local; unselected peer and iBGP border get nothing they should not | Step 13: an unmarked `65535:666` blackhole (`203.0.113.53/32`, `2001:db8:113::53/128`) fell through `PREFIXD-RTBH-IN` to `PREFIXD-IN`, installed `Discard` / `dscd` with `no-export`, and was absent in table and `received-routes` at provider A, provider B, unselected and unselected2. Steps 05, 10, 11 and 12: border2 received only authorized marked host routes over iBGP (never outside-prefix routes, rogue routes or invalid speaker routes), and its eBGP guard blocked them from unselected2; reverse iBGP marked routes from border2 were blocked by Junos `PREFIXD-RTBH-GUARD-OUT` toward unselected. |
| Edge discards the address locally | Steps 05, 13, 14 and 15: active routes in `inet.0` and `inet6.0` showed `Next hop type: Discard`, and `show route forwarding-table` showed `dscd` for both IPv4 and IPv6. Step 15 control: removing `next-hop discard` cleared `dscd` from the forwarding table; restoring it returned `dscd`. |
| Marked routes from non-speaker eBGP peers refused at import; invalid speaker routes refused | Step 12: all four non-speaker eBGP sessions sent four marked routes each (16 total, IPv4 and IPv6, inside and outside customer space). Junos hid all 12 peer routes with `Hidden reason: Rejected by import policy`, border2 refused unselected2's four, and no other peer learned them. Speaker routes outside customer space (`192.0.2.80/32`, `2001:db8:200::80/128`) and non-host routes inside customer space (`203.0.113.128/25`, `2001:db8:113:8000::/64`) were all hidden with `Hidden reason: Rejected by import policy` and absent at every receiver. |
| Recipe sits on top of existing export policy without replacing or widening it; no accept-all | Step 11: unmarked outside-prefix routes (static `192.0.2.100/32`, `2001:db8:200::100/128` on the edge and eBGP-learned `192.0.2.102/32`, `2001:db8:200::102/128` from unselected) were absent at all non-originating receivers while positive probes inside customer space arrived. Chaining `export [ PREFIXD-RTBH-TO-PROVIDER-A OPERATOR-OUT ]` kept `OPERATOR-OUT`'s `reject-all` intact. |
| Install order leaks nothing; adding marker B keeps A | Steps 01, 03, 04 and 05: at baseline, after step 1 and after step 2, marked routes carried `no-export` from `PREFIXD-IN` and reached no eBGP peer. Step 16: re-injecting `203.0.113.54/32` and `2001:db8:113::54/128` with markers A and B kept provider A's route and delivered it to provider B; replacing with marker B alone removed it from provider A. |
| Withdrawal and speaker session loss remove routes everywhere | Step 17: after explicit withdrawal (`203.0.113.55/32`, `2001:db8:113::55/128`) and fresh speaker and edge probes, both prefixes were absent from Junos `inet.0`/`inet6.0`, the forwarding table and every receiver's table and `received-routes`. Stopping the speaker container (`203.0.113.56/32`, `2001:db8:113::56/128`) dropped the speaker session and removed both prefixes from Junos RIB, forwarding table and all receivers; restarting the speaker restored the session. |
| IPv6 over IPv4 session delivers the route | Steps 05 and 18: IPv6 unicast routes traveled over the IPv4 speaker session (`local_ipv6_nexthop` set to `2001:db8:10::1`), installed `dscd` in `default.inet6`, and reached provider A over IPv6 eBGP. |
| Clean `commit check`, loadable as `set` commands and reversible | Steps 03, 04, 05 and 19: every step loaded via `set`/`insert`/`delete` commands passed `commit check` with zero warnings and zero errors. Rolling back in reverse order left `show configuration \| display set \| match "PREFIXD-RTBH\|PREFIXD-MARKER\|PREFIXD-PROVIDER"` empty and restored baseline local-only behavior; re-applying all three steps passed `commit check` with zero warnings and restored provider delivery. |

### Raw CLI excerpts from the passing run

Edge RIB and forwarding table after step 3 (IPv4 and IPv6):

```text
203.0.113.50/32 (1 entry, 1 announced)
TSI:
KRT in-kernel 203.0.113.50/32 -> {}
Page 0 idx 0, (group PROVIDER-A type External) Type 1 val 0x97f1ac0 (adv_entry)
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
refused outside-block speaker route (`192.0.2.80/32` from speaker AS 64500):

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

## Negative controls

Every guard was removed once, verified to make the matching check fail, and
restored to green:

- **Skip step 1 (step 02):** installing `PREFIXD-RTBH-IN` without
  `PREFIXD-RTBH-GUARD-OUT` leaked marked IPv4 and IPv6 routes to unselected,
  provider A and provider B carrying `64500:900:1`.
- **Wire `no-export` leak toward provider A (step 06):** a temporary export
  policy setting `community set PREFIXD-NO-EXPORT` left provider A's BGP table
  empty (filtered by provider A's import map), while pre-import
  `received-routes` saw the prefix key and failed the absence check; removing
  the temporary policy restored both views to empty.
- **Add `no-export` on marked import (step 07):** adding
  `community add PREFIXD-NO-EXPORT` to `PREFIXD-RTBH-IN` suppressed eBGP
  delivery to provider A even though `PREFIXD-RTBH-TO-PROVIDER-A` runs
  `community set PREFIXD-PROVIDER-A`; removing it restored provider A delivery.
- **Drop marker match on provider B (step 08):** deleting
  `from community PREFIXD-MARKER-B` from `PREFIXD-RTBH-TO-PROVIDER-B` leaked
  marker-A routes to provider B with `64503:666`; restoring it cleared them.
- **Remove edge unselected export guard (step 09):** deleting
  `PREFIXD-RTBH-GUARD-OUT` from `group UNSELECTED` leaked marked routes to
  unselected; restoring it cleared them.
- **Remove border2 and Junos iBGP export guards (step 10):** removing border2's
  export guard leaked iBGP-carried marked routes to unselected2. Originating a
  marked route on border2 over iBGP to Junos confirmed Junos's own
  `PREFIXD-RTBH-GUARD-OUT` blocked it from unselected, and deleting that guard
  leaked the iBGP-carried route to unselected; restoring it cleared it.
- **Replace export policy or add accept-all (step 11):** binding
  `PREFIXD-RTBH-TO-PROVIDER-A` alone without `OPERATOR-OUT` triggered Junos's
  BGP default accept-all export and leaked eBGP-learned outside-prefix routes
  (`192.0.2.102/32`, `2001:db8:200::102/128`) to provider A. Changing
  `OPERATOR-OUT`'s final term to `then accept` leaked both static and eBGP
  outside-prefix routes; restoring the chain and `then reject` cleared them.
- **Remove each non-speaker inbound guard and provider host filter (step 12):**
  deleting `PREFIXD-RTBH-GUARD-IN` from one session at a time (`unselected`,
  `provider-b`, `provider-a` on Junos; `unselected2` on border2) leaked that
  session's inside-customer-block marked routes to the target provider while
  outside-block routes remained blocked by the provider `route-filter`. Also
  deleting `route-filter` from `PREFIXD-RTBH-TO-PROVIDER-A` leaked
  `unselected`'s outside-block routes (`192.0.2.71/32`, `2001:db8:200::71/128`)
  to provider A with `65535:666`. Deleting `route-filter` from
  `PREFIXD-RTBH-IN` caused Junos to accept and discard the speaker's
  outside-block and non-host routes (`192.0.2.80/32`, `203.0.113.128/25`,
  `2001:db8:200::80/128`, `2001:db8:113:8000::/64`). Restoring each guard
  returned `Rejected by import policy` and receiver absence.
- **Remove `no-export` on unmarked local blackhole (step 13):** deleting
  `community add PREFIXD-NO-EXPORT` from `PREFIXD-IN` leaked unmarked local
  blackholes to provider A and unselected; restoring it returned eBGP absence.
- **Remove `next-hop discard` on marked import (step 15):** deleting `next-hop`
  from `PREFIXD-RTBH-IN` cleared `dscd` from the Junos forwarding table;
  restoring `next-hop discard` returned `dscd`.
- **Replace instead of append markers (step 16):** updating a dual-marked
  prefix to marker B alone removed provider A's route while provider B kept it.
- **Skip withdrawal and drop speaker session (step 17):** both providers held
  the routes before withdrawal and before stopping the speaker; both removal
  paths cleared Junos RIB/FIB and all receivers.
- **Remove `local_ipv6_nexthop` (step 18):** restarting the speaker without
  `local_ipv6_nexthop` suppressed IPv6 marked delivery at Junos and all
  receivers while IPv4 marked delivery over the same session and edge-originated
  IPv6 control routes stayed up; restoring the setting returned IPv6 delivery.

## Behavior recorded during qualification

- **Junos 25.4R1.12 does not add `no-export` automatically on `65535:666`.**
  Step 13 confirmed that removing `community add PREFIXD-NO-EXPORT` from
  `PREFIXD-IN` allowed unmarked `65535:666` routes to export over eBGP.
- **Import `no-export` blocks eBGP export even when export runs `community set`.**
  Step 07 confirmed on Junos 25.4R1.12 that a route carrying `no-export` in
  `inet.0`/`inet6.0` is withheld from eBGP peers before export policy runs,
  matching the operator report noted in ADR 029.
- **`community set` clears both standard and large communities.** In steps 05,
  14 and 15, `then community set PREFIXD-PROVIDER-A` (or `B`) removed both
  `64500:666` and all `large:64500:900:*` markers from `advertising-protocol`
  and from receiver pre-import `received-routes`.
- **Deleting `65535:666` in `PREFIXD-RTBH-IN` keeps mixed-vendor iBGP clean.**
  Removing `PREFIXD-BLACKHOLE` on marked speaker import prevented FRR 10.7.1 on
  `border2` from attaching automatic `no-export` to iBGP-learned marked routes.
- **BGP default export in Junos is accept for active BGP routes.** Step 11
  confirmed that binding `PREFIXD-RTBH-TO-PROVIDER-A` alone (without chaining
  `OPERATOR-OUT` after it) exported unrelated eBGP routes to provider A.
- **`insert ... before ...` prepends policies without retyping existing chains.**
  Steps 03–05 and 19 verified that `set` plus `insert ... before ...` prepended
  each recipe policy cleanly and passed `commit check` with zero warnings.
- **`show route ... extensive` prints advertised metrics in `TSI:` above `*BGP`.**
  When checking that a route in `inet.0`/`inet6.0` carries no `no-export`,
  inspect the `Communities:` line under `*BGP`, not the `TSI:` header.

## Not proven

- prefixd does not send marked routes yet. No `blackhole.upstreams`
  configuration, admission, quota, API or TTL worker was run; routes were
  injected directly at rustbgpd.
- No packets were forwarded and no dataplane rate or drop behavior was measured.
  `Next hop type: Discard` and `dscd` are routing-table and forwarding-table
  evidence on a virtual router only.
- No physical Juniper MX hardware, line-card PFE, TCAM or scale was tested.
- Commercial provider acceptance, provider discard, route-server membership and
  stale-route retention under Graceful Restart or LLGR were not tested.
- All policies were set on BGP groups. Policies on single neighbors or directly
  under `protocols bgp` were not tested.
- Only Junos 25.4R1.12 on one virtual router was tested; other Junos releases
  and Junos Evolved were not tested here.
