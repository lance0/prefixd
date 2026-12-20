# Vendor Capability Matrix

FlowSpec support varies significantly across router vendors, platforms, and software versions. This page documents what has been tested with prefixd and known limitations.

The Juniper virtual-router recipe receipt ([2026-12-20](qualification/junos-import-recipe-2026-12-20.md))
used **rustbgpd 0.88.0** driven directly via `rbgp` (**prefixd itself was not run**;
GoBGP, iBGP and hardware are unproven). The older Juniper and Arista reports below
used **GoBGP**, not rustbgpd, and have no qualification receipts. FRR has dated
prefixd receipts for each speaker from the
[FlowSpec interop lab](../../lab/README.md#flowspec-interop-lab-maintained).
Requalify your exact speaker, router version, address family and action, and
retain dated command and result receipts. FRR RIB receipt alone is
control-plane evidence.

## Support Matrix

| Capability | Juniper (Junos / Junos Evolved) | Arista (EOS) | Cisco (IOS-XR) | Nokia (SR OS) | FRR |
|---|---|---|---|---|---|
| **BGP FlowSpec IPv4** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md)); Reported (GoBGP, no receipt) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **BGP FlowSpec IPv6** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Expected | Expected | Expected | Verified |
| **Discard action** | Verified on vJunos & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Rate-limit (police) action** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md)); **not enforced** in cJunosEvolved container | Not working (under investigation) | Expected | Expected | Verified |
| **Redirect-to-VRF** | Supported (untested) | Supported (untested) | Supported (untested) | Supported (untested) | Not supported |
| **Redirect-to-IP** | Supported (untested) | Supported (untested) | Supported (untested) | Not supported | Not supported |
| **Reconciliation (re-announce)** | Reported (GoBGP, no receipt) | Expected | Expected | Expected | Verified |
| **Withdraw** | Verified on vJunos & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)); Reported (GoBGP, no receipt) | Expected | Expected | Expected | Verified |
| **TTL expiry** | Reported (GoBGP, no receipt) | Expected | Expected | Expected | Verified |
| **Multiple FlowSpec rules** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Expected | Expected | Expected | Verified |
| **Destination port matching** | Verified on vJunos & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Protocol matching** | Verified on vJunos & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Source port matching** | Verified on vJunos & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Expected | Expected | Expected | Verified, at most 5 ports per rule ([receipt](qualification/amplification-frr-2026-10-19.md)) |
| **Packet length matching** | Expected | Expected (needs a TCAM length field) | Expected | Expected | Verified ([receipt](qualification/amplification-frr-2026-10-19.md)) |
| **Non-first fragment matching** | Expected (enhanced-ip MPCs) | Expected (IPv4 only) | Expected (IPv4 only) | Expected | Verified, IPv4 and IPv6 ([receipt](qualification/amplification-frr-2026-10-19.md)) |

**Scope of the Juniper column:** In the [2026-12-20 Junos receipt](qualification/junos-import-recipe-2026-12-20.md),
rustbgpd 0.88.0 was driven directly via `rbgp` over eBGP — **prefixd itself was not run**,
and GoBGP, iBGP and hardware routers are unproven. On cJunosEvolved 25.2R1.8-EVO,
rate-limit rules appeared in `inetflow.0` but **did not enforce rate limiting** and
`show firewall` stayed empty, so rate-limiting is **not** supported for Junos Evolved / PTX
based on this receipt.

The last three rows are the [ADR 028](../adr/028-amplification-matches.md)
amplification components. They come from vendor documentation, summarized in
[ADR 028 section 7](../adr/028-amplification-matches.md#7-router-reality). Only
FRR has a prefixd receipt for all three components: the
[FRR amplification receipt](qualification/amplification-frr-2026-10-19.md)
shows FRR 10.7.1 receiving each component with the expected action from
rustbgpd 0.78.0 and GoBGP 4.10.0, in both families. FRR accepts at most five
values per component: a rule with more makes it reset the session, so keep
`guardrails.max_ports` at 5 or lower toward FRR. FRR installed none of these
rules as a filter.
prefixd keeps source-port and fragment matches in separate rules, which EOS
requires, and matches only IsF (non-first fragments), the one fragment bit every
documented platform supports for IPv4. Expect IOS-XR and EOS to reject or
ignore the IPv6 fragment rule. FRR installs filters only for discard and
redirect actions.

The FRR column is control-plane receipt only. It holds for rustbgpd 0.77.0,
0.78.0 and 0.79.0 and for GoBGP 4.10.0 with FRR 10.7.1 (see [FRR](#frr--verified-control-plane)).
The Nokia column is SR OS, which is untested. SR Linux does not support FlowSpec
(see [SR Linux](#nokia-sr-linux--not-supported)).

**Legend:**
- **Verified** — Has a dated receipt under [`docs/reference/qualification/`](qualification/) (scoped to the exact speaker, router and topology in each receipt)
- **Reported (GoBGP, no receipt)** — Historical GoBGP lab or community report without a qualification receipt under `docs/reference/qualification/`
- **Expected** — Vendor documentation indicates support; not yet tested
- **Not working** — Tested but not functioning; investigation ongoing
- **Not supported** — Vendor/platform does not support this feature
- **Supported (untested)** — Vendor documentation indicates support. prefixd sends redirect-to-IP and redirect-to-VRF only for [manual scrubber diversion](../how-to/scrubber-diversion.md) ([ADR 030](../adr/030-scrubber-diversion.md)), and no router in this matrix has been tested with them. A GoBGP software peer has received both from prefixd ([VPN action receipt](qualification/vpn-flowspec-actions-2026-11-08.md))

## Router Import Recipes

The Cisco IOS XR and Arista EOS recipes below are **not tested on a device** — use `commit confirmed` on IOS XR, test EOS in a lab first, and try on one interface before enabling across a router. The Junos recipe was tested on virtual routers with rustbgpd 0.88.0 ([receipt](qualification/junos-import-recipe-2026-12-20.md); prefixd itself was not run; hardware unproven). All addresses and ASNs below use documentation ranges ([RFC 5398](https://www.rfc-editor.org/info/rfc5398) AS `64500` for the router and `64501` for the prefixd speaker; [RFC 5737](https://www.rfc-editor.org/info/rfc5737) IPv4 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; [RFC 3849](https://www.rfc-editor.org/info/rfc3849) IPv6 `2001:db8::/32`).

### Guardrails Common to Every Router

- **Never accept every FlowSpec route.** Restrict imported destination prefixes to host routes (`/32` IPv4, `/128` IPv6) inside your own customer space by default, following [M3AAWG BGP FlowSpec Best Practices](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf).
- **Set a rule or prefix limit above `quotas.max_active_per_pop`.** prefixd defaults to `quotas.max_active_per_pop: 200` (`configs/prefixd.yaml`). Set the router's BGP FlowSpec limit slightly higher (for example `250`, with a `75%` warning threshold per [M3AAWG](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf)) so prefixd's quota trips first and the router limit stays a backstop. **Know what your router does at the limit:** on IOS XR, Junos (`teardown`) and EOS (default `maximum-routes`), exceeding the limit **drops the BGP session**, which withdraws **every** active mitigation rule at once. Non-teardown options vary by vendor and address family (`drop-excess` on Junos drops excess routes — note that a rule Junos drops at the limit does not return by itself when room frees up, and prefixd still reports it as announced; see [What happens at the limit](#what-happens-at-the-limit); `discard-extra-paths` on IOS XR is shown for FlowSpec on NCS 5500, unverified on ASR 9000; `warning-only` on EOS and IOS XR only warns without capping or restarting).
- **Keep management interfaces out of FlowSpec.** Exclude out-of-band management (and scrubber-return) interfaces so a misdirected rule cannot cut off router access or loop scrubbed traffic ([M3AAWG](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf)).
- **Why validation is disabled toward prefixd's speaker.** Under [RFC 8955 §6](https://www.rfc-editor.org/info/rfc8955), a FlowSpec route is valid only if the peer advertising it also originated the best-match unicast route for that destination. [RFC 9117](https://www.rfc-editor.org/info/rfc9117) relaxes this for centralized intra-AS controllers, but dedicated FlowSpec speakers that do not advertise customer unicast routes (especially over eBGP) still fail default unicast validation. Disable validation **only** on the dedicated session to your trusted prefixd speaker, never on transit or customer peers.
- **Keep blackhole (RTBH) import host-only.** Match the well-known `BLACKHOLE` community `65535:666` ([RFC 7999](https://www.rfc-editor.org/info/rfc7999)) **and** exact `/32` or `/128` host prefixes inside your own space, add `no-export` or `no-advertise` per RFC 7999, and rewrite the next hop to a discard route.
- **Widening the host-only default for prefix, source-only and scrubber return rules:**
  - *Source-port amplification rules* ([ADR 028](../adr/028-amplification-matches.md)) still carry a `/32` or `/128` destination prefix, so the host-only destination filter accepts them unchanged (keep `guardrails.max_ports` at `5` or lower if peering with FRR).
  - *Manual destination CIDRs and detector prefix rules* (`guardrails.allow_detector_prefix: true`, `dst_prefix_minlen < 32` or `dst_prefix_minlen_v6 < 128`): widen only the FlowSpec destination prefix-length range to match your configured minimum prefix length (for example `ge 24 le 32` on IOS XR or `prefix-length-range /24-/32` on Junos), still scoped to owned customer prefixes. **Never** widen the RTBH blackhole import policy past `/32` or `/128`; prefixd keeps blackholes host-only.
  - *Source-only FlowSpec rules and scrubber diversion return rules* (rules with no destination prefix component): a host-only destination filter **drops them**, including the return rule of a [scrubber diversion](../how-to/scrubber-diversion.md). If you enable source-only rules or scrubber diversions, add a dedicated policy term permitting the expected no-destination rules from your trusted speaker while keeping destination-bearing rules bounded.

---

### Cisco IOS XR (ASR 9000, 7.7.x example) — From Vendor Documentation, Not Yet Tested

> **Not tested on a device:** IOS XR has no `commit check` — use `commit confirmed` and test on one interface before enabling `local-install interface-all` across a router.

| Detail | Value |
|---|---|
| Status | **From vendor documentation, not yet tested on a device** |
| Reference platform & release | ASR 9000, IOS XR 7.7.x+ ([ASR 9000 BGP FlowSpec Guide](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/710x/routing/configuration/guide/b-routing-cg-asr9000-710x/implementing-bgp-flowspec.html), [ASR 9000 FlowSpec Command Reference](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/routing/command/reference/b-routing-cr-asr9000/bgp-flowspec-commands.html), [Cisco TechNote 223122](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html), [NCS 5500 FlowSpec Tutorial](https://xrdocs.io/ncs5500/tutorials/bgp-flowspec-on-ncs5500), IOS XR 7.7.1 YANG models) |

On IOS XR, a receiving client router activates FlowSpec programming with `flowspec` -> `local-install interface-all` (globally or per VRF), **not** `service-policy type pbr` (which is used on an IOS XR **controller/originator** to convert a local PBR policy into advertised FlowSpec routes).

In IOS XR Route Policy Language (RPL), use `destination-prefix in` (not `destination in`, which matches unicast routes) to filter IPv4/IPv6 FlowSpec destination prefixes. Review these IOS XR caveats before deploying:

- **`maximum-prefix` and `discard-extra-paths`:** [Cisco xrdocs (NCS 5500)](https://xrdocs.io/ncs5500/tutorials/bgp-flowspec-on-ncs5500) shows `maximum-prefix` under `ipv4 flowspec`, the session going down above the limit, and `discard-extra-paths` as an option (cannot coexist with `soft-reconfiguration inbound`). `discard-extra-paths` is **shown for FlowSpec on NCS 5500, unverified on ASR 9000** — verify on your platform and release before relying on it. Omitting a non-teardown keyword under `maximum-prefix` tears down the BGP session at the limit and withdraws all rules; `warning-only` logs a warning without dropping excess routes.
- **VRF address families and customer interface:** Cisco TechNote 223122 (ASR 9000, 7.8.2) configures `address-family ipv4 unicast` under the VRF and under `router bgp` -> `vrf`, plus `vpnv4 unicast` globally and on the neighbor alongside FlowSpec. **A FlowSpec-only VRF is unproven.** The customer interface must also be placed in the VRF (`vrf CUSTOMER-A` on the interface).
- **`vpnv4 flowspec` RPL matching:** `destination-prefix in` under `address-family vpnv4 flowspec` is **not documented**. If the RPL policy below does not match VPNv4 FlowSpec NLRIs on your release, the `else drop` leaves `CUSTOMER-A` unprotected — test on one VRF and interface before relying on it.
- **No `validation disable` on `vpnv4 flowspec`:** the IOS XR BGP YANG model defines `validation disable` for `ipv4 flowspec` and `ipv6 flowspec`, not `vpnv4 flowspec`.
- **Interface and line-card limitations:** FlowSpec is **silently ignored** on interfaces with PBR or MAP-E configured, and some IOS XR line cards lack FlowSpec support. Confirm line-card support before deploying.

#### Global IPv4/IPv6 FlowSpec, VPNv4 FlowSpec and VRF Import

```cisco
! 1. Allowed customer prefixes (host-only by default; widen `eq 32` to `ge 24 le 32`
!    only if you lower guardrails.dst_prefix_minlen for manual/detector prefix rules)
prefix-set PREFIXD-FLOWSPEC-V4
  203.0.113.0/24 eq 32
end-set

prefix-set PREFIXD-FLOWSPEC-V6
  2001:db8:113::/48 eq 128
end-set

route-policy PREFIXD-FS-V4-IN
  if destination-prefix in PREFIXD-FLOWSPEC-V4 then
    pass
  else
    drop
  endif
end-policy

route-policy PREFIXD-FS-V6-IN
  if destination-prefix in PREFIXD-FLOWSPEC-V6 then
    pass
  else
    drop
  endif
end-policy

route-policy DROP-ALL
  drop
end-policy

! 2. VRF import by route target (Cisco TechNote 223122, ASR 9000 7.8.2):
!    - CUSTOMER-A configures both `ipv4 unicast` and `ipv4 flowspec` (a FlowSpec-only
!      VRF is unproven)
!    - SCRUBBER-CLEAN imports the redirect RT under `address-family ipv4 unicast` only
!    Keep scope and redirect RTs distinct per ADR 030.
vrf CUSTOMER-A
  address-family ipv4 unicast
  !
  address-family ipv4 flowspec
    import route-target
      64500:100
    !
  !
!
vrf SCRUBBER-CLEAN
  address-family ipv4 unicast
    import route-target
      64500:999
    !
  !
!

! 3. BGP peering to prefixd speaker
!    - Disable RFC 8955 validation on ipv4/ipv6 flowspec only (not vpnv4 flowspec)
!    - `maximum-prefix ... discard-extra-paths` is shown for FlowSpec on NCS 5500,
!      unverified on ASR 9000
!    - `vpnv4 unicast` follows TechNote 223122 (DROP-ALL prevents unexpected unicast import)
router bgp 64500
  address-family ipv4 flowspec
  !
  address-family ipv6 flowspec
  !
  address-family vpnv4 unicast
  !
  address-family vpnv4 flowspec
  !
  neighbor 198.51.100.10
    remote-as 64501
    address-family ipv4 flowspec
      route-policy PREFIXD-FS-V4-IN in
      route-policy DROP-ALL out
      validation disable
      maximum-prefix 250 75 discard-extra-paths
    !
    address-family ipv6 flowspec
      route-policy PREFIXD-FS-V6-IN in
      route-policy DROP-ALL out
      validation disable
      maximum-prefix 250 75 discard-extra-paths
    !
    address-family vpnv4 unicast
      route-policy DROP-ALL in
      route-policy DROP-ALL out
    !
    address-family vpnv4 flowspec
      route-policy PREFIXD-FS-V4-IN in
      route-policy DROP-ALL out
    !
  !
  vrf CUSTOMER-A
    rd 64500:100
    address-family ipv4 unicast
    !
    address-family ipv4 flowspec
    !
  !
!

! 4. Install received FlowSpec rules locally; place customer interface in the VRF;
!    exclude management and scrubber return.
!    PLACEHOLDER interface names below — replace with your actual interface names.
flowspec
  local-install interface-all
  address-family ipv4
    local-install interface-all
  !
  address-family ipv6
    local-install interface-all
  !
  vrf CUSTOMER-A
    address-family ipv4
      local-install interface-all
    !
  !
!

interface GigabitEthernet0/0/0/2
  ! PLACEHOLDER: replace with your customer interface (must be in CUSTOMER-A)
  vrf CUSTOMER-A
!
interface MgmtEth0/RP0/CPU0/0
  ! PLACEHOLDER: replace with your router's management interface
  ipv4 flowspec disable
  ipv6 flowspec disable
!
interface GigabitEthernet0/0/0/1
  ! PLACEHOLDER: replace with your scrubber-return interface (omit if unused)
  ipv4 flowspec disable
  ipv6 flowspec disable
!
```

**Rate-limit and redirect actions on IOS XR** ([Cisco VRF-to-VRF FlowSpec Guide](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html)):
- **Discard and rate-limit:** IOS XR compiles BGP `traffic-rate` (`0x8006`) extended communities into transient PBR policies (`traffic-rate 0` drops; non-zero rates police).
- **Redirect-to-VRF and redirect-to-IP:** prefixd sends redirect actions only for [manual scrubber diversion](../how-to/scrubber-diversion.md) ([ADR 030](../adr/030-scrubber-diversion.md)). For redirect-to-VRF, the scrubbing VRF imports the redirect route target (`64500:999` above) under `address-family ipv4 unicast`, kept distinct from the VPN scope route target (`64500:100`). Disable FlowSpec (`ipv4 flowspec disable`) on the scrubber-return interface so clean traffic is not redirected again.

#### IOS XR Blackhole (RTBH) Import (IPv4 Host-Only with `65535:666`)

Based on the [Cisco ASR 9000 RTBH Guide](https://www.cisco.com/c/en/us/support/docs/routers/asr-9000-series-aggregation-services-routers/116386-configure-asr9000-00.html) and [RFC 7999](https://www.rfc-editor.org/info/rfc7999) (adds `no-export` to prevent unintended propagation; IPv6 blackholes are not covered in this recipe):

```cisco
interface Null0
  ipv4 icmp unreachables disable
!
community-set PREFIXD-BLACKHOLE
  65535:666
end-set

prefix-set PREFIXD-RTBH-V4
  203.0.113.0/24 eq 32
end-set

route-policy PREFIXD-RTBH-V4-IN
  if community matches-any PREFIXD-BLACKHOLE and destination in PREFIXD-RTBH-V4 then
    set community (no-export) additive
    set next-hop discard
    pass
  else
    drop
  endif
end-policy

router bgp 64500
  neighbor 198.51.100.10
    address-family ipv4 unicast
      route-policy PREFIXD-RTBH-V4-IN in
      route-policy DROP-ALL out
      maximum-prefix 50 75 discard-extra-paths
    !
  !
!
```

*(For releases or topologies that use a recursive discard next hop instead of `set next-hop discard`, add `router static address-family ipv4 unicast 192.0.2.1/32 Null0` and use `set next-hop 192.0.2.1`. Use `no-advertise` instead of `no-export` if you also want to prevent iBGP propagation. Set `maximum-prefix` above `blackhole.max_active_per_pop`, default `10`.)*

#### IOS XR Verification and Hardware State

```cisco
! BGP control-plane table
show bgp ipv4 flowspec
show bgp vpnv4 flowspec

! Installed FlowSpec rules with Matched / Dropped packet and byte counters
show flowspec summary
show flowspec ipv4 detail
show flowspec vrf CUSTOMER-A ipv4 detail

! Dynamically generated PBR policies and interface attachment (dataplane/hardware view)
show policy-map transient type pbr
show policy-map transient targets type pbr

! Internal FlowSpec manager and line-card client programming state
show flowspec ipv4 internal
show flowspec client internal
```

*(Platform-specific NP/TCAM utilization commands depend on ASR 9000 line-card generation; check the hardware guide for your exact line card alongside `show policy-map transient type pbr` and `show flowspec ipv4 internal`.)*

---

### Juniper Junos — Guarded Recipe

| Detail | Value |
|---|---|
| Status | Tested with rustbgpd 0.88.0 on one virtual router, vJunos-router 25.4R1.12. cJunosEvolved 25.2R1.8-EVO accepts the same lines and gave the same import, discard and blackhole results, but **did not enforce the rate limit** and showed no FlowSpec counters |
| Evidence | [Lab receipt of 2026-12-20](qualification/junos-import-recipe-2026-12-20.md). Virtual router only: no hardware PFE, scale or performance result |
| Reference docs | [`prefix-limit`](https://apps.juniper.net/cli-explorer/info/prefix-limit-edit-protocols-bgp/), [`accepted-prefix-limit`](https://apps.juniper.net/cli-explorer/info/accepted-prefix-limit-edit-protocols-bgp/), [FlowSpec `interface-group` exclude](https://apps.juniper.net/feature-explorer/feature/6090) |

Replace these values before you paste: customer blocks `203.0.113.0/24` and
`2001:db8:113::/48`, speaker `198.51.100.10` and its AS `64501`, and the excluded
interface `ge-0/0/2`. Run `commit check`, then `commit confirmed 5`, and
confirm with `commit` within five minutes.

**1. One import policy: a term per RIB, then reject everything else**

```junos
set policy-options community PREFIXD-BLACKHOLE members 65535:666
set policy-options community PREFIXD-NO-EXPORT members no-export
set policy-options policy-statement PREFIXD-IN term flow-v4 from rib inetflow.0
set policy-options policy-statement PREFIXD-IN term flow-v4 from route-filter 203.0.113.0/24 prefix-length-range /32-/32
set policy-options policy-statement PREFIXD-IN term flow-v4 then accept
set policy-options policy-statement PREFIXD-IN term flow-v6 from rib inet6flow.0
set policy-options policy-statement PREFIXD-IN term flow-v6 from route-filter 2001:db8:113::/48 prefix-length-range /128-/128
set policy-options policy-statement PREFIXD-IN term flow-v6 then accept
set policy-options policy-statement PREFIXD-IN term blackhole-v4 from rib inet.0
set policy-options policy-statement PREFIXD-IN term blackhole-v4 from community PREFIXD-BLACKHOLE
set policy-options policy-statement PREFIXD-IN term blackhole-v4 from route-filter 203.0.113.0/24 prefix-length-range /32-/32
set policy-options policy-statement PREFIXD-IN term blackhole-v4 then community add PREFIXD-NO-EXPORT
set policy-options policy-statement PREFIXD-IN term blackhole-v4 then next-hop discard
set policy-options policy-statement PREFIXD-IN term blackhole-v4 then accept
set policy-options policy-statement PREFIXD-IN term blackhole-v6 from rib inet6.0
set policy-options policy-statement PREFIXD-IN term blackhole-v6 from community PREFIXD-BLACKHOLE
set policy-options policy-statement PREFIXD-IN term blackhole-v6 from route-filter 2001:db8:113::/48 prefix-length-range /128-/128
set policy-options policy-statement PREFIXD-IN term blackhole-v6 then community add PREFIXD-NO-EXPORT
set policy-options policy-statement PREFIXD-IN term blackhole-v6 then next-hop discard
set policy-options policy-statement PREFIXD-IN term blackhole-v6 then accept
set policy-options policy-statement PREFIXD-IN term reject-all then reject
set policy-options policy-statement PREFIXD-OUT then reject
```

**2. FlowSpec rule order, and an interface that FlowSpec must not filter**

```junos
set routing-options flow term-order standard
set routing-options flow interface-group 1 exclude
set routing-options rib inet6.0 flow interface-group 1 exclude
set interfaces ge-0/0/2 unit 0 family inet filter group 1
set interfaces ge-0/0/2 unit 0 family inet6 filter group 1
```

**3. One group and one neighbor for FlowSpec and blackholes**

```junos
set protocols bgp group PREFIXD type external
set protocols bgp group PREFIXD peer-as 64501
set protocols bgp group PREFIXD import PREFIXD-IN
set protocols bgp group PREFIXD export PREFIXD-OUT
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet flow no-validate PREFIXD-IN
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet flow prefix-limit maximum 250
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet flow prefix-limit drop-excess 75
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet6 flow no-validate PREFIXD-IN
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet6 flow prefix-limit maximum 250
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet6 flow prefix-limit drop-excess 75
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet unicast prefix-limit maximum 250
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet unicast prefix-limit drop-excess 75
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet6 unicast prefix-limit maximum 250
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet6 unicast prefix-limit drop-excess 75
```

#### Why each part is there

- **One group, one policy.** A neighbor address has one BGP session, so FlowSpec
  and blackhole routes arrive together. Each term names its RIB, and
  `reject-all` refuses everything else.
- **Host routes only.** `prefix-length-range /32-/32` checks the FlowSpec
  *destination*. A `/24` rule, a `/32` outside the customer block and a rule with
  only a source prefix were all refused. IPv6 behaves the same with `/128-/128`.
  If you enable wider destinations in prefixd, widen only the two `flow` terms.
- **`no-validate`.** The speaker does not originate the unicast route, so Junos
  otherwise hides every rule with `Flow-route fails validation`. The named policy
  still filters, so use the guarded policy here, never an accept-all one.
- **`next-hop discard`.** This installs a discard route directly. It needs no
  static route. Do not use `next-hop 192.0.2.1` with a static discard route on
  a directly connected eBGP session: without `accept-remote-nexthop`, Junos commits
  it, hides the route as `Unusable` and keeps forwarding to the target.
- **`no-export`.** [RFC 7999](https://www.rfc-editor.org/info/rfc7999) recommends
  NO_EXPORT or NO_ADVERTISE on blackhole routes. Without it, a router that
  exports its BGP routes sent the `/32` and `/128` to another eBGP peer. NO_EXPORT still lets the routes
  reach your iBGP routers. Use `no-advertise` to keep them on this router.
- **`PREFIXD-OUT`.** The speaker needs no routes from the router.
- **`term-order standard`.** With the default order, the IPv4 rule for a whole host
  and protocol came before the more specific rule with a port. `standard` puts the
  more specific rule first, as RFC 8955 requires. IPv6 used that order with
  either setting.

#### What happens at the limit

`drop-excess` keeps the BGP session up. Rules already installed stay, and **new
rules are dropped**. `75` is the warning percentage.

- A dropped rule **does not return by itself** when another rule ends. prefixd and
  the speaker still report it as announced. Free some room or raise the limit, then
  run `clear bgp neighbor 198.51.100.10 soft-inbound`. This asks the speaker to
  resend its routes and does not reset the session.
- Rules that the policy refuses also count toward `prefix-limit`. Keep the limit
  above `quotas.max_active_per_pop` (200 by default).
- Junos logs `BGP_DROP_PREFIX_LIMIT_EXCEEDED` at each drop. Send it to your
  alerting; it needs a syslog target such as
  `set system syslog file messages any notice`.
- `hide-excess` is not a fix: a hidden rule also stayed out after room was free.

#### Interfaces that FlowSpec must not filter

FlowSpec applies to every interface in the routing instance. Put interfaces that
carry in-band management or scrubber-return traffic in the excluded group. Set the
group for each family, and note that **IPv6 needs its own
`rib inet6.0 flow interface-group` statement**; the first statement covers IPv4 only.
Junos allows one excluded group per routing instance.

`fxp0` accepts `filter group 1`, but it is not needed for this on the tested router:
FlowSpec did not filter `fxp0` with or without it. The same kind of rule did cut off
management access through a data interface.

The exclusion does not affect blackholes. They are routes, so they apply to traffic
from every interface.

#### Verify

```junos
show bgp summary
show bgp neighbor 198.51.100.10 | match limit
show route table inetflow.0
show route table inet6flow.0
show route table inetflow.0 hidden extensive | match "Hidden reason"
show firewall filter __flowspec_default_inet__
show firewall filter __flowspec_default_inet6__
show route 203.0.113.12/32 exact
show route forwarding-table destination 203.0.113.12/32
show route advertising-protocol bgp 198.51.100.50
```

- On cJunosEvolved, `show firewall` stayed empty and rate-limited traffic passed in
  full, although the rule was active in `inetflow.0`. Test rate limits with real
  traffic on your Junos Evolved platform before you rely on them.
- The two `__flowspec_default_*` filters appear once a rule is installed. A discard
  rule has one counter. A rate limit has a counter for packets that passed and a
  policer, for example `100K_203.0.113.11,*,proto=17`, for packets it dropped.
- A blackhole shows `Discard` in the route table and `dscd` in the forwarding table.
  Blackhole drops do not appear in the FlowSpec counters.
- In the last command, use the address of another eBGP peer. The blackhole must not
  be listed.

**If a rule is missing or its counter stays at zero:**

1. `Rejected by import policy`: the destination is not a host route in a listed
   customer block.
2. `Flow-route fails validation`: `no-validate` is missing for that family.
3. Not in the table at all: look for `Prefix-limit dropped routes` in
   `show bgp neighbor`.
4. Installed but not counting: the traffic may enter through an excluded interface,
   match an earlier rule, or already be dropped by a blackhole route.

---

### Arista EOS — Guarded Recipe (From Vendor Documentation, Not Yet Tested)

> **Not tested on a device:** test in a lab first and try on one interface before enabling across a switch.

| Detail | Value |
|---|---|
| Status | **Guarded recipe below: from vendor documentation, not yet tested on a device** (see [Arista — Reported (community GoBGP report)](#arista--reported-community-gobgp-report) for the earlier 7280SR2A GoBGP report without a qualification receipt) |
| Reference docs | [Arista EOS BGP User Manual](https://www.arista.com/en/um-eos/eos-border-gateway-protocol-bgp), Arista AVD EOS CLI schemas (`service routing protocols model`, `router bgp`, `hardware tcam`) |

- **Multi-agent routing (reboot required) and Jericho TCAM profile:** BGP FlowSpec requires `service routing protocols model multi-agent`; **changing the routing protocols model to `multi-agent` requires a reboot**. On Jericho-based platforms, also configure a FlowSpec-capable TCAM profile under `hardware tcam` (`system profile <profile-name>`) for your platform and EOS release before FlowSpec rules will program into hardware.
- **FlowSpec NLRI filtering limitation:** Standard `ip prefix-list` / `ipv6 prefix-list` match rules inside a BGP `route-map` do not filter inside BGP FlowSpec NLRI components (check your EOS release's Routing Control Functions / FlowSpec policy documentation before relying on router-side NLRI filtering). Enforce host-only bounds in prefixd (`dst_prefix_minlen: 32`, `dst_prefix_minlen_v6: 128`, safelist) and peer only with your trusted internal speaker.
- **No confirmed non-teardown route cap:** By default, exceeding `maximum-routes` **tears down the BGP session** and withdraws all active rules. Adding `warning-only` logs a warning and keeps the session up, but **does not cap or drop excess routes**. No confirmed non-teardown FlowSpec route cap is known on EOS; prefixd's own `quotas.max_active_per_pop` is the active limit.
- **Interface opt-in and `no switchport` warning:** EOS activates FlowSpec opt-in per routed data interface (`flow-spec ipv4 ipv6`), and `Management1` is out-of-band without hardware FlowSpec TCAM programming. Enable `flow-spec ipv4 ipv6` only on edge/customer data interfaces and omit it from management and scrubber-return interfaces. **`no switchport` turns a switched port into a routed Layer 3 port** — do not paste it onto a switched or trunk interface.
- **Best-effort TCAM programming:** Monitor ASIC TCAM capacity with `show hardware capacity`.

```eos
! 1. Multi-agent routing model (required for BGP FlowSpec; changing to multi-agent requires a reboot)
service routing protocols model multi-agent
!
! 2. BGP FlowSpec peering (deactivate IPv4 unicast on the FlowSpec-only peer;
!    warning-only warns without tearing down the session and does NOT cap routes)
router bgp 64500
   neighbor 198.51.100.10 remote-as 64501
   neighbor 198.51.100.10 send-community extended
   neighbor 198.51.100.10 maximum-routes 250 warning-only
   !
   address-family ipv4
      no neighbor 198.51.100.10 activate
   !
   address-family flow-spec ipv4
      neighbor 198.51.100.10 activate
   !
   address-family flow-spec ipv6
      neighbor 198.51.100.10 activate
!
! 3. Opt in only on routed data-plane interfaces (never Management1 or scrubber return;
!    replace Ethernet1 with one test interface first; warning: `no switchport` turns a
!    switched port into a routed port)
interface Ethernet1
   no switchport
   flow-spec ipv4 ipv6
```

#### Arista EOS Verification and Hardware State

```eos
! BGP FlowSpec control-plane table
show bgp flow-spec ipv4 detail

! Installed rules, applied interfaces and packet/byte counters
show flow-spec ipv4

! Hardware TCAM utilization (inspect Flowspec / TCAM Flowspec rows)
show hardware capacity
```

---

### Nokia SR OS — No Recipe Provided (Untestable)

No SR OS import recipe is shipped here because this project cannot test SR OS (testing requires a licensed Nokia SR-SIM image). See [Nokia SR OS — Expected (untested)](#nokia-sr-os--expected-untested) below. Nokia SR Linux does not support BGP FlowSpec ([Nokia SR Linux — Not supported](#nokia-sr-linux--not-supported)).

---

## Tested Environments

### Juniper — Reported (GoBGP lab)

| Detail | Value |
|---|---|
| Platform | PTX10002 (cJunosEvolved container) |
| Software | Junos Evolved 25.4R1.13-EVO |
| Lab method | Containerlab + cJunosEvolved |
| BGP session | eBGP with GoBGP (AS 65010 ↔ AS 65003) |
| AFI-SAFI | IPv4 FlowSpec only (ipv4-flowspec) |

**Reported operations (GoBGP, no receipt):** Event ingestion → policy evaluation → GoBGP announce → Junos `inetflow.0` → rate-limit/discard applied → withdraw → rule removed → TTL expiry → automatic withdrawal.

**Known quirks:**
- The address families configured on the router and on the speaker must match. In this GoBGP lab, the router neighbor had only `family inet flow`, so advertising `inet-unicast` alongside `inet-flow` caused Junos to reject the session with Open Message Error subcode 7. With rustbgpd and all four families configured on the router (as in the [guarded Junos recipe](#juniper-junos--guarded-recipe) above), this did not happen.
- The `no-validate` option is required on the import policy neighbor to accept FlowSpec without validation against unicast routes.
- "License key missing; requires 'BGP' license" warning appears on cJunosEvolved — this is cosmetic only for control-plane import and discard, though rate-limiting was not enforced in the 2026-12-20 cJunosEvolved container receipt ([receipt](qualification/junos-import-recipe-2026-12-20.md)).
- The `FXP0ADDR` management IP token in cJunos startup config must be spelled exactly `FXP0ADDR` (not `FXP0ADDRESS`).

Use the [guarded Junos recipe](#juniper-junos--guarded-recipe) above rather than an accept-all lab policy in production.

### Arista — Reported (community GoBGP report)

| Detail | Value |
|---|---|
| Platform | 7280SR2A (production hardware) |
| Software | EOS 4.33.5M |
| BGP session | eBGP with GoBGP |
| Reported by | Community user (Neptune Networks) |

**Reported operations (GoBGP, no receipt):** FlowSpec announce, discard action, withdraw, destination port matching, protocol matching.

**Not working:** Rate-limit (police) action — rules are accepted by EOS but traffic policing is not applied. Under investigation; may be a platform-specific hardware table limitation on the 7280SR2A or an EOS configuration requirement.

**Known quirks:**
- FlowSpec must be explicitly enabled per address family (`address-family flow-spec ipv4`) and per data interface (`flow-spec ipv4`).
- TCAM capacity varies by platform and profile. Check `show hardware capacity` if rules are silently dropped.
- Some older EOS versions (< 4.20) do not support FlowSpec at all.

See the [guarded Arista EOS recipe](#arista-eos--guarded-recipe-from-vendor-documentation-not-yet-tested) above for peering, multi-agent, TCAM and limit notes.

### FRR — Verified (control plane)

| Detail | Value |
|---|---|
| Platform | Container (native Linux), `quay.io/frrouting/frr:10.7.1`, digest-pinned |
| Lab method | Containerlab 0.74.3, [`lab/interop/`](../../lab/interop/) |
| BGP session | eBGP, speaker AS 65010 ↔ FRR AS 65002; IPv4 and IPv6 FlowSpec, plus IPv4 and IPv6 unicast for blackholes with rustbgpd |
| Driver | prefixd's HTTP API (bearer auth); FRR `show bgp ipv4\|ipv6 flowspec [detail] json` |

Receipts, attributed per speaker:

| Date (UTC) | Speaker | prefixd | Where | Result |
|---|---|---|---|---|
| 2026-10-18 | rustbgpd 0.77.0 (released image, digest-pinned) | 0.19.1, commit `dfaa4e08e0ed` | Local run, Linux 7.0.0-30 | Pass, 8/8 steps |
| 2026-10-18 | GoBGP 4.10.0 (`jauderho/gobgp` digest pinned by CI) | 0.19.1, commit `dfaa4e08e0ed` | Local run, Linux 7.0.0-30 | Pass, 8/8 steps |
| 2026-10-18 | rustbgpd 0.78.0 (released image, digest-pinned) | 0.19.1, commit `c3d86201e341` | Local run, Linux 7.0.0-30 | Pass, 8/8 steps |
| 2026-10-20 | rustbgpd 0.79.0 (released image, digest-pinned) | 0.20.0, commit `ad568df713cd` | Local run, Linux 7.0.0-30 | Pass, 8/8 steps |
| 2026-10-18 | rustbgpd 0.77.0 | 0.19.1, PR merge commit `1810bdb595e6` | [Interop run 39161305632](https://github.com/lance0/prefixd/actions/runs/39161305632), ubuntu-latest, Linux 6.17.0-1022-azure | Pass, 8/8 steps |
| 2026-10-18 | GoBGP 4.10.0 | 0.19.1, PR merge commit `1810bdb595e6` | [Interop run 39161305632](https://github.com/lance0/prefixd/actions/runs/39161305632), ubuntu-latest, Linux 6.17.0-1022-azure | Pass, 8/8 steps |

Each run asserted the exact FRR rule set (destination, protocol, destination
port and `FS:rate` traffic-rate action) after each step: manual discard, manual
police (8 Mbit/s as `FS:rate 1000000.000000`), a detector `udp_flood` event
policed by playbook (`FS:rate 625000.000000`), operator withdrawal, 15 s TTL
expiry, a speaker stop and start restored by prefixd reconciliation (two
repairs counted), an IPv6 `/128` discard, and a final withdrawal of everything.
CI repeats both legs in the [Interop workflow](../../.github/workflows/interop.yml)
and keeps each run's receipt as an artifact.

Blackhole host routes ([ADR 027](../adr/027-blackhole-mitigations.md)) have a
separate [FRR blackhole receipt](qualification/blackhole-frr-2026-10-19.md):
rustbgpd 0.78.0 to FRR 10.7.1 over unicast, with an import route-map that
rewrites BLACKHOLE routes to a static discard next hop. It covers FRR's BGP
table, zebra RIB and the container's kernel FIB, not packet forwarding.
The [RPKI blackhole receipt](qualification/blackhole-rpki-frr-2026-10-20.md)
repeats it on rustbgpd 0.79.0 with an RTR cache: a ban passes the speaker's
Invalid export filter, FRR rates it Invalid, and an FRR Invalid filter drops
it unless BLACKHOLE is matched first.

Amplification rules ([ADR 028](../adr/028-amplification-matches.md)) have a
separate [FRR amplification receipt](qualification/amplification-frr-2026-10-19.md):
rustbgpd 0.78.0 and GoBGP 4.10.0 to FRR 10.7.1, IPv4 and IPv6. FRR received
source-port discard rules, with and without a packet-length range, and IsF
fragment police rules, with the exact components. They were removed on
detector unban and TTL expiry and restored by prefixd repair after a speaker
restart. It is BGP-table evidence only.

**Known quirks:**
- FRR 10.7.1 accepts at most five values in one FlowSpec component. A rule with more (prefixd's earlier default `max_ports: 8` allowed eight source ports; the default is now 5) makes FRR send NOTIFICATION 3/9 and reset the session, dropping every route on it.
- FRR's FlowSpec text and JSON omit the AND bit, so `>=1000 AND <=65535` and an OR list render alike.
- With `local-install` set at runtime, FRR 10.7.1 in the lab container still reported every amplification rule `not installed in PBR`.
- FRR FlowSpec support is control-plane only by default — it receives and installs routes in the BGP table but does not program iptables/nftables rules without additional configuration. The lab output shows `not installed in PBR`.
- FRR renders discard as `FS:rate 0.000000` and IPv6 destinations with an offset, for example `2001:db8:113::10/128/off 0`.
- Useful for protocol-level testing but not for dataplane enforcement without extra setup.

### Cisco IOS-XR — Not Yet Tested

| Detail | Value |
|---|---|
| Target platforms | ASR 9000, NCS 5500/5700 |
| Expected software | IOS XR 7.7.x+ (6.5+ for base FlowSpec) |
| Lab method | XRd container (planned) |

See the full [Cisco IOS XR guarded recipe](#cisco-ios-xr-asr-9000-77x-example--from-vendor-documentation-not-yet-tested) above (from vendor documentation, not yet tested with prefixd).

**Additional platform notes (from vendor docs):**
- `hw-module profile tcam` adjustments may be needed on NCS 5500/5700 platforms depending on rule scale and match fields.
- Rate-limit and redirect actions compile into transient PBR policy maps (`show policy-map transient type pbr`).

### Nokia SR OS — Expected (untested)

| Detail | Value |
|---|---|
| Target platforms | 7750 SR |
| Expected software | SR OS 19+ |

Untested: a lab run needs a licensed SR-SIM image from Nokia, which this
project does not have.

**Known considerations (from vendor docs):**
- FlowSpec is configured under `configure router bgp group <name> family flow-ipv4`.
- Rate-limit actions are supported via filter policies.

### Nokia SR Linux — Not supported

SR Linux 25.10.1 has no BGP FlowSpec address family. This was probed on
2026-10-18 with [`lab/interop/srlinux-probe.clab.yml`](../../lab/interop/srlinux-probe.clab.yml):
SR Linux `ghcr.io/nokia/srlinux:25.10.1` (7220 IXR-D2L) peered over eBGP with
released rustbgpd 0.77.0. rustbgpd offered `ipv4_unicast`, `ipv4_flowspec` and
`ipv6_flowspec`. The topology file now pins rustbgpd 0.88.0 and the probe has
not been rerun; the result rests on SR Linux's address families, not the
speaker version.

- The CLI rejects FlowSpec families at the BGP and group level:

  ```text
  # set / network-instance default protocols bgp afi-safi ipv4-flowspec admin-state enable
  Error: Failed to parse value 'ipv4-flowspec' for key 'afi-safi-name' (node 'afi-safi') - Invalid value "ipv4-flowspec": Must be ipv4-unicast|ipv6-unicast|evpn|route-target
  # set / network-instance default protocols bgp group prefixd afi-safi ipv6-flowspec admin-state enable
  Error: Failed to parse value 'ipv6-flowspec' for key 'afi-safi-name' (node 'afi-safi') - Invalid value "ipv6-flowspec": Must be ipv4-unicast|ipv6-unicast|evpn|route-target
  ```

- The YANG base `srl_nokia-comm:bgp-address-family` in the image defines only
  `ipv4-unicast`, `ipv6-unicast`, `l3vpn-ipv4-unicast`, `l3vpn-ipv6-unicast`,
  `ipv4-labeled-unicast`, `ipv6-labeled-unicast`, `evpn`, `ipv4-mvpn`,
  `ipv6-mvpn`, `route-target`, `srte-policy-ipv4`, `srte-policy-ipv6` and
  `link-state`.
- Capability negotiation: the session established, and rustbgpd reported
  `Negotiated Families: ipv4_unicast`. SR Linux listed
  `Cap Sent/Recv: ROUTE_REFRESH 4-OCTET_ASN MP_BGP GRACEFUL_RESTART`.
- With a discard rule for 203.0.113.10/32 UDP/53 in rustbgpd's local FlowSpec
  table, `rbgp flowspec advertised 10.0.0.2 -a ipv4_flowspec` returned
  `No FlowSpec routes`. SR Linux reported 0 received BGP routes.

The probe is not a CI leg because there is nothing to install.

## Testing Your Router

Start with the [quickstart](../tutorials/quickstart.md) for the rustbgpd profile,
authentication and same-origin API access through `http://localhost`. Existing
databases retain their [speaker ownership binding](../how-to/upgrading.md#speaker-ownership-upgrade);
profile selection does not change it.

To investigate the historical GoBGP path on a **fresh, isolated** test deployment:

```bash
# Replace the documentation peer in configs/gobgp.conf before starting.
# GoBGP listens on BGP port 179, AS 65010; its RPC port is private.

# Start the explicit compatibility profile; do not enable rustbgpd alongside it.
docker compose --profile gobgp up -d --pull always --no-build

# Inspect local session and accepted FlowSpec RIB state.
docker compose exec gobgp gobgp neighbor
docker compose exec gobgp gobgp global rib -a ipv4-flowspec
docker compose exec gobgp gobgp global rib -a ipv6-flowspec
```

Create an administrator as described in the quickstart, using service
`prefixd-gobgp`, and sign in to the dashboard. Configure inventory and playbooks
for the test victim, then create and withdraw a test mitigation through the
authenticated UI. For detector ingestion, follow the
[API input and authentication reference](api.md), rather than sending an
unauthenticated request to the unpublished controller port.

Check the rule on the receiving router, its action and removal independently:

```text
Juniper: show route table inetflow.0
Arista:  show bgp flow-spec ipv4 detail
Cisco:   show bgp ipv4 flowspec
FRR:     show bgp ipv4 flowspec
```

For FRR, `just interop-frr` runs the maintained
[FlowSpec interop lab](../../lab/README.md#flowspec-interop-lab-maintained)
for both speakers and writes a dated receipt; see the [recorded FRR results](#frr--verified-control-plane)
for their versions and limits. The superseded GoBGP/FRR helper and topology have
been retired. The remaining [legacy Juniper examples](../../lab/README.md#legacy-topologies)
are GoBGP-specific and do not qualify rustbgpd.

## Contributing Test Results

If you've tested prefixd with a router not listed here, please open an issue with:

1. Router vendor, platform, and software version
2. Which actions work (discard, rate-limit, redirect)
3. Any quirks or configuration requirements
4. Whether you're willing to be credited

We'll update this matrix with your findings.
