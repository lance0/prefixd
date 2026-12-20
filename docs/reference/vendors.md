# Vendor Capability Matrix

FlowSpec support varies significantly across router vendors, platforms, and software versions. This page documents what has been tested with prefixd and known limitations.

The Juniper and Arista reports below used **GoBGP**, not rustbgpd. Selecting
the rustbgpd default does not extend these historical reports to that speaker or
prove forwarding-plane enforcement. FRR has dated receipts for each speaker from
the [FlowSpec interop lab](../../lab/README.md#flowspec-interop-lab-maintained).
Requalify your exact speaker, router version, address family and action, and
retain dated command and result receipts. FRR RIB receipt alone is
control-plane evidence.

## Support Matrix

| Capability | Juniper (Junos/Evolved) | Arista (EOS) | Cisco (IOS-XR) | Nokia (SR OS) | FRR |
|---|---|---|---|---|---|
| **BGP FlowSpec IPv4** | Reported (GoBGP, no receipt) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **BGP FlowSpec IPv6** | Expected | Expected | Expected | Expected | Verified |
| **Discard action** | Reported (GoBGP, no receipt) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Rate-limit (police) action** | Reported (GoBGP, no receipt) | Not working (under investigation) | Expected | Expected | Verified |
| **Redirect-to-VRF** | Supported (untested) | Supported (untested) | Supported (untested) | Supported (untested) | Not supported |
| **Redirect-to-IP** | Supported (untested) | Supported (untested) | Supported (untested) | Not supported | Not supported |
| **Reconciliation (re-announce)** | Reported (GoBGP, no receipt) | Expected | Expected | Expected | Verified |
| **Withdraw** | Reported (GoBGP, no receipt) | Expected | Expected | Expected | Verified |
| **TTL expiry** | Reported (GoBGP, no receipt) | Expected | Expected | Expected | Verified |
| **Multiple FlowSpec rules** | Reported (GoBGP, no receipt) | Expected | Expected | Expected | Verified |
| **Destination port matching** | Reported (GoBGP, no receipt) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Protocol matching** | Reported (GoBGP, no receipt) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Source port matching** | Expected | Expected | Expected | Expected | Verified, at most 5 ports per rule ([receipt](qualification/amplification-frr-2026-10-19.md)) |
| **Packet length matching** | Expected | Expected (needs a TCAM length field) | Expected | Expected | Verified ([receipt](qualification/amplification-frr-2026-10-19.md)) |
| **Non-first fragment matching** | Expected (enhanced-ip MPCs) | Expected (IPv4 only) | Expected (IPv4 only) | Expected | Verified, IPv4 and IPv6 ([receipt](qualification/amplification-frr-2026-10-19.md)) |

The last three rows are the [ADR 028](../adr/028-amplification-matches.md)
amplification components. They come from vendor documentation, summarized in
[ADR 028 section 7](../adr/028-amplification-matches.md#7-router-reality). Only
FRR has a prefixd receipt for them: the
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
- **Verified** — Has a dated receipt under [`docs/reference/qualification/`](qualification/) (currently FRR control-plane receipts only)
- **Reported (GoBGP, no receipt)** — Historical GoBGP lab or community report without a qualification receipt under `docs/reference/qualification/` (and no IPv6 lab for Juniper)
- **Expected** — Vendor documentation indicates support; not yet tested with prefixd
- **Not working** — Tested but not functioning; investigation ongoing
- **Not supported** — Vendor/platform does not support this feature
- **Supported (untested)** — Vendor documentation indicates support. prefixd sends redirect-to-IP and redirect-to-VRF only for [manual scrubber diversion](../how-to/scrubber-diversion.md) ([ADR 030](../adr/030-scrubber-diversion.md)), and no router in this matrix has been tested with them. A GoBGP software peer has received both from prefixd ([VPN action receipt](qualification/vpn-flowspec-actions-2026-11-08.md))

## Router Import Recipes

These recipes are **not tested on a device** — run a commit check first and try them on one interface before enabling across a router (see [Tested Environments](#tested-environments) below for what has dated lab receipts or historical reports). All addresses and ASNs below use documentation ranges ([RFC 5398](https://www.rfc-editor.org/info/rfc5398) AS `64500` for the router and `64501` for the prefixd speaker; [RFC 5737](https://www.rfc-editor.org/info/rfc5737) IPv4 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; [RFC 3849](https://www.rfc-editor.org/info/rfc3849) IPv6 `2001:db8::/32`).

### Guardrails Common to Every Router

- **Never accept every FlowSpec route.** Restrict imported destination prefixes to host routes (`/32` IPv4, `/128` IPv6) inside your own customer space by default, following [M3AAWG BGP FlowSpec Best Practices](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf).
- **Set a rule or prefix limit above `quotas.max_active_per_pop`.** prefixd defaults to `quotas.max_active_per_pop: 200` (`configs/prefixd.yaml`). Set the router's BGP FlowSpec limit slightly higher (for example `250`, with a `75%` warning threshold per [M3AAWG](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf)) so prefixd's quota trips first and the router limit stays a backstop. **Know what your router does at the limit:** on IOS XR, Junos (`teardown`) and EOS (default `maximum-routes`), exceeding the limit **drops the BGP session**, which withdraws **every** active mitigation rule at once. Non-teardown options vary by vendor and address family (`drop-excess` on Junos drops excess routes; `discard-extra-paths` on IOS XR is documented for unicast only; `warning-only` on EOS and IOS XR only warns without capping or restarting).
- **Keep management interfaces out of FlowSpec.** Exclude out-of-band management (and scrubber-return) interfaces so a misdirected rule cannot cut off router access or loop scrubbed traffic ([M3AAWG](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf)).
- **Why validation is disabled toward prefixd's speaker.** Under [RFC 8955 §6](https://www.rfc-editor.org/info/rfc8955), a FlowSpec route is valid only if the peer advertising it also originated the best-match unicast route for that destination. [RFC 9117](https://www.rfc-editor.org/info/rfc9117) relaxes this for centralized intra-AS controllers, but dedicated FlowSpec speakers that do not advertise customer unicast routes (especially over eBGP) still fail default unicast validation. Disable validation **only** on the dedicated session to your trusted prefixd speaker, never on transit or customer peers.
- **Keep blackhole (RTBH) import host-only.** Match the well-known `BLACKHOLE` community `65535:666` ([RFC 7999](https://www.rfc-editor.org/info/rfc7999)) **and** exact `/32` or `/128` host prefixes inside your own space, add `no-export` or `no-advertise` per RFC 7999, and rewrite the next hop to a discard route.
- **Widening the host-only default for prefix, source-only and scrubber return rules:**
  - *Source-port amplification rules* ([ADR 028](../adr/028-amplification-matches.md)) still carry a `/32` or `/128` destination prefix, so the host-only destination filter accepts them unchanged (keep `guardrails.max_ports` at `5` or lower if peering with FRR).
  - *Manual destination CIDRs and detector prefix rules* (`guardrails.allow_detector_prefix: true`, `dst_prefix_minlen < 32` or `dst_prefix_minlen_v6 < 128`): widen only the FlowSpec destination prefix-length range to match your configured minimum prefix length (for example `ge 24 le 32` on IOS XR or `prefix-length-range /24-/32` on Junos), still scoped to owned customer prefixes. **Never** widen the RTBH blackhole import policy past `/32` or `/128`; prefixd keeps blackholes host-only.
  - *Source-only FlowSpec rules and scrubber diversion return rules* (rules with no destination prefix component): a host-only destination filter **drops them**, including the return rule of a [scrubber diversion](../how-to/scrubber-diversion.md). If you enable source-only rules or scrubber diversions, add a dedicated policy term permitting the expected no-destination rules from your trusted speaker while keeping destination-bearing rules bounded.

---

### Cisco IOS XR (ASR 9000, 7.7.x example) — From Vendor Documentation, Not Yet Tested

> **Not tested on a device:** run `commit check` first and test on one interface before enabling `local-install interface-all` across a router.

| Detail | Value |
|---|---|
| Status | **From vendor documentation, not yet tested on a device** |
| Reference platform & release | ASR 9000, IOS XR 7.7.x+ ([ASR 9000 BGP FlowSpec Guide](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/710x/routing/configuration/guide/b-routing-cg-asr9000-710x/implementing-bgp-flowspec.html), [ASR 9000 FlowSpec Command Reference](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/routing/command/reference/b-routing-cr-asr9000/bgp-flowspec-commands.html), Cisco TechNote 223122, IOS XR 7.7.1 YANG models) |

On IOS XR, a receiving client router activates FlowSpec programming with `flowspec` -> `local-install interface-all` (globally or per VRF), **not** `service-policy type pbr` (which is used on an IOS XR **controller/originator** to convert a local PBR policy into advertised FlowSpec routes).

In IOS XR Route Policy Language (RPL), use `destination-prefix in` (not `destination in`, which matches unicast routes) to filter IPv4/IPv6 FlowSpec destination prefixes. Review these IOS XR caveats before deploying:

- **`maximum-prefix` and `discard-extra-paths`:** `discard-extra-paths` is documented for **unicast only** (and cannot coexist with `soft-reconfiguration inbound`); do not assume it applies under FlowSpec address families without verifying on your IOS XR release. Omitting a non-teardown keyword under `maximum-prefix` tears down the BGP session at the limit and withdraws all rules; `warning-only` logs a warning without dropping excess routes.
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

! 2. VRF import by route target (Cisco TechNote 223122):
!    - CUSTOMER-A imports FlowSpec under `address-family ipv4 flowspec`
!    - SCRUBBER-CLEAN imports the redirect RT under `address-family ipv4 unicast` only
!    Keep scope and redirect RTs distinct per ADR 030.
vrf CUSTOMER-A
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
!    - Confirm non-teardown maximum-prefix options on your release; discard-extra-paths
!      is documented for unicast only
router bgp 64500
  address-family ipv4 flowspec
  !
  address-family ipv6 flowspec
  !
  address-family vpnv4 flowspec
  !
  neighbor 198.51.100.10
    remote-as 64501
    address-family ipv4 flowspec
      route-policy PREFIXD-FS-V4-IN in
      route-policy DROP-ALL out
      validation disable
    !
    address-family ipv6 flowspec
      route-policy PREFIXD-FS-V6-IN in
      route-policy DROP-ALL out
      validation disable
    !
    address-family vpnv4 flowspec
      route-policy PREFIXD-FS-V4-IN in
      route-policy DROP-ALL out
    !
  !
  vrf CUSTOMER-A
    rd 64500:100
    address-family ipv4 flowspec
    !
  !
!

! 4. Install received FlowSpec rules locally; exclude management and scrubber return.
!    PLACEHOLDER interface names below — replace with your actual management and
!    scrubber-return interface names, or those interfaces will NOT be excluded.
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

### Juniper Junos / Junos Evolved — Guarded Recipe (From Vendor Documentation, Not Yet Tested)

| Detail | Value |
|---|---|
| Status | **Guarded recipe below: from vendor documentation, not yet tested with prefixd** (see [Juniper — Verified (GoBGP lab)](#juniper--verified-gobgp-lab) for the earlier GoBGP-only cJunosEvolved run) |
| Reference docs | [Junos `prefix-limit`](https://apps.juniper.net/cli-explorer/info/prefix-limit-edit-protocols-bgp/), [Junos `accepted-prefix-limit`](https://apps.juniper.net/cli-explorer/info/accepted-prefix-limit-edit-protocols-bgp/), [FlowSpec `interface-group` exclude](https://apps.juniper.net/feature-explorer/feature/6090), [FlowSpec term precedence](https://supportportal.juniper.net/s/article/JunOS-Flowspec-rule-precedence-in-case-discard-and-redirect-to-same-prefix) |

- **Term ordering:** Set `routing-options flow term-order standard` so evaluation follows [RFC 8955 §5.1](https://www.rfc-editor.org/info/rfc8955) instead of Junos legacy ordering ([Juniper KB](https://supportportal.juniper.net/s/article/JunOS-Flowspec-rule-precedence-in-case-discard-and-redirect-to-same-prefix)).
- **Limit behavior:** Under `prefix-limit`, `drop-excess` (Junos OS 21.2+ / Junos Evolved 21.3+) drops rules past the maximum without resetting BGP; `teardown` resets the BGP session and withdraws **all** active rules ([Junos `prefix-limit`](https://networkingdocs.hpe.com/documentation/us/en/software/junos/bgp/topics/ref/statement/prefix-limit-edit-protocols-bgp.html)).
- **Management interface exclusion:** Assign `fxp0` (and scrubber-return interfaces) to a filter group and exclude it via `routing-options flow interface-group <id> exclude` ([Juniper Feature Explorer](https://apps.juniper.net/feature-explorer/feature/6090)).
- **Host-only import note:** `from rib inetflow.0` with `route-filter ... prefix-length-range /32-/32` is used to restrict destination prefixes to host routes, with an explicit terminal `reject`. Verify that your Junos release evaluates `route-filter` against the FlowSpec destination component as expected before enforcing.

```junos
# 1. Host-only FlowSpec import policy (widen /32-/32 only if detector/manual CIDRs are enabled)
set policy-options policy-statement PREFIXD-FS-IN term host-v4 from rib inetflow.0
set policy-options policy-statement PREFIXD-FS-IN term host-v4 from route-filter 203.0.113.0/24 prefix-length-range /32-/32
set policy-options policy-statement PREFIXD-FS-IN term host-v4 then accept
set policy-options policy-statement PREFIXD-FS-IN term host-v6 from rib inet6flow.0
set policy-options policy-statement PREFIXD-FS-IN term host-v6 from route-filter 2001:db8:113::/48 prefix-length-range /128-/128
set policy-options policy-statement PREFIXD-FS-IN term host-v6 then accept
set policy-options policy-statement PREFIXD-FS-IN term reject-all then reject

# 2. RFC 8955 term order and management-interface exclusion
set routing-options flow term-order standard
set routing-options flow interface-group 1 exclude
set interfaces fxp0 unit 0 family inet filter group 1

# 3. BGP peering to prefixd speaker (limit above quotas.max_active_per_pop: 200)
set protocols bgp group PREFIXD-FS type external
set protocols bgp group PREFIXD-FS peer-as 64501
set protocols bgp group PREFIXD-FS import PREFIXD-FS-IN
set protocols bgp group PREFIXD-FS neighbor 198.51.100.10 family inet flow no-validate PREFIXD-FS-IN
set protocols bgp group PREFIXD-FS neighbor 198.51.100.10 family inet flow prefix-limit maximum 250
set protocols bgp group PREFIXD-FS neighbor 198.51.100.10 family inet flow prefix-limit drop-excess 75
set protocols bgp group PREFIXD-FS neighbor 198.51.100.10 family inet6 flow no-validate PREFIXD-FS-IN
set protocols bgp group PREFIXD-FS neighbor 198.51.100.10 family inet6 flow prefix-limit maximum 250
set protocols bgp group PREFIXD-FS neighbor 198.51.100.10 family inet6 flow prefix-limit drop-excess 75
```

#### Junos Blackhole (RTBH) Import (Host-Only with `65535:666`)

```junos
set routing-options static route 192.0.2.1/32 discard
set policy-options community PREFIXD-BLACKHOLE members 65535:666

set policy-options policy-statement PREFIXD-RTBH-IN term accept-host from community PREFIXD-BLACKHOLE
set policy-options policy-statement PREFIXD-RTBH-IN term accept-host from route-filter 203.0.113.0/24 prefix-length-range /32-/32
set policy-options policy-statement PREFIXD-RTBH-IN term accept-host then next-hop 192.0.2.1
set policy-options policy-statement PREFIXD-RTBH-IN term accept-host then accept
set policy-options policy-statement PREFIXD-RTBH-IN term reject-all then reject

set protocols bgp group PREFIXD-RTBH type external
set protocols bgp group PREFIXD-RTBH peer-as 64501
set protocols bgp group PREFIXD-RTBH import PREFIXD-RTBH-IN
set protocols bgp group PREFIXD-RTBH neighbor 198.51.100.10 family inet unicast prefix-limit maximum 50
set protocols bgp group PREFIXD-RTBH neighbor 198.51.100.10 family inet unicast prefix-limit drop-excess 75
```

#### Junos Verification, Counters and "Installed But Not Matching"

```junos
# Control-plane FlowSpec routes and validation state
show route table inetflow.0 extensive

# Per-rule hit counters in the generated firewall filter
show firewall filter __flowspec_default_inet__
show firewall filter __flowspec_default_inet6__

# Hardware / PFE filter programming check (run per FPC)
start shell pfe network fpc0
show filter
```

**When a rule is in `inetflow.0` ("installed") but counters stay at zero:**
1. **Validation rejected the route:** check `show route table inetflow.0 extensive` for validation failure (`no-validate` is required when the speaker does not originate unicast routes).
2. **Interface excluded or unbound:** confirm the ingress interface is not in an excluded `interface-group`.
3. **Rule ordering or earlier filter:** verify `term-order standard` is set and no static ingress firewall filter matches/accepts or drops traffic before `__flowspec_default_inet__`.
4. **PFE programming or TCAM limit:** inspect `show filter` on the FPC and check for filters stuck in `NOT CONSISTENT`.

---

### Arista EOS — Guarded Recipe (From Vendor Documentation, Not Yet Tested)

> **Not tested on a device:** run a commit check / dry-run in a lab first and try it on one interface before enabling across a switch.

| Detail | Value |
|---|---|
| Status | **Guarded recipe below: from vendor documentation, not yet tested on a device** (see [Arista — Partially Verified (community GoBGP report)](#arista--partially-verified-community-gobgp-report) for the earlier 7280SR2A GoBGP report without a qualification receipt) |
| Reference docs | [Arista EOS BGP User Manual](https://www.arista.com/en/um-eos/eos-border-gateway-protocol-bgp), Arista AVD EOS CLI schemas (`service routing protocols model`, `router bgp`, `hardware tcam`) |

- **Multi-agent routing and Jericho TCAM profile:** BGP FlowSpec requires `service routing protocols model multi-agent`. On Jericho-based platforms, also configure a FlowSpec-capable TCAM profile under `hardware tcam` (`system profile <profile-name>`) for your platform and EOS release before FlowSpec rules will program into hardware.
- **FlowSpec NLRI filtering limitation:** Standard `ip prefix-list` / `ipv6 prefix-list` match rules inside a BGP `route-map` do not filter inside BGP FlowSpec NLRI components (check your EOS release's Routing Control Functions / FlowSpec policy documentation before relying on router-side NLRI filtering). Enforce host-only bounds in prefixd (`dst_prefix_minlen: 32`, `dst_prefix_minlen_v6: 128`, safelist) and peer only with your trusted internal speaker.
- **No confirmed non-teardown route cap:** By default, exceeding `maximum-routes` **tears down the BGP session** and withdraws all active rules. Adding `warning-only` logs a warning and keeps the session up, but **does not cap or drop excess routes**. No confirmed non-teardown FlowSpec route cap is known on EOS; prefixd's own `quotas.max_active_per_pop` is the active limit.
- **Management interface exclusion:** EOS activates FlowSpec opt-in per data interface (`flow-spec ipv4` / `flow-spec ipv6`), and `Management1` is out-of-band without hardware FlowSpec TCAM programming. Enable `flow-spec` only on edge/customer data interfaces and omit it from management and scrubber-return interfaces.
- **Best-effort TCAM programming:** Monitor ASIC TCAM capacity with `show hardware capacity`.

```eos
! 1. Multi-agent routing model (required for BGP FlowSpec)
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
! 3. Opt in only on data-plane interfaces (never Management1 or scrubber return;
!    replace Ethernet1 with one test interface first)
interface Ethernet1
   no switchport
   flow-spec ipv4
```

#### Arista EOS Verification and Hardware State

```eos
! BGP FlowSpec control-plane table
show bgp flow-spec ipv4
show bgp flow-spec ipv4 detail

! Installed rules, applied interfaces and packet/byte counters
show flow-spec ipv4
show flow-spec ipv6

! Hardware TCAM utilization (inspect Flowspec / TCAM Flowspec rows)
show hardware capacity
```

---

### Nokia SR OS — No Recipe Provided (Untestable)

No SR OS import recipe is shipped here because this project cannot test SR OS (testing requires a licensed Nokia SR-SIM image). See [Nokia SR OS — Expected (untested)](#nokia-sr-os--expected-untested) below. Nokia SR Linux does not support BGP FlowSpec ([Nokia SR Linux — Not supported](#nokia-sr-linux--not-supported)).

---

## Tested Environments

### Juniper — Verified (GoBGP lab)

| Detail | Value |
|---|---|
| Platform | PTX10002 (cJunosEvolved container) |
| Software | Junos Evolved 25.4R1.13-EVO |
| Lab method | Containerlab + cJunosEvolved |
| BGP session | eBGP with GoBGP (AS 65010 ↔ AS 65003) |
| AFI-SAFI | IPv4 FlowSpec only (ipv4-flowspec) |

**Verified operations:** Event ingestion → policy evaluation → GoBGP announce → Junos `inetflow.0` → rate-limit/discard applied → withdraw → rule removed → TTL expiry → automatic withdrawal.

**Known quirks:**
- GoBGP must advertise **only** `ipv4-flowspec` AFI-SAFI to Junos. If `inet-unicast` is also advertised, Junos rejects the session with Open Message Error subcode 7.
- The `no-validate` option is required on the import policy neighbor to accept FlowSpec without validation against unicast routes.
- "License key missing; requires 'BGP' license" warning appears on cJunosEvolved — this is cosmetic only, FlowSpec still works.
- The `FXP0ADDR` management IP token in cJunos startup config must be spelled exactly `FXP0ADDR` (not `FXP0ADDRESS`).

Use the [guarded Junos recipe](#juniper-junos--junos-evolved--guarded-recipe-from-vendor-documentation-not-yet-tested) above rather than an accept-all lab policy in production.

### Arista — Partially Verified (community GoBGP report)

| Detail | Value |
|---|---|
| Platform | 7280SR2A (production hardware) |
| Software | EOS 4.33.5M |
| BGP session | eBGP with GoBGP |
| Reported by | Community user (Neptune Networks) |

**Verified operations:** FlowSpec announce, discard action, withdraw, destination port matching, protocol matching.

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
Arista:  show bgp flow-spec ipv4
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
