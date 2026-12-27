# Vendor Capability Matrix

FlowSpec support varies significantly across router vendors, platforms, and software versions. This page documents what has been tested with prefixd and known limitations.

Juniper has two virtual-router receipts from 2026-12-20. The
[end-to-end receipt](qualification/junos-end-to-end-2026-12-20.md) covers prefixd 0.30.0
with rustbgpd 0.88.0, and ban, unban and expiry with GoBGP 4.10.0. The
[import recipe receipt](qualification/junos-import-recipe-2026-12-20.md) drove rustbgpd
directly. iBGP and hardware are unproven. To set it up, follow the
[Juniper guide](../how-to/juniper.md). The older Juniper and Arista reports below
used **GoBGP**, not rustbgpd, and have no qualification receipts. FRR has dated
prefixd receipts for each speaker from the
[FlowSpec interop lab](../../lab/README.md#flowspec-interop-lab-maintained).
Requalify your exact speaker, router version, address family and action, and
retain dated command and result receipts. FRR RIB receipt alone is
control-plane evidence.

## Support Matrix

| Capability | Juniper (Junos / Junos Evolved) | Arista (EOS) | Cisco (IOS-XR) | Nokia (SR OS) | FRR |
|---|---|---|---|---|---|
| **BGP FlowSpec IPv4** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md), [end to end](qualification/junos-end-to-end-2026-12-20.md)) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **BGP FlowSpec IPv6** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md), [end to end](qualification/junos-end-to-end-2026-12-20.md)) | Expected | Expected | Expected | Verified |
| **Discard action** | Verified on vJunos ([end to end](qualification/junos-end-to-end-2026-12-20.md)) & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Rate-limit (police) action** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md), [end to end](qualification/junos-end-to-end-2026-12-20.md)); **not enforced** in cJunosEvolved container | Not working (under investigation) | Expected | Expected | Verified |
| **Redirect-to-VRF** | Expected | Expected | Expected | Expected | Not usable with prefixd: VPN FlowSpec not negotiated ([receipt](qualification/redirect-frr-2026-12-23.md)) |
| **Redirect-to-IP** | Expected | Expected | Expected | Not supported | IPv4 received, **not enforced**; IPv6 not recognized ([receipt](qualification/redirect-frr-2026-12-23.md)) |
| **Reconciliation (re-announce)** | Verified on vJunos ([end to end](qualification/junos-end-to-end-2026-12-20.md)) | Expected | Expected | Expected | Verified |
| **Withdraw** | Verified on vJunos ([end to end](qualification/junos-end-to-end-2026-12-20.md)) & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Expected | Expected | Expected | Verified |
| **TTL expiry** | Verified on vJunos with prefixd 0.30.0, up to one reconciliation interval late ([end to end](qualification/junos-end-to-end-2026-12-20.md)); newer versions normally remove a rule within about two seconds, not measured on Junos | Expected | Expected | Expected | Verified |
| **Multiple FlowSpec rules** | Verified on vJunos ([receipt](qualification/junos-import-recipe-2026-12-20.md), [end to end](qualification/junos-end-to-end-2026-12-20.md)) | Expected | Expected | Expected | Verified |
| **Destination port matching** | Verified on vJunos ([end to end](qualification/junos-end-to-end-2026-12-20.md)) & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Protocol matching** | Verified on vJunos ([end to end](qualification/junos-end-to-end-2026-12-20.md)) & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Reported (GoBGP, no receipt) | Expected | Expected | Verified |
| **Source port matching** | Verified on vJunos & cJunosEvolved ([receipt](qualification/junos-import-recipe-2026-12-20.md)) | Expected | Expected | Expected | Verified, at most 5 ports per rule ([receipt](qualification/amplification-frr-2026-10-19.md)) |
| **Packet length matching** | Expected | Expected (needs a TCAM length field) | Expected | Expected | Verified ([receipt](qualification/amplification-frr-2026-10-19.md)) |
| **Non-first fragment matching** | Expected (enhanced-ip MPCs) | Expected (IPv4 only) | Untested | Expected | Verified, IPv4 and IPv6 ([receipt](qualification/amplification-frr-2026-10-19.md)) |
| **ICMP type/code matching** | Documented, not qualified by prefixd: `icmp-type`/`icmp-code`, IPv6 `icmp6-type`/`icmp6-code`; `icmp-code` requires `icmp-type` | Documented, not qualified by prefixd: single values; ports or TCP flags with ICMP type/code are infeasible | Documented, not qualified by prefixd: types 7 and 8, single value only | Documented, not qualified by prefixd: types 7 and 8, single value only | Documented, not qualified by prefixd: parsed and prepared only; no filter installed |

The IOS XR column lists test expectations, not verified capabilities. We have
not tested IOS XR. See the [release-specific checks](#cisco-ios-xr--import-checklist-no-tested-recipe).

**Scope of the Juniper column:** "End to end" means that prefixd made the change and
vJunos-router 25.4R1.12 filtered real packets, over eBGP and at most 10.5 Mbit/s. The
other Juniper receipt drove rustbgpd directly. iBGP and hardware routers are unproven.
prefixd has not been run with cJunosEvolved. On cJunosEvolved 25.2R1.8-EVO,
rate-limit rules appeared in `inetflow.0` but **did not enforce rate limiting** and
`show firewall` stayed empty, so rate limiting is **not proven** for Junos Evolved. The
receipt does not show how PTX hardware behaves.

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

The ICMP type/code row comes from vendor documentation, not a dated prefixd
receipt. The existing Junos qualification receipt did not test ICMP types, and
FRR's result is control-plane receipt without filter installation. Junos
documents the dependency of `icmp-code` on `icmp-type`, EOS documents ICMP
type/code with ports or TCP flags as infeasible, IOS XR and SR OS document a
single value only, and FRR recognizes type/code in its parser, validator and
PBR preparation. Requalify each router family with a dated receipt before
claiming support.
prefixd keeps source-port and fragment matches in separate rules, which EOS
requires, and matches only IsF (non-first fragments). Expect EOS to reject or
ignore the IPv6 fragment rule.

**The FRR column shows what FRR receives, not what it enforces.** FRR 10.7.1
installed no filter for any action, discard included, so it dropped and
redirected nothing ([redirect receipt](qualification/redirect-frr-2026-12-23.md)).
The other cells hold for rustbgpd 0.77.0, 0.78.0 and 0.79.0 and for GoBGP 4.10.0
(see [FRR](#frr--verified-control-plane)).
The Nokia column is SR OS, which is untested. SR Linux does not support FlowSpec
(see [SR Linux](#nokia-sr-linux--not-supported)).

**Legend:**
- **Verified** — Has a dated receipt under [`docs/reference/qualification/`](qualification/) (scoped to the exact speaker, router and topology in each receipt)
- **Reported (GoBGP, no receipt)** — Historical GoBGP lab or community report without a qualification receipt under `docs/reference/qualification/`
- **Expected** — Vendor documentation indicates support; not yet tested
- **Documented, not qualified by prefixd** — Vendor documentation describes the capability and its limits; no dated prefixd receipt covers it
- **Not working** — Tested but not functioning; investigation ongoing
- **Not supported** — Vendor/platform does not support this feature

prefixd sends redirect-to-IP and redirect-to-VRF only for [manual scrubber diversion](../how-to/scrubber-diversion.md) ([ADR 030](../adr/030-scrubber-diversion.md)). No router in this matrix has been shown to redirect packets for prefixd. A GoBGP software peer has received both from prefixd ([VPN action receipt](qualification/vpn-flowspec-actions-2026-11-08.md)).

## Before you open a FlowSpec session

A FlowSpec session lets another system change what your router filters, and flaws in
how routers read these routes are found from time to time.

- **Check your vendor's advisories** for your exact release, and upgrade first.
- **Peer only with your own speaker.** Do not turn on FlowSpec toward customers,
  transit or other networks.
- **Use an import policy** that accepts only rules for your own addresses.
- **Do not re-advertise FlowSpec** to other routers unless you need it.

**The import policy has a cost on some Junos releases.** Juniper's CVE-2026-101948
applies only when a FlowSpec import policy is used. Keep the policy anyway: it is
what limits the speaker to rules for your own addresses, and Juniper does not list
removing it as a workaround. The policy does not protect against that flaw. Only a
fixed release does.

Recent FlowSpec advisories found in one search on 2026-12-22. This list is not
complete and is not kept current, so check the vendor's page:

| Router | Found | Vendor's page |
|---|---|---|
| Juniper Junos | [JSA112187](https://supportportal.juniper.net/JSA112187), 2026-10-14: crash, and code execution on Junos OS. See the [fixed releases](../how-to/juniper.md#junos-flowspec-flaws-october-2026) | [Support portal](https://supportportal.juniper.net/) |
| Arista EOS | [Advisory 0142](https://www.arista.com/en/support/advisories-notices/security-advisory/24111-security-advisory-0142) (2026-06-23) and [advisory 0108](https://www.arista.com/en/support/advisories-notices/security-advisory/20689-security-advisory-0108) (2024-11-26): some packets can bypass a FlowSpec **redirect** | [Security advisories](https://www.arista.com/en/support/advisories-notices) |
| FRR | [CVE-2026-37457](https://nvd.nist.gov/vuln/detail/CVE-2026-37457): crash. FRR 10.7.1, the release tested here, has the [fix](https://github.com/FRRouting/frr/commit/0e6882bc72c0278988a47b2f0f73b7a91099a25c) | [Security advisories](https://github.com/FRRouting/frr/security/advisories) |
| Cisco IOS XR | None found, which does not mean there are none | [Security advisories](https://sec.cloudapps.cisco.com/security/center/publicationListing.x) |
| Nokia SR OS | None found, which does not mean there are none | [Product security advisories](https://www.nokia.com/we-are-nokia/security/product-security-advisory/) |

## Router Import Recipes

We publish configuration to paste only for a router we have tested:

- **[Juniper Junos](#juniper-junos--guarded-recipe):** tested on virtual routers with rustbgpd 0.88.0 ([recipe receipt](qualification/junos-import-recipe-2026-12-20.md), [end to end with prefixd](qualification/junos-end-to-end-2026-12-20.md)). Hardware is unproven. The [Juniper guide](../how-to/juniper.md) has the steps around it. The [Junos upstream-blackhole recipe](#juniper-junos--guarded-upstream-blackhole-recipe) was tested on a virtual router running Junos 25.4R1.12 with rustbgpd 0.90.1 and routes injected directly at the speaker ([receipt](qualification/upstream-blackhole-junos-2026-12-25.md)). [Blackhole at transit providers](../how-to/transit-blackhole.md) has the steps around it.
- **[FRR](#frr--guarded-upstream-blackhole-recipe):** the marked upstream-blackhole recipe for FRR 10.7.1, tested with rustbgpd 0.90.0 to 0.90.3 and routes injected directly at the speaker ([receipt](qualification/upstream-blackhole-frr-2026-12-25.md)). [Blackhole at transit providers](../how-to/transit-blackhole.md) has the steps around it.
- **[Cisco IOS XR](#cisco-ios-xr--import-checklist-no-tested-recipe)** and **[Arista EOS](#arista-eos--import-checklist-no-tested-recipe):** a checklist only, not tested.
- **[Nokia SR OS](#nokia-sr-os--no-recipe-provided-untestable):** no recipe.

All addresses and ASNs in these sections use documentation ranges ([RFC 5398](https://www.rfc-editor.org/info/rfc5398), [RFC 5737](https://www.rfc-editor.org/info/rfc5737), [RFC 3849](https://www.rfc-editor.org/info/rfc3849)).

### Guardrails Common to Every Router

- **Never accept every FlowSpec route.** Restrict imported destination prefixes to host routes (`/32` IPv4, `/128` IPv6) inside your own customer space by default, following [M3AAWG BGP FlowSpec Best Practices](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf).
- **Set a rule or prefix limit above `quotas.max_active_per_pop`.** prefixd defaults to `quotas.max_active_per_pop: 200` (`configs/prefixd.yaml`). Set the router's BGP FlowSpec limit slightly higher (for example `250`, with a `75%` warning threshold per [M3AAWG](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf)) so prefixd's quota trips first and the router limit stays a backstop. **Know what your router does at the limit:** many routers close the BGP session by default, which withdraws **every** active rule at once. Options that keep the session may instead drop later rules, and prefixd still reports a dropped rule as announced. See [What happens at the limit](#what-happens-at-the-limit) for the tested Junos behavior.
- **Keep management interfaces out of FlowSpec.** Exclude management (and scrubber-return) interfaces so a misdirected rule cannot cut off router access or loop scrubbed traffic ([M3AAWG](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-flowspec-bp-2019-02.pdf)).
- **Global IPv4 and IPv6 FlowSpec validation.** A dedicated speaker that does not originate the best-match unicast route can fail [RFC 8955 §6](https://www.rfc-editor.org/info/rfc8955) validation. [RFC 9117](https://www.rfc-editor.org/info/rfc9117) relaxes this for centralized intra-AS controllers. If you need an exception, restrict it to the trusted speaker's dedicated session. Never disable validation on transit or customer peers. Do not assume VPN FlowSpec needs the same exception.
- **Keep blackhole (RTBH) import host-only.** Match the well-known `BLACKHOLE` community `65535:666` ([RFC 7999](https://www.rfc-editor.org/info/rfc7999)) **and** exact `/32` or `/128` host prefixes inside your own space, add `no-export` or `no-advertise` per RFC 7999, and rewrite the next hop to a discard route.
  With a VPN default scope, check the forwarding table before relying on a manual blackhole.
  This blackhole goes into the global routing table and may not stop traffic in a VRF unless the router imports the route into that VRF.
- **Widening the host-only default for prefix, source-only and scrubber return rules:**
  - *Source-port amplification rules* ([ADR 028](../adr/028-amplification-matches.md)) still carry a `/32` or `/128` destination prefix, so the host-only destination filter accepts them unchanged (keep `guardrails.max_ports` at `5` or lower if peering with FRR).
  - *Manual destination CIDRs and detector prefix rules* (`guardrails.allow_detector_prefix: true`, `dst_prefix_minlen < 32` or `dst_prefix_minlen_v6 < 128`): widen only the FlowSpec destination prefix-length range to match your configured minimum prefix length (for example `prefix-length-range /24-/32` on Junos), still scoped to owned customer prefixes. **Never** widen the RTBH blackhole import policy past `/32` or `/128`; prefixd keeps blackholes host-only.
  - *Source-only FlowSpec rules and scrubber diversion return rules* (rules with no destination prefix component): a host-only destination filter **drops them**, including the return rule of a [scrubber diversion](../how-to/scrubber-diversion.md). If you enable source-only rules or scrubber diversions, add a dedicated policy term permitting the expected no-destination rules from your trusted speaker while keeping destination-bearing rules bounded.

---

### Cisco IOS XR — Import Checklist (No Tested Recipe)

We have not tested IOS XR, so there is no configuration to paste here. Build the
import policy from Cisco's guides for your platform and release, then test it in a
lab or on one interface before wider use.

**The import must:**

- accept FlowSpec rules only for host destinations (`/32`, `/128`) inside your
  customer blocks, and refuse everything else, including rules with only a source;
- have its own filter and route limit in **every** address family you enable;
- accept blackhole routes only with community `65535:666`, only as host routes
  inside your customer blocks, with NO_EXPORT added and the next hop set to discard;
- keep FlowSpec off management and scrubber-return interfaces;
- send nothing to the speaker.

**Names to look up:**

| Purpose | Name | Source |
|---|---|---|
| Match a FlowSpec destination | `destination-prefix in` | [Cisco 8000, introduced in IOS XR 7.0.12](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/bgp/cumulative/command/reference/b-bgp-cr-cisco8000/m-bgp-flowspec-commands-8k.html) |
| Install received rules; skip an interface | `local-install interface-all`; `ipv4 flowspec disable`, `ipv6 flowspec disable` | [ASR 9000, IOS XR 7.8.x](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r7-8/routing/configuration/guide/b-routing-cg-asr9000-78x/implementing-bgp-flowspec.html) |
| Discard next hop for a blackhole | `set next-hop discard` | [ASR 9000, introduced in IOS XR 4.3.0](https://www.cisco.com/c/en/us/support/docs/routers/asr-9000-series-aggregation-services-routers/116386-configure-asr9000-00.html), source-based iBGP example |
| Check VPNv4 receipt and VRF counters | `show bgp vpnv4 flowspec`, `show flowspec vrf <name> ipv4 detail` | [ASR 9000, IOS XR 7.8.2, TechNote 223122](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html) |
| Check VPNv6 receipt | `show bgp vpnv6 flowspec` | [Cisco 8000 IOS XR guide, including 25.4.1](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/bgp/bgp-config-cisco8000/r-wrapper-bgp-flowspec/c-bgp-flowspec.html), not evidence for ASR 9000 |

**Traps:**

- **VRFs:** never move a live customer interface into a new VRF to enable FlowSpec.
  Without unicast routing in that VRF, the customer loses service.
- **VPN filters:** test the destination filter and route limit in each VPN
  family. A working global filter does not prove that VPN imports are safe.
  Check what exceeding the limit does to other routes on the session.
  The [Cisco 8000 maximum-prefix guide](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/bgp/bgp-config-cisco8000/r-wrapper-bgp-prefix-management-and-session-parameters/bgp-maximum-prefix-and-discard-extra-paths.html)
  says to configure limits explicitly starting with IOS XR 7.3.1. Its
  `maximum-prefix` example with `discard-extra-paths` drops excess routes
  without resetting the session and excludes soft reconfiguration. The
  example uses IPv4 unicast, not VPN FlowSpec.
- **Redirect VRF:** check its route to the scrubber. The
  [ASR 9000 IOS XR 7.8.2 example](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html)
  uses a default route to forward redirected traffic.
- **Validation:** the [ASR 9000 IOS XR 7.8.x guide](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r7-8/routing/configuration/guide/b-routing-cg-asr9000-78x/implementing-bgp-flowspec.html)
  says validation is on by default for global IPv4 and IPv6 FlowSpec.
  **VPN FlowSpec routes are not validated.** Do not turn off validation
  to fix a missing VPN rule. Check the VPN family, RT import and policy.
- **Interfaces and line cards:** the [ASR 9000 IOS XR 7.8.x restrictions](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r7-8/routing/configuration/guide/b-routing-cg-asr9000-78x/implementing-bgp-flowspec.html)
  list unsupported first-generation Ethernet cards. FlowSpec cannot share
  an interface with PBR or MAP-E. With PBR, the router can ignore FlowSpec
  without an error.

Send us a dated receipt from your router and we will add a tested recipe; see
[Contributing Test Results](#contributing-test-results).

---

### Juniper Junos — Guarded Recipe

| Detail | Value |
|---|---|
| Status | Tested with rustbgpd 0.88.0 on one virtual router, vJunos-router 25.4R1.12. cJunosEvolved 25.2R1.8-EVO accepts the same lines and gave the same import, discard and blackhole results, but **did not enforce the rate limit** and showed no FlowSpec counters |
| Evidence | [Recipe receipt](qualification/junos-import-recipe-2026-12-20.md) and [end-to-end receipt with prefixd](qualification/junos-end-to-end-2026-12-20.md), both 2026-12-20. Virtual router only: no hardware PFE, scale or performance result |
| Minimum release | One with the [October 2026 FlowSpec fixes](../how-to/juniper.md#junos-flowspec-flaws-october-2026). Both tested releases are affected. `drop-excess` needs [Junos 21.2 or Junos Evolved 21.3R1](https://networkingdocs.hpe.com/documentation/us/en/software/junos/cli-reference/topics/ref/statement/prefix-limit-edit-protocols-bgp.html). See [check your router first](../how-to/juniper.md#1-check-your-router-first) |
| Speaker side | [Juniper guide](../how-to/juniper.md#3-prepare-prefixd) |
| Reference docs | [`prefix-limit`](https://apps.juniper.net/cli-explorer/info/prefix-limit-edit-protocols-bgp/), [`accepted-prefix-limit`](https://apps.juniper.net/cli-explorer/info/accepted-prefix-limit-edit-protocols-bgp/), [FlowSpec `interface-group` exclude](https://apps.juniper.net/feature-explorer/feature/6090) |

Replace these values before you paste: customer blocks `203.0.113.0/24` and
`2001:db8:113::/48`, speaker `198.51.100.10` and its AS `64501`, and the excluded
interface `ge-0/0/2`.

Paste all 41 lines. If Junos refuses **any** line, run `rollback 0` and start again.
Each line loads by itself, so a `flow` term that lost its `route-filter` line would
accept every rule in that table, and `commit check` would still pass. This follows from how
Junos evaluates a term; we did not test it. Before you commit, run
`show policy-options policy-statement PREFIXD-IN` and check that:

- all four accept terms have both `from rib` and `route-filter`;
- both blackhole terms also have `from community`;
- `reject-all` is last.

Then run `commit check` and `commit confirmed 10`, and confirm with `commit` within
ten minutes.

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

Juniper's [`interface-group` reference](https://networkingdocs.hpe.com/documentation/us/en/software/junos/cli-reference/topics/ref/statement/interface-group-group-id-exclude-edit-routing-options.html)
says not to use this statement with BGP FlowSpec on QFX10000 or Junos-based PTX, and
that on PTX the group applies to the whole port, not one unit. Use the unit number
your interface really has; `unit 0` is only an example.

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

### Juniper Junos — Guarded Upstream-Blackhole Recipe

| Detail | Value |
| --- | --- |
| Status | Tested with rustbgpd 0.90.1 on one virtual router running Junos 25.4R1.12 ([receipt](qualification/upstream-blackhole-junos-2026-12-25.md)) |
| Evidence | [Marked upstream-blackhole recipe receipt](qualification/upstream-blackhole-junos-2026-12-25.md), 2026-12-25. Control plane and router RIB/FIB on a virtual router only; no forwarded packets, MX hardware, or real provider acceptance or discard |
| Reference docs | [Routing policy chains](https://networkingdocs.hpe.com/documentation/us/en/software/junos/routing-policy/topics/concept/policy-routing-policies-chain-evaluation-method.html), [`community` policy options](https://networkingdocs.hpe.com/documentation/us/en/software/junos/cli-reference/topics/ref/statement/community-edit-policy-options.html), [`insert`](https://networkingdocs.hpe.com/documentation/us/en/software/junos/cli-reference/topics/ref/command/insert.html), [BGP policy hierarchy](https://networkingdocs.hpe.com/documentation/us/en/software/junos/bgp/topics/topic-map/basic-routing-policies.html) |

> **The receipt did not use prefixd.** It injected the marked routes directly at
> rustbgpd. See [blackhole at transit providers](../how-to/transit-blackhole.md) for the
> whole setup with its practice test.

One route per victim carries `65535:666`, standard communities and one
large-community marker per chosen provider. The edge discards it locally and
exports it only to matching providers, replacing all communities with that
provider's list. Unmarked routes fall through to `PREFIXD-IN` as local
blackholes with `no-export` and `next-hop discard`.

**Junos 25.4R1.12 behavior:** Junos does not auto-add `no-export` on
`65535:666`, so `PREFIXD-IN` adds it. Any route with `no-export` at import is
suppressed before eBGP export runs, even if export runs `community set`.
`PREFIXD-RTBH-IN` therefore matches marked host routes ahead of `PREFIXD-IN`,
sets `next-hop discard`, deletes `65535:666` (so mixed-vendor iBGP peers like
FRR do not add `no-export`), and omits `no-export`. Export `community set`
replaces both standard and large communities. Multiple names in
`from community [ A B ]` are OR; multiple members in one `community` are AND.

Substitute real values for `203.0.113.0/24`, `2001:db8:113::/48`, speaker AS
64500 (`198.51.100.1`), edge AS 64501, provider A (`65535:666`) and provider B
(`64503:666`). These match the FRR upstream recipe and differ from the
[FlowSpec recipe](#juniper-junos--guarded-recipe) and
[Juniper guide](../how-to/juniper.md#3-prepare-prefixd) (speaker AS 64501 at
`198.51.100.10`). Set `local_ipv6_nexthop` on the speaker for IPv6 over the
IPv4 session. Providers see `<edge-as> <speaker-as>` (for example
`64501 64500`): confirm accepted origin ASes with each provider and check
`AS path:` in `advertising-protocol`. If the speaker uses a private AS
(`64512`–`65534`), `set protocols bgp group PROVIDER-A remove-private` strips
it so the provider sees only the edge AS (tested with speaker AS `64512` on
Junos 25.4R1.12). It applies to every route sent to that group, and the
rollback below does not remove it.

**Never bind these export policies alone.** Junos's default eBGP export action
accepts active BGP routes that fall off the chain. Always prepend with `set`
and `insert ... before ...` ahead of an existing policy ending in `then reject`.

**Match each session's exact policy level.** This recipe covers the main
routing instance only (routing-instance sessions do not match `rib inet.0` /
`inet6.0`). A neighbor's own `import` or `export` statement replaces the
group's, and the group's replaces the global one under `protocols bgp`. Junos
does not document how a statement under `family <nlri>` ranks, and it was not
tested: move such a policy to the group or neighbor first.
List every active statement (including routing instances and logical systems):

```junos
show configuration | display inheritance | display set | match "protocols bgp.*(import|export)"
```

- **Several policies in one list:** insert before the **first** policy.
- **Inherited from `apply-groups`:** write the full list on the session first,
  then `insert`.
- **No policy at any level:** check `Default eBGP mode` in `show bgp summary`.
  Where a direction is `accept`, use `set` without `insert`. Where it is
  `reject` (`defaults ebgp no-policy`), Junos already refuses every route in
  that direction, so no guard is needed there until a policy is added. This
  applies to eBGP only: an iBGP group without an export policy always needs the
  guard, with `set` and no `insert`. A provider session without an export policy
  first needs one that ends in `then reject`.

Below, `OPERATOR-IN`, `OPERATOR-OUT` and `OPERATOR-IBGP-OUT` represent the
first existing policy in each list, and `PREFIXD-IN` is the speaker import
policy.

**Paste and commit rule:** if Junos refuses **any** line, run `rollback 0` and
start again — `commit check` accepts terms missing `community`, `route-filter`
or `then reject`. Before every commit, run
`show | display set | match "PREFIXD-RTBH|PREFIXD-MARKER|PREFIXD-PROVIDER"` to
confirm the exact line count and that every allow/marked term has `rib`,
`community` and `route-filter`, and every `reject-marked` term has `then reject`.
Run `commit check` (zero warnings), `commit confirmed 10`, the step's checks,
and an explicit `commit` before pasting the next step. In configuration mode,
put `run` before each `show bgp`, `show route` and `show system` check. Juniper
documents that `commit check` also confirms a pending `commit confirmed`, so never start the next step before checking this one.

**Step 1 — Guard every non-speaker eBGP session and iBGP on every border router:**

```junos
set policy-options community PREFIXD-MARKER-A members large:64500:900:1
set policy-options community PREFIXD-MARKER-B members large:64500:900:2
set policy-options policy-statement PREFIXD-RTBH-GUARD-IN term reject-marked from community [ PREFIXD-MARKER-A PREFIXD-MARKER-B ]
set policy-options policy-statement PREFIXD-RTBH-GUARD-IN term reject-marked then reject
set policy-options policy-statement PREFIXD-RTBH-GUARD-OUT term reject-marked from community [ PREFIXD-MARKER-A PREFIXD-MARKER-B ]
set policy-options policy-statement PREFIXD-RTBH-GUARD-OUT term reject-marked then reject
set protocols bgp group PROVIDER-A import PREFIXD-RTBH-GUARD-IN
insert protocols bgp group PROVIDER-A import PREFIXD-RTBH-GUARD-IN before OPERATOR-IN
set protocols bgp group PROVIDER-A export PREFIXD-RTBH-GUARD-OUT
insert protocols bgp group PROVIDER-A export PREFIXD-RTBH-GUARD-OUT before OPERATOR-OUT
set protocols bgp group PROVIDER-B import PREFIXD-RTBH-GUARD-IN
insert protocols bgp group PROVIDER-B import PREFIXD-RTBH-GUARD-IN before OPERATOR-IN
set protocols bgp group PROVIDER-B export PREFIXD-RTBH-GUARD-OUT
insert protocols bgp group PROVIDER-B export PREFIXD-RTBH-GUARD-OUT before OPERATOR-OUT
set protocols bgp group UNSELECTED import PREFIXD-RTBH-GUARD-IN
insert protocols bgp group UNSELECTED import PREFIXD-RTBH-GUARD-IN before OPERATOR-IN
set protocols bgp group UNSELECTED export PREFIXD-RTBH-GUARD-OUT
insert protocols bgp group UNSELECTED export PREFIXD-RTBH-GUARD-OUT before OPERATOR-OUT
set protocols bgp group IBGP export PREFIXD-RTBH-GUARD-OUT
insert protocols bgp group IBGP export PREFIXD-RTBH-GUARD-OUT before OPERATOR-IBGP-OUT
```

Read-back: **15 lines** for the four groups shown: 8 for the policies and
markers, plus one for each `import` or `export` guard you bind. (`display set`
expands `[ PREFIXD-MARKER-A PREFIXD-MARKER-B ]` to one line per marker.) With
other groups or more providers, work out your own number first; the totals below
move with it. After `commit confirmed 10`, check
`show bgp neighbor <peer> | match "Import:|Export:"` lists
`PREFIXD-RTBH-GUARD-IN` first on import and `PREFIXD-RTBH-GUARD-OUT` first on
export for every non-speaker eBGP neighbor, and `PREFIXD-RTBH-GUARD-OUT` first
on export for iBGP, then run `commit`.

**Step 2 — Permit each marker toward its provider on the edge router:**

Keep `PREFIXD-RTBH-GUARD-OUT` behind the permit so a failed `insert` leaves the
guard first and other markers still hit it.

```junos
set policy-options community PREFIXD-PROVIDER-A members 65535:666
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v4 from rib inet.0
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v4 from community PREFIXD-MARKER-A
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v4 from route-filter 203.0.113.0/24 prefix-length-range /32-/32
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v4 then community set PREFIXD-PROVIDER-A
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v4 then next-hop self
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v4 then accept
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v6 from rib inet6.0
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v6 from community PREFIXD-MARKER-A
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v6 from route-filter 2001:db8:113::/48 prefix-length-range /128-/128
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v6 then community set PREFIXD-PROVIDER-A
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v6 then next-hop self
set policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A term allow-v6 then accept
set protocols bgp group PROVIDER-A export PREFIXD-RTBH-TO-PROVIDER-A
insert protocols bgp group PROVIDER-A export PREFIXD-RTBH-TO-PROVIDER-A before PREFIXD-RTBH-GUARD-OUT
```

Mirror for `PROVIDER-B` (`PREFIXD-MARKER-B`, `PREFIXD-PROVIDER-B` `64503:666`).
Read-back: **+14 lines per provider** (**43 total** with two). After
`commit confirmed 10`, check `show bgp neighbor <provider> | match "Export:"`
prints `[ PREFIXD-RTBH-TO-PROVIDER-A PREFIXD-RTBH-GUARD-OUT OPERATOR-OUT ]`
(never alone), then `commit`.

**To add a provider later,** work in this order, and check and commit each part
on every router before the next. The lab did not run this order:

1. Define the new marker and add it to `PREFIXD-RTBH-GUARD-IN` and
   `PREFIXD-RTBH-GUARD-OUT` on **every** border router.
2. Add the provider's permit on the edge as in step 2.
3. Only then add the marker to `PREFIXD-RTBH-IN`, and to
   `PREFIXD-RTBH-IBGP-OUT` if you use it.

Until part 3, a route with only the new marker stays local. If part 3 comes
before a border router has the new guard, that router can pass the route on to
its other peers.

**Step 3 — Accept marked routes without `no-export` from the speaker:**

Confirm `show system commit` on every border router has no `rollback pending`
and `show bgp neighbor` still lists the step 1 guards: first in every list, or
second behind `PREFIXD-RTBH-TO-PROVIDER-*` in a provider's export list.

```junos
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v4 from rib inet.0
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v4 from community [ PREFIXD-MARKER-A PREFIXD-MARKER-B ]
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v4 from route-filter 203.0.113.0/24 prefix-length-range /32-/32
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v4 then community delete PREFIXD-BLACKHOLE
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v4 then next-hop discard
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v4 then accept
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v6 from rib inet6.0
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v6 from community [ PREFIXD-MARKER-A PREFIXD-MARKER-B ]
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v6 from route-filter 2001:db8:113::/48 prefix-length-range /128-/128
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v6 then community delete PREFIXD-BLACKHOLE
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v6 then next-hop discard
set policy-options policy-statement PREFIXD-RTBH-IN term marked-v6 then accept
set policy-options policy-statement PREFIXD-RTBH-IN term reject-marked from community [ PREFIXD-MARKER-A PREFIXD-MARKER-B ]
set policy-options policy-statement PREFIXD-RTBH-IN term reject-marked then reject
set protocols bgp group PREFIXD import PREFIXD-RTBH-IN
insert protocols bgp group PREFIXD import PREFIXD-RTBH-IN before PREFIXD-IN
```

Read-back: **+18 lines** (**61 total**). After `commit confirmed 10`, confirm
`show bgp neighbor <speaker> | match "Import:"` lists
`[ PREFIXD-RTBH-IN PREFIXD-IN ]`, send a test marked route and run the first
live delivery checks (IPv4 and IPv6) before running `commit`:

```junos
show route table inet.0 203.0.113.50/32 exact extensive
show route forwarding-table destination 203.0.113.50/32
show route advertising-protocol bgp 198.51.100.6 203.0.113.50/32 exact extensive
show route advertising-protocol bgp 198.51.100.14 203.0.113.50/32 exact
```

In `*BGP` (not the `TSI:` header above it), confirm `Next hop type: Discard`,
no `no-export` and the `large:` marker; confirm `dscd` in the forwarding table;
confirm the selected provider's `advertising-protocol` shows only its community
list and no markers; and confirm `advertising-protocol` is empty for **every**
other eBGP peer on **every** border router.

**Optional step — Propagate marked routes over iBGP:** keep
`PREFIXD-RTBH-GUARD-OUT` on `IBGP` unless other borders need marked routes, and
only after step 1 is confirmed (no `rollback pending`) on every border router:

```junos
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v4 from rib inet.0
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v4 from community [ PREFIXD-MARKER-A PREFIXD-MARKER-B ]
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v4 from route-filter 203.0.113.0/24 prefix-length-range /32-/32
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v4 then next-hop self
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v4 then accept
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v6 from rib inet6.0
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v6 from community [ PREFIXD-MARKER-A PREFIXD-MARKER-B ]
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v6 from route-filter 2001:db8:113::/48 prefix-length-range /128-/128
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v6 then next-hop self
set policy-options policy-statement PREFIXD-RTBH-IBGP-OUT term allow-marked-v6 then accept
set protocols bgp group IBGP export PREFIXD-RTBH-IBGP-OUT
insert protocols bgp group IBGP export PREFIXD-RTBH-IBGP-OUT before PREFIXD-RTBH-GUARD-OUT
```

Read-back: **+13 lines** (**74 total**). Check `show bgp neighbor <ibgp-peer> | match "Export:"`
lists `[ PREFIXD-RTBH-IBGP-OUT PREFIXD-RTBH-GUARD-OUT OPERATOR-IBGP-OUT ]` and
no border advertises marked routes to unselected eBGP peers, then `commit`.

**Step 4 — Add the providers to prefixd.** First raise the provider prefix limits
above normal routes plus `blackhole.max_active_per_pop`, and
[decide about Graceful Restart](../how-to/transit-blackhole.md#graceful-restart-on-or-off);
keep LLGR off on this path. Then add
[`blackhole.upstreams`](configuration.md#transit-providers) and run the
[practice test](../how-to/transit-blackhole.md#practice-test).

**Rollback, in reverse order.** Withdraw every marked route at its source and
confirm none remain on the edge, borders or providers, then paste and commit one
block at a time.

1. The optional iBGP permit, if installed:

```junos
delete protocols bgp group IBGP export PREFIXD-RTBH-IBGP-OUT
delete policy-options policy-statement PREFIXD-RTBH-IBGP-OUT
commit check
commit
```

2. Step 3. `PREFIXD-IN` keeps FlowSpec and local blackholes:

```junos
delete protocols bgp group PREFIXD import PREFIXD-RTBH-IN
delete policy-options policy-statement PREFIXD-RTBH-IN
commit check
commit
```

3. Step 2. `PREFIXD-RTBH-GUARD-OUT` stays in place on each provider:

```junos
delete protocols bgp group PROVIDER-A export PREFIXD-RTBH-TO-PROVIDER-A
delete protocols bgp group PROVIDER-B export PREFIXD-RTBH-TO-PROVIDER-B
delete policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-A
delete policy-options policy-statement PREFIXD-RTBH-TO-PROVIDER-B
delete policy-options community PREFIXD-PROVIDER-A
delete policy-options community PREFIXD-PROVIDER-B
commit check
commit
```

4. Step 1 last. Also remove the guard from every other group that has it, or
   `commit check` refuses the block:

```junos
delete protocols bgp group PROVIDER-A import PREFIXD-RTBH-GUARD-IN
delete protocols bgp group PROVIDER-A export PREFIXD-RTBH-GUARD-OUT
delete protocols bgp group PROVIDER-B import PREFIXD-RTBH-GUARD-IN
delete protocols bgp group PROVIDER-B export PREFIXD-RTBH-GUARD-OUT
delete protocols bgp group UNSELECTED import PREFIXD-RTBH-GUARD-IN
delete protocols bgp group UNSELECTED export PREFIXD-RTBH-GUARD-OUT
delete protocols bgp group IBGP export PREFIXD-RTBH-GUARD-OUT
delete policy-options policy-statement PREFIXD-RTBH-GUARD-IN
delete policy-options policy-statement PREFIXD-RTBH-GUARD-OUT
delete policy-options community PREFIXD-MARKER-A
delete policy-options community PREFIXD-MARKER-B
commit check
commit
```

Confirm `show configuration | display set | match "PREFIXD-RTBH|PREFIXD-MARKER|PREFIXD-PROVIDER"`
prints nothing. If a marked route was exported while a guard was removed,
withdraw that prefix at the router that learned it and check the providers.

---

### Arista EOS — Import Checklist (No Tested Recipe)

We have not tested an EOS import policy, so there is no configuration to paste here.
Build it from Arista's manual for your platform and release, then test it in a lab
or on one interface before wider use. The only EOS result we have is a
[community report](#arista--reported-community-gobgp-report) without a receipt.

Statements marked † come from search extracts of the Arista manual (EOS 4.36 and 4.37)
and the linked forum post. We could not open the full pages, so check them yourself.

**The import must:**

- accept FlowSpec rules only for host destinations (`/32`, `/128`) inside your
  customer blocks, and refuse everything else, including rules with only a source;
- have its own filter and route limit in **every** address family you enable;
- accept blackhole routes only with community `65535:666`, only as host routes
  inside your customer blocks, with NO_EXPORT added and a next hop that discards;
- keep FlowSpec off management and scrubber-return interfaces;
- send nothing to the speaker.

**Names to look up:**

| Purpose | Name | Source |
|---|---|---|
| Filter FlowSpec rules | `rcf in`, attribute `flowspec.destination.prefix` † | [Routing Control Functions](https://www.arista.com/en/um-eos/eos-routing-control-functions) |
| Enable FlowSpec for the peer and on an interface | `address-family flow-spec`, `flow-spec ipv4 ipv6` † | [BGP chapter](https://www.arista.com/en/um-eos/eos-border-gateway-protocol-bgp) |
| Limit received routes | `maximum-routes`, `warning-only` † | [BGP chapter](https://www.arista.com/en/um-eos/eos-border-gateway-protocol-bgp) |
| Check received and installed rules | `show bgp flow-spec ipv4`, `show flow-spec ipv4` † | [BGP chapter](https://www.arista.com/en/um-eos/eos-border-gateway-protocol-bgp) |

**Traps:**

- **No filter by default:** without a Routing Control Function (RCF) or another import
  policy, plan for EOS accepting every rule the speaker sends. Prove that a rule
  outside your blocks is refused.
- **Limit:** by default, going above `maximum-routes` disables the peering †, which
  withdraws every rule. What `warning-only` does is disputed: the manual says it
  keeps the session and drops later prefixes †, but an
  [Arista forum post](https://eos.arista.com/forum/preventing-bgp-maximum-routes-overflow/)
  says it only warns †. Test it with FlowSpec before you rely on it.
- **VRFs:** never move a live customer interface into a new VRF to enable FlowSpec.
  Without unicast routing in that VRF, the customer loses service.
- **Redirect VRF:** it needs a route to the scrubber, or redirected traffic is lost.
- **Validation:** the speaker does not originate the customer's unicast route. Check
  how your release validates FlowSpec, and relax it only on this session.
- **TCAM:** FlowSpec needs a TCAM profile that includes it †. Check that each rule is
  installed, not only received.

Send us a dated receipt from your router and we will add a tested recipe; see
[Contributing Test Results](#contributing-test-results).

---

### FRR — Guarded Upstream-Blackhole Recipe

| Detail | Value |
| --- | --- |
| Status | FRR 10.7.1 with rustbgpd 0.90.0 to 0.90.3 in an isolated lab ([receipt](qualification/upstream-blackhole-frr-2026-12-25.md)); IPv4 and IPv6 unicast over IPv4 transport, two provider receivers, unselected eBGP peers, and a second border over iBGP with its own unselected eBGP peer |
| Evidence | [Marked upstream-blackhole recipe receipt](qualification/upstream-blackhole-frr-2026-12-25.md), 2026-12-25. Control-plane, zebra RIB and kernel FIB only; no packet forwarding, provider acceptance or provider discard result |
| Exact lab files | [`lab/interop/configs/rtbh/`](../../lab/interop/configs/rtbh/) and [`lab/interop/rtbh_frr.py`](../../lab/interop/rtbh_frr.py); `just interop-frr-rtbh` |

> **The receipt did not use prefixd.** It injected the marked routes directly at
> rustbgpd with `rbgp`. See
> [blackhole at transit providers](../how-to/transit-blackhole.md) for the whole setup
> with its practice test, and the
> [Junos upstream-blackhole recipe](#juniper-junos--guarded-upstream-blackhole-recipe).

One route per victim carries `65535:666`, the standard communities and one
large-community marker per selected provider. The edge drops it locally and
exports it only to the provider whose marker it carries, replacing all standard
communities with that provider's complete list and removing every marker. A
route without a marker is a local blackhole: it keeps `65535:666`, so FRR adds
`no-export` and keeps it away from every eBGP peer.

**FRR 10.7.1 behavior:** FRR adds `no-export` after the input route-map and
checks it before the output route-map, so import cannot delete it and an export
map cannot rescue it. The marked-route import term removes `65535:666` with
`set community none` before FRR's check; no `no-export` is added and the route
can reach its provider. Never add `no-export` or `no-advertise` on that term;
delivery stops even if the export map replaces communities. Keep
`bgp ebgp-requires-policy` at its default (enabled in FRR 10.7.1 traditional)
and give every eBGP neighbor an explicit inbound and outbound map.

Replace the documentation values (`203.0.113.0/24` and `2001:db8:113::/48` are
the authorized block; edge AS 64501, speaker AS 64500 at 198.51.100.1,
provider A AS 64502 at 198.51.100.6 with list `{65535:666}`, provider B AS 64503
at 198.51.100.10 with list `{64503:666}`, unselected AS 64504 at 198.51.100.14,
border2 AS 64501 at 198.51.100.18, its unselected AS 64505 at 198.51.100.22).
Set a static discard next hop (`ip route 192.0.2.1/32 blackhole`, `ipv6 route
2001:db8:ffff::1/128 blackhole`) and mirror the V4 terms for V6 with
`ipv6 address prefix-list`, `ipv6 next-hop global` and the V6 prefix lists.
The speaker needs `local_ipv6_nexthop` when IPv6 travels over an IPv4 eBGP
session. Set it to the speaker's on-link address on the shared link so the edge
can resolve a valid best path; with an unreachable address the edge never uses
the route. The edge
needs `neighbor <border> next-hop-self` in both address families for iBGP.
Providers see `<edge-as> <speaker-as>` in the AS path (`64501 64500` here), so
ask each provider which origin AS it accepts for blackhole routes.

**Never bind these terms as a replacement outbound map.** They go at the top of
the operator's own outbound map for that neighbor, with the operator's existing
terms renumbered after them and the implicit deny left in place. No permit-all
term belongs anywhere in the recipe. A small operator map, showing only its own
prefixes and the implicit deny, looks like this (provider A; provider B uses
`MARKER-B` and `64503:666`):

```frr
ip prefix-list PREFIXD-HOST-V4 permit 203.0.113.0/24 ge 32 le 32
ip prefix-list OPERATOR-OWN-V4 permit 203.0.113.0/24
bgp community-list standard BLACKHOLE permit 65535:666
bgp large-community-list standard MARKER-A permit 64500:900:1
bgp large-community-list standard MARKER-B permit 64500:900:2
bgp large-community-list standard MARKERS permit 64500:900:1
bgp large-community-list standard MARKERS permit 64500:900:2

route-map OPERATOR-TO-PROVIDER-A-OUT-V4 permit 10
 match large-community MARKER-A
 match ip address prefix-list PREFIXD-HOST-V4
 set community 65535:666
 set large-community none
exit
route-map OPERATOR-TO-PROVIDER-A-OUT-V4 deny 20
 match large-community MARKERS
exit
route-map OPERATOR-TO-PROVIDER-A-OUT-V4 permit 30
 match ip address prefix-list OPERATOR-OWN-V4
exit
```

Terms 10 and 20 are the recipe terms at the top of the operator's map; term 30
stands for the operator's existing own-prefix permit, with the implicit deny
after it. It names the exact network, so no host route leaves through it; only
the lab also permits more specific routes there, for its control routes. Put the same top terms into every other outbound map:

- **Other eBGP peers (unselected, speaker):** `deny 10 match large-community
  MARKERS`, then the operator's own-prefix term and implicit deny.
- **Provider permits:** also require `match ip address prefix-list
  PREFIXD-HOST-V4`, so only an authorized host route carrying that marker can be
  rewritten to the provider's trigger list.
- **Trusted speaker import (edge):** permit marked host routes first with `set
  community none` and the static discard next hop; then permit unmarked
  `65535:666` host routes, keeping BLACKHOLE so FRR adds `no-export`, again
  with the discard next hop; the operator's own inbound terms follow.
- **Every other eBGP import, on every border router:** place `deny 10 match
  large-community MARKERS` at the top of the operator's own inbound map before
  its normal terms. Deny is the safe form: deleting only the marker values with
  `set large-comm-list ... delete` would accept the route, and the operator's
  own outbound terms could then re-export it. The speaker is the only exception.
- **iBGP to the second border:** if outbound iBGP is filtered, permit marked
  host routes unchanged (so the border's eBGP guard sees them), deny other
  markers, then permit the operator's own prefixes. Apply the eBGP import guard
  and the eBGP export guard on the second border too.

**Install order.** Install and check each step before the next; prefixd cannot
check any of it.

1. **On every border router, reject marked routes toward every eBGP peer and
   refuse marked imports from every non-speaker eBGP peer.** Put the guard term
   at the top of each neighbor's existing outbound map (no permit-all) and the
   import guard at the top of each non-speaker inbound map. Check that the
   border router has a valid best path first, then that `advertised-routes`
   toward every eBGP peer does not list the marked route, and that a marked
   route from a peer is absent from the BGP table.
2. **On the edge, permit each marker only toward its provider ahead of the
   generic reject.** Put the marker-host permit term first, set the provider's
   complete community list, remove markers with `set large-community none`, and
   keep the operator's own-prefix term and implicit deny after it. Check each
   provider's raw `received-routes` and stored JSON: only its own list, no
   marker.
3. **On the edge, accept marked routes without `no-export` and discard locally
   from the speaker only.** Match the marker and host prefix before the local
   blackhole term, remove `65535:666` with `set community none`, and set the
   static discard next hop. Check the edge table has no `no-export`, zebra and
   the kernel show a blackhole route, and no unselected peer receives it.
4. **Add [`blackhole.upstreams`](configuration.md#transit-providers) in prefixd.**
   First verify that provider session prefix limits exceed normal announcements plus
   `blackhole.max_active_per_pop`, and
   [decide about Graceful Restart](../how-to/transit-blackhole.md#graceful-restart-on-or-off);
   keep LLGR off on this path. Then run the
   [practice test](../how-to/transit-blackhole.md#practice-test): provider acceptance,
   discard and stale retention are not proven by this recipe or by prefixd. A
   [lab with prefixd](qualification/upstream-blackhole-controller-frr-2026-12-25.md)
   measured how long FRR routers keep a route.

**To add a provider later,** add its marker to `MARKERS` on every other border
router first and on the edge last (the lab did not run this order). The edge uses the same list to accept marked
routes from the speaker, so an edge that knows the new marker too early can send
such a route to a border router that does not refuse it yet.

**Rollback, in reverse order.** Remove the provider from `blackhole.upstreams`
last-added first, and router steps only after no marked route exists.

1. Withdraw every marked route at its source; verify the edge, every border
   router and every provider Adj-RIB-Out has none.
2. Remove the edge marked-route import/discard bindings and terms (step 3),
   keeping the ordinary local BLACKHOLE handling if still needed.
3. Remove provider marker permits or revert those neighbors to the own-prefix
   map with the generic marker reject (step 2).
4. Remove the marked-route export and import guards (step 1) last. If a marked
   route was exported while a guard was removed, withdraw that prefix at the
   router that learned it and check providers.

**Verify on FRR:** `show bgp ipv4 unicast <victim>/32 json` (and IPv6) on the
edge, providers and unselected peers; `show bgp ipv4 unicast neighbors
<provider> advertised-routes <victim>/32 json`; `show bgp ipv4 unicast neighbors
<speaker> received-routes` for wire communities; `show ip route <victim> json`
or `show ipv6 route <victim> json`; and `ip -j route show exact <victim>`. On
the edge, check the marked path is valid and best (`valid` and
`bestpath.overall`) for IPv4 and IPv6 before treating receiver absence as proof
of export policy. A provider's
router is usually out of reach, so check what your own routers send: on every
border router, `advertised-routes` toward every eBGP peer must not list the
route, except toward the chosen provider. The lab also reads the
`received-routes` of each receiver, because an import policy there can hide a
leaked route from its table. A receiver FRR that accepts `65535:666` adds `no-export` itself
after import; compare its raw received-routes view or import policy to tell
that apart from a wire `no-export`.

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
| Reported by | Community user |

**Reported operations (GoBGP, no receipt):** FlowSpec announce, discard action, withdraw, destination port matching, protocol matching.

**Not working:** Rate-limit (police) action — rules are accepted by EOS but traffic policing is not applied. Under investigation; may be a platform-specific hardware table limitation on the 7280SR2A or an EOS configuration requirement.

**Known quirks:**
- FlowSpec must be explicitly enabled per address family (`address-family flow-spec ipv4`) and per data interface (`flow-spec ipv4`).
- TCAM capacity varies by platform and profile. Check `show hardware capacity` if rules are silently dropped.
- Some older EOS versions (< 4.20) do not support FlowSpec at all.

See the [Arista EOS import checklist](#arista-eos--import-checklist-no-tested-recipe) above before you build an import policy.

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
The [upstream-blackhole recipe receipt](qualification/upstream-blackhole-frr-2026-12-25.md)
qualifies the [guarded FRR upstream recipe](#frr--guarded-upstream-blackhole-recipe)
with routes injected directly at rustbgpd 0.90.0 to 0.90.3. It covers IPv4 and
IPv6 over IPv4 transport, provider marker isolation, an iBGP second border,
withdrawal and a simulated expiry. It did not use prefixd.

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
- FRR 10.7.1 keeps FlowSpec rules in its BGP table and prepares policy-routing records, but its source has no code that installs the ipset and iptables parts on Linux. It reports `not installed in PBR`. Neither `pbrd`, `local-install` nor `pbr nexthop-resolve` changed that. After a withdrawal the prepared records and an `ip rule` stay until FRR restarts ([redirect receipt](qualification/redirect-frr-2026-12-23.md)).
- FRR 10.7.1 does not recognize the IPv6 redirect-to-IP community that rustbgpd sends, and does not negotiate the VPN FlowSpec family that prefixd uses for redirect-to-VRF.
- FRR renders discard as `FS:rate 0.000000` and IPv6 destinations with an offset, for example `2001:db8:113::10/128/off 0`.
- Use FRR to test the protocol, not to filter traffic.

### Cisco IOS-XR — Not Yet Tested

| Detail | Value |
|---|---|
| Target platforms | ASR 9000, NCS 5500/5700 |
| Tested releases | None |
| Lab method | XRd container (planned) |

See the [Cisco IOS XR import checklist](#cisco-ios-xr--import-checklist-no-tested-recipe) above.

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
# Add a neighbor to configs/gobgp.conf before starting; the file has a
# commented example. GoBGP listens on BGP port 179, AS 65010; its RPC port is
# private.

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
FRR:     show bgp ipv4 flowspec
```

On IOS XR (untested by us), `show bgp ipv4 flowspec` checks global IPv4
([ASR 9000, 7.8.x](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r7-8/routing/configuration/guide/b-routing-cg-asr9000-78x/implementing-bgp-flowspec.html)).
For VPNv4 use `show bgp vpnv4 flowspec`
([ASR 9000, 7.8.2](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html)).
For VPNv6 see the [Cisco 8000 example above](#cisco-ios-xr--import-checklist-no-tested-recipe).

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
