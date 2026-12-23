# Redirect actions at FRR — 2026-12-23 UTC

This receipt tests whether FRR 10.7.1 acts on FlowSpec redirect actions. It
covers global IPv4 and IPv6 redirect-to-IP, global IPv4 and IPv6
redirect-to-VRF, and a discard positive control. Every claim is scoped to the
versions and one-container topology below: one FRR container on one Linux
kernel, no hardware and no scale claim.

**FRR 10.7.1 received IPv4 redirect-to-IP and global IPv4/IPv6
redirect-to-VRF, put records in its zebra PBR views and installed a kernel
`ip rule`, but installed no ipset, iptables or nft filter and redirected no
packets.** It did not recognize the IPv6 redirect-to-IP community sent by
rustbgpd 0.89.1, and it did not negotiate the L3VPN FlowSpec family that
prefixd uses for redirect-to-VRF. The discard positive control was also not
installed as a kernel filter.

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-23, 21:00–21:20 UTC, local Docker, Linux 7.0.0-30-generic x86_64 |
| Controller | prefixd 0.27.0, existing local `prefixd:interop` image `sha256:645da08b5369af6a5050f88d5664a9f1bb7cfc5fd4a2d17b5439252010d6b4af`; not rebuilt for this run |
| Speaker | rustbgpd 0.89.1, `ghcr.io/lance0/rustbgpd:0.89.1@sha256:4523d2ef3103273820e1b33c1a3a3b8c52fa6da203b0ae2f5f4131185502df11` |
| Router | FRR 10.7.1, `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2` |
| Database | PostgreSQL 16, `postgres:16-alpine` `sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93`, for prefixd state |
| Topology | One eBGP session carrying IPv4 and IPv6 FlowSpec: speaker AS 64500 at 192.0.2.1, FRR AS 64501 at 192.0.2.2. Separate sender, receiver and scrubber container links; FRR routed 203.0.113.10/32 to the receiver and 192.0.2.99/32 to the scrubber, with 2001:db8:113::10/128 and 2001:db8::99/128 as the IPv6 equivalents. The matching-VRF case added kernel VRF `vrf-scrub` (table 100) and BGP VRF `vrf-scrub` with `rt redirect import 64500:888` under IPv4 unicast; the without-VRF case removed both. |
| prefixd profiles | Guarded scrubber profiles `ip4` (target 192.0.2.99), `ip6` (target 2001:db8::99), `vrf4` (scope TRANSIT, RD 64500:40, scope RT 64500:777, redirect RT 64500:888) and `vrf6` (scope TRANSIT6, RD 64500:41, scope RT 64500:778, redirect RT 64500:888). An HTTPS readiness fixture on 192.0.2.3 returned all checks true with an eight-second validity interval; the monitor was a local test fixture, not a qualified scrubber. |
| Traffic tool | Twenty distinct one-byte UDP payloads per port to ports 9001 and 9100, as in the [packet-pair scripts](../../how-to/router-test.md), with the receiver and the scrubber each listening on victim 203.0.113.10 (and 2001:db8:113::10). Without any rule, the receiver got 20/20 on both ports. The sender was 198.51.100.10 (IPv6 2001:db8:1::10). |
| Address values | The run used private container links and the maintained lab's AS pair; the addresses and ASNs in this receipt are their RFC 5737, RFC 3849 and RFC 5398 equivalents. |

FRR was configured with neighbor 192.0.2.1 activated only for IPv4 and IPv6
FlowSpec, `no bgp ebgp-requires-policy`, and the lab's default daemons
(`bgpd=yes`, `zebra`, `staticd=yes`, `pbrd=no`). The image had no `ipset`,
`iptables`, `ip6tables` or `nft` executable (`command -v` was absent for all
four; direct invocation exited 127). FRR source 10.7.1 returns
`FRR_NETLINK_ERROR` for the iptable and ipset dplane operations in
[`zebra/kernel_netlink.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/zebra/kernel_netlink.c);
the zebra PBR hooks have no Netfilter dataplane implementation in the 10.7.1 source.

### Commands and configuration

FRR BGP and VRF configuration used for the matching-VRF case:

```text
router bgp 64501
 bgp router-id 192.0.2.2
 no bgp default ipv4-unicast
 no bgp ebgp-requires-policy
 neighbor 192.0.2.1 remote-as 64500
 neighbor 192.0.2.1 disable-connected-check
 address-family ipv4 flowspec
  neighbor 192.0.2.1 activate
 exit-address-family
 address-family ipv6 flowspec
  neighbor 192.0.2.1 activate
 exit-address-family
router bgp 64501 vrf vrf-scrub
 address-family ipv4 unicast
  rt redirect import 64500:888
 exit-address-family
```

The without-VRF case removed `router bgp 64501 vrf vrf-scrub` and the kernel
VRF device before adding the rule. IPv6 redirect-to-VRF also matched the VRF
through this IPv4-unicast `rt redirect import` list; FRR 10.7.1 maps the
eight-byte redirect-VRF community through `get_first_vrf_for_redirect_with_rt`
in [`bgpd/bgp_pbr.c`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_pbr.c).

The two documented PBR settings checked for redirect-to-IP were
`local-install <IFNAME | any>` under both FlowSpec address families
([FRR 10.7 FlowSpec documentation](https://docs.frrouting.org/en/stable-10.7/bgp.html))
and `[no] pbr nexthop-resolve` under global configuration
([FRR 10.7 Zebra documentation](https://docs.frrouting.org/en/stable-10.7/zebra.html)).
The third was the `pbrd` daemon setting in `/etc/frr/daemons` (`pbrd=no` and
`pbrd=yes`).

prefixd created the two IP diversions with an authenticated admin session:
`POST /v1/auth/login`, `POST /v1/scrubbers/{profile}/arm` with
`{"revision":"r1"}`, `POST /v1/diversions/preview`, then `POST /v1/diversions`
with the exact preview confirmation. The discard control used
`POST /v1/mitigations` with victim 203.0.113.10, UDP destination port 9001,
action `discard`, TTL 120 s. Prefixd's VPN-scoped redirect-to-VRF paths used
`POST /v1/vpn/diversions/preview` and `POST /v1/vpn/diversions` with outer
`scope` TRANSIT or TRANSIT6. Every diversion was withdrawn with
`POST /v1/diversions/{id}/withdraw` and waited to `withdrawn`; prefixd 0.27.0
keeps a diversion `withdrawing` for its 30-second window lifetime before that
status is reported.

Because prefixd sends redirect-to-VRF only as VPN-scoped FlowSpec and FRR
10.7.1 does not negotiate that family, the global redirect-to-VRF rules at FRR
were injected directly into the same rustbgpd process with its client:

```sh
rbgp flowspec add -a ipv4_flowspec \
  --match 'dest=203.0.113.10/32' --match 'proto==17' --match 'dst-port==9001' \
  --action 'redirect=64500:888'
rbgp flowspec add -a ipv6_flowspec \
  --match 'dest=2001:db8:113::10/128' --match 'proto==17' --match 'dst-port==9001' \
  --action 'redirect=64500:888'
```

`rbgp flowspec delete` with the same matches removed each rule. This injection carries the same FlowSpec match and redirect-VRF action
bytes as prefixd, but not prefixd's RD, scope route targets or guarded lease.

The redirect-to-IP rules were also checked under three settings, one at a time:
`local-install eth1` under both FlowSpec address families, `conf t` then
`pbr nexthop-resolve`, and a fresh FRR container with `pbrd=yes`. The default
setting was `pbrd=no`, no `local-install` line and `pbr nexthop-resolve` off.

## Results

### Communities as decoded at FRR

| Rule | Family | FRR BGP view (`show bgp ... flowspec detail`) | FRR action handling |
| --- | --- | --- | --- |
| Discard (positive control) | IPv4 | `FS:rate 0.000000` | Built drop PBR records; not installed in PBR |
| Redirect-to-IP | IPv4 | `NH:192.0.2.99:0` (extended community type `0x010c`) | Parsed as redirect-to-IP; built redirect PBR records and `ip rule` |
| Redirect-to-IP | IPv6 | `UNK:0, 12` (IPv6 extended community type `0x000c` carrying 2001:db8::99) | Not recognized as redirect; no PBR records |
| Redirect-to-VRF | IPv4 | `FS:redirect VRF RT:64500:888` (extended community `0x8008` with RT 64500:888) | Parsed as redirect-to-VRF; built redirect PBR records |
| Redirect-to-VRF | IPv6 | `FS:redirect VRF RT:64500:888` (the same `0x8008` community) | Parsed as redirect-to-VRF; built IPv6 redirect PBR records |

The IPv6 rule from rustbgpd 0.89.1 carried type `0x000c` (`UNK:0, 12`), and
`bgp_pbr_build_and_validate_entry` in FRR 10.7.1 has no case for it. For IPv6 that
function knows redirect-to-IP only in the older form that takes the target from
the route's next hop (`0x0800`). Its one IPv6-specific community, `0x800d`,
selects a VRF. So FRR never tried to install the rule. The IPv4 target was displayed as `NH:192.0.2.99:0`, not as
`FS:redirect IP`; the PBR builder still recognized type `0x010c` and selected
the redirect action.

### Rule and kernel state

| Case | BGP received | Zebra PBR view | Kernel state in FRR namespace | Traffic 9001 / 9100 at receiver; scrubber | After withdrawal |
| --- | --- | --- | --- | --- | --- |
| Discard IPv4 positive control | `FS:rate 0.000000`; detail says `not installed in PBR` | `show pbr ipset` entry and `show pbr iptable` action `drop`; `show pbr rule` empty | No ipset/iptables/nft tools in image; `ip rule` and routes unchanged | Not run (no kernel filter or rule installed) | BGP route gone; zebra ipset/iptable records **still present**; kernel unchanged |
| Redirect-to-IP IPv4 (prefixd `ip4`) | `NH:192.0.2.99:0`; detail says `not installed in PBR` | `ipset` net,port entry; `iptable` action `redirect`, table 256, fwmark 256; `show pbr rule` MARK 256, table 256 | `ip rule`: `0: from all fwmark 0x100 lookup 256 proto zebra`; no route in table 256; no ipset/iptables/nft | Receiver 20/20 on both ports; scrubber 0/0 | BGP gone; zebra ipset/iptable/rule and kernel `ip rule` **still present** |
| Redirect-to-IP IPv6 (prefixd `ip6`) | `UNK:0, 12`; detail says `not installed in PBR` | Empty | `ip rule` and routes unchanged; no table 256 | Receiver 20/20 and scrubber 0/0 in the settings runs below (no PBR attempt in the default run) | BGP gone; PBR and kernel clean |
| Redirect-to-VRF IPv4, matching VRF and RT (global direct injection) | `FS:redirect VRF RT:64500:888`; detail says `not installed in PBR` | `ipset`; `iptable` action `redirect`, table 100, fwmark 256; `show pbr rule` MARK 256, table 100 | `ip rule`: `0: from all fwmark 0x100 lookup 100 proto zebra`; no ipset/iptables/nft | Receiver 20/20 on both ports; scrubber 0/0 | BGP gone; zebra records and kernel `ip rule` **still present** |
| Redirect-to-VRF IPv4, no matching VRF or import RT (global direct injection) | `FS:redirect VRF RT:64500:888`; detail says `not installed in PBR` | `ipset`; `iptable` action `redirect`, table 256, fwmark 256; `show pbr rule` MARK 256, table 256 | `ip rule`: `0: from all fwmark 0x100 lookup 256 proto zebra`; no route in table 256; no ipset/iptables/nft | Receiver 20/20 on both ports; scrubber 0/0 | BGP gone; zebra records and kernel `ip rule` **still present** |
| Redirect-to-VRF IPv6, matching VRF and RT (global direct injection) | `FS:redirect VRF RT:64500:888`; detail says `not installed in PBR` | IPv6 `ipset`; IPv6 `iptable` action `redirect`, table 100, fwmark 256; `show pbr rule` MARK 256, table 100 | `ip -6 rule`: `0: from all fwmark 0x100 lookup 100 proto zebra`; no ipset/iptables/nft | Receiver 20/20 on both ports; scrubber 0/0 | BGP gone; zebra records and kernel IPv6 `ip rule` **still present** |
| Redirect-to-VRF IPv6, no matching VRF or import RT (global direct injection) | `FS:redirect VRF RT:64500:888`; detail says `not installed in PBR` | IPv6 `ipset`; IPv6 `iptable` action `redirect`, table 256, fwmark 256; `show pbr rule` MARK 256, table 256 | `ip -6 rule`: `0: from all fwmark 0x100 lookup 256 proto zebra`; no route in table 256; no ipset/iptables/nft | Receiver 20/20 on both ports; scrubber 0/0 | BGP gone; zebra records and kernel IPv6 `ip rule` **still present** |
| prefixd VPN-scoped redirect-to-VRF (`vrf4` and `vrf6`) | rustbgpd listed `l3vpn_ipv4_flowspec`/`l3vpn_ipv6_flowspec` rules with RD 64500:40/64500:41, scope RT 64500:777/778, extended communities `0x8008fbf400000378` and `RT:64500:777`/`RT:64500:778`; FRR did not negotiate L3VPN FlowSpec and its FlowSpec tables stayed empty | Empty | No ipset/iptables/nft; no `ip rule` | Not run (FRR did not receive the rule) | Both diversions reached `withdrawn` and rustbgpd listed no VPN FlowSpec rules |

The discard control was not installed either, so this image has no working
Netfilter dataplane path for the tested discard and redirect actions. For the IPv4 redirect-to-IP
and global redirect-to-VRF rules, FRR still installed a kernel `ip rule` even
though its `show bgp ... detail` output said `not installed in PBR`. No
`iptables` or `ipset` rule was installed to mark matching packets with
`0x100`, so the rule did not match. A fresh FRR container had none of these
zebra records or `ip rule` entries.

### Documented settings tried for redirect-to-IP

| Setting | FRR process and PBR state | IPv4 redirect-to-IP | IPv6 redirect-to-IP | Traffic at receiver; scrubber |
| --- | --- | --- | --- | --- |
| Defaults: `pbrd=no`, no `local-install` line, `pbr nexthop-resolve` off | `show pbr ipset/iptable/rule` had the IPv4 redirect entries and empty IPv6; kernel IPv4 `ip rule`, no IPv6 change | `NH:192.0.2.99:0`; PBR table 256; `ip rule` fwmark 0x100 lookup 256 | `UNK:0, 12`; no PBR | Receiver 20/20; scrubber 0/0 (IPv4); same IPv6 result in the settings runs |
| `local-install eth1` under both FlowSpec families | Same IPv4 PBR records and `ip rule`; no IPv6 PBR; kernel state unchanged from defaults | Same | Same | Receiver 20/20; scrubber 0/0 for both families |
| `pbr nexthop-resolve` enabled | Same PBR records and `ip rule` as defaults; `show running-config` contained `pbr nexthop-resolve` | Same | Same | Receiver 20/20; scrubber 0/0 for both families |
| `pbrd=yes` daemon enabled | `pbrd` process present; `show pbr` returned no map output; same PBR records and `ip rule`; no ipset/iptables/nft | Same | Same | Receiver 20/20; scrubber 0/0 for both families |

Changing these settings did not make FRR install the missing dataplane filter.
The IPv6 redirect-to-IP community was not recognized before any PBR setting
applied.

## Limits

- One FRR 10.7.1 container on Linux 7.0.0-30-generic x86_64, one kernel, one
  eBGP session and one VRF-lite kernel VRF table; no netns VRF backend, router
  hardware, other FRR releases, scale or performance measurements.
- The FRR image has no `ipset`, `iptables`, `ip6tables` or `nft`; no Netfilter
  driver exists in the tested image. A different FRR build or plugin was not
  tested.
- The redirect-to-IP traffic checks used one host, destination port 9001 and
  UDP, with destination port 9100 as the control. Other matches, counters,
  protocol actions and overlapping rules were not tested.
- prefixd 0.27.0 was driven with an HTTPS fixture whose readiness checks were
  always true. That fixture qualifies controller admission and local intent,
  not a real scrubber, its return path or production readiness.
- prefixd sends redirect-to-VRF only as VPN-scoped L3VPN FlowSpec, with a
  configured VPN scope. FRR 10.7.1 does not negotiate the L3VPN FlowSpec
  family, so FRR never received the actual prefixd redirect-to-VRF rules.
  The global IPv4/IPv6 redirect-to-VRF results came from direct rustbgpd
  injection of the same match and redirect-VRF action bytes without RD, scope
  RT or guarded ownership.
- FRR 10.7.1 did not decode the IPv6 redirect-to-IP community emitted by
  rustbgpd 0.89.1. The run did not inject a different IPv6 community encoding
  such as the older next-hop form.
- Zebra PBR records and kernel `ip rule` entries survived BGP withdrawal in
  the running FRR container. This run did not test a zebra-only restart,
  `clear bgp` cleanup or manual `ip rule` removal; a fresh container had no
  records.

## Rerun

Use the maintained [interop lab](../../../lab/README.md#flowspec-interop-lab-maintained)
as the starting point with FRR 10.7.1 and rustbgpd 0.89.1 pinned above, and an
existing `prefixd:interop` image without rebuilding it. Replace the private
container addresses with documentation addresses from the table above. Then:

1. Start FRR with the BGP configuration above, `pbrd=no` for the default run,
   and a VRF device plus `rt redirect import 64500:888` for the matching-VRF
   case. Confirm `show bgp ipv4 flowspec summary` and
   `show bgp ipv6 flowspec summary` both show the neighbor Established.
2. Start prefixd with `scrubber.enabled: true` and the four profiles, a
   two-family VPN scope, and the HTTPS readiness fixture. Log in as Admin, arm
   `ip4` and `ip6`, preview and create a host diversion for 203.0.113.10/32
   (IPv4) and 2001:db8:113::10/128 (IPv6), and check `show bgp ... flowspec
   detail`, `show pbr ipset`, `show pbr iptable`, `show pbr rule`, `ip rule`,
   `ip -6 rule`, `ip route show table all`, and `ipset`/`iptables`/`nft`
   availability.
3. For redirect-to-VRF, first create prefixd's `vrf4` and `vrf6` VPN
   diversions and check that rustbgpd lists them in
   `l3vpn_ipv4_flowspec`/`l3vpn_ipv6_flowspec` while FRR's tables stay empty.
   Then inject the global rules with `rbgp flowspec add` as shown above and
   repeat the zebra, kernel and traffic checks with and without the matching
   VRF and import RT.
4. For each redirect-to-IP rule, repeat under `local-install eth1`,
   `pbr nexthop-resolve`, and `pbrd=yes`. Withdraw each rule, wait for
   prefixd's `withdrawn` status, and check the BGP, zebra PBR and kernel views
   again.

No maintained-lab script was added for this run; the commands above are the
complete steps needed to repeat it.
