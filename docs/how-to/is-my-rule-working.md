# Is my rule working?

prefixd shows what it sent to the speaker. It does not show whether the attack still
reaches the customer. For Junos routers it can show whether the router
[reports a matching rule](juniper.md#show-the-router-reports-on-the-rule-page).
Check the traffic and the router separately, in steps 1 and 2, then read the table.

## What the results mean

| Router list | Attack at the customer | Meaning and next step |
| --- | --- | --- |
| Rule absent | Still arriving | Refused, over the limit or not received. Check policy, limit and session |
| Rule present | Still arriving | Match too narrow, wrong interface, or fragments. Do not simply add wider rules |
| Rule present | Gone | Probably working. The attack may also have stopped |
| Rule absent | Gone | Not our rule. It stopped or was blocked elsewhere |
| Cannot read | Any | Unknown |

A listed rule and a rising counter do not prove that the attack is dropped. In
a [public 2022 MX report](https://puck.nether.net/pipermail/juniper-nsp/2022-September/038959.html),
the rule was listed and its counter was rising while the traffic still arrived.
Only a [test with a receiver](router-test.md) proves it, for that router and path.

If the rule is missing, see the [Juniper troubleshooting table](juniper.md#when-it-does-not-work)
and [What happens at the limit](../reference/vendors.md#what-happens-at-the-limit).

## 1. Check the customer port graph

Look at the traffic graph for the customer-facing port first. It covers the
whole port, so it only shows whether the flood still arrives. It cannot show
that one rule matched.

## 2. Check the router list

### In prefixd

```bash
prefixdctl mitigations list --status active,escalated --all
```

Controller command, documented in the
[CLI reference](../reference/cli.md#list-mitigations). `active` and `escalated`
are live intent. `--all` reads every page; the default page is 50 rows.

Ignore blackhole rows: they do not use the FlowSpec filter or its counters (see
[Optional: blackholes](juniper.md#optional-blackholes)). Ignore dry-run rows
marked `active+`: nothing was sent. A row marked `active*` is active intent, not
a router confirmation. A row here does not prove the router installed the rule.

With the optional router reader, the rule page has a line **Reported by routers**. "A
matching rule" there means the same as "Rule present" in the table above.
"Not seen in the latest read" is one read only: check the router itself. "Unknown"
and "Not checked" are "Cannot read".

### Junos

```junos
show firewall filter __flowspec_default_inet__
show firewall filter __flowspec_default_inet6__
```

Run on vJunos-router 25.4R1.12 with rustbgpd 0.88.0 on 2026-12-20
([receipt](../reference/qualification/junos-import-recipe-2026-12-20.md)); not a
physical MX. Each rule is one line, named after its match, with a byte and packet
counter:

```text
203.0.113.10,*,proto=1                    504          6
```

Compare rule names under **Counters** only. A police rule also
appears under **Policers**.

The two filters disappear after the last rule is withdrawn. A name-only read then
returns an empty wrapper, so an empty reply alone does not prove that no rules
exist ([vJunos-router 25.4R1.12, 2026-12-22](../reference/qualification/junos-router-evidence-2026-12-22.md)).
Check `show route table inetflow.0` and `show route table inet6flow.0` as well;
see the [Junos verify commands](../reference/vendors.md#verify).

Do not count rules over SNMP (`jnxFWCounterTable`). While rules change, the count
can be far too low, or zero, although the rules are installed and the SNMP query
succeeds. After 250 new rules it took more than 35 seconds to catch up. A rate
limit adds two rows, and the metric labels contain the matched addresses. This was
measured on one virtual router with Junos 25.4R1.12, not on MX hardware; see the
[receipt](../reference/qualification/junos-snmp-rule-count-2026-12-25.md).

### IOS XR

```text
show flowspec ipv4 detail
show flowspec vrf NAME ipv4 detail
```

Use the second command for a VPN rule, with your VRF name; use `ipv6 detail` for
IPv6. Cisco documented these commands and their `Matched` and `Dropped`
counters in the [Cisco 8000 BGP flowspec guide](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/bgp/bgp-config-cisco8000/r-wrapper-bgp-flowspec/c-bgp-flowspec.html)
and the [ASR 9000 IOS XR 7.8.2 VRF example](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html).
We have not run them on IOS XR. See also
[VPN FlowSpec](vpn-flowspec.md#check-the-rule-on-the-speaker-and-router).

## 3. Check flow data

Do this only if your detector shows dropped traffic.

### Junos

Junos can mark dropped flows with `report-zero-oif-gw-on-discard`, then include
them in IPFIX or Netflow v9 records. Juniper documents it for certain MX Series
routers from Junos OS 15.1F7
([Inline active flow monitoring](https://networkingdocs.hpe.com/documentation/us/en/software/junos/flow-monitoring/topics/concept/inline-sampling-overview.html));
we have not run it. It sets `ipNextHopIPv6Address`, `egressInterface` and
`ipNextHopIPv4Address` to zero for rejected, discarded and policed flows.

The last sampled packet before export decides the action for the whole flow
([Juniper feature explorer](https://apps.juniper.net/feature-explorer/feature/6096)).
Do not use this to judge a police rule: the flow can be marked forwarded or
policed depending on that packet.

### FastNetMon Advanced

FastNetMon Advanced documents these commands to mark zero next hop and output as
dropped and read the per-host counters
([FastNetMon documentation](https://fastnetmon.com/docs-fnm-advanced/discarded-traffic-monitoring-in-fastnetmon-advanced/));
we have not run them:

```bash
sudo fcli set main netflow_mark_zero_next_hop_and_zero_output_as_dropped true
sudo fcli commit
sudo fcli show single_host_counters 203.0.113.10
```

Use `show single_host_counters_v6` for an IPv6 address.

**Warning:** with a Juniper router, FastNetMon Community shows no drops even when
the filter works. Its code that recognizes Juniper's marking is switched off
([source of 1.2.10](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.10/src/netflow_plugin/ipfix_collector.cpp#L1934)).

## 4. Junos log alert for a dropped rule

With `drop-excess`, Junos logs `BGP_DROP_PREFIX_LIMIT_EXCEEDED` for each rule it
drops at the FlowSpec prefix limit. Send that log to your alerting. It needs a
syslog target such as `set system syslog file messages any notice`, as in
[What happens at the limit](../reference/vendors.md#what-happens-at-the-limit).
To check that the router has `drop-excess`, see
[Check the router limit](juniper.md#check-the-router-limit). The log line was
recorded on vJunos-router 25.4R1.12 with `maximum 4`
([import recipe receipt](../reference/qualification/junos-import-recipe-2026-12-20.md)).

A dropped rule does not return by itself when room is freed. Make room, then run
on the router:

```junos
clear bgp neighbor 198.51.100.10 soft-inbound
```

This asks the speaker to resend its routes; it does not reset the session.
`clear bgp neighbor ... soft-inbound` brought a dropped rule back on
vJunos-router 25.4R1.12
([import recipe receipt](../reference/qualification/junos-import-recipe-2026-12-20.md)).
