# Junos SNMP FlowSpec rule count — 2026-12-25 UTC

Measurement of counting BGP FlowSpec rules over SNMP (`jnxFWCounterTable`,
`1.3.6.1.4.1.2636.3.5.2`) on one isolated virtual router running Junos 25.4R1.12
(MX hardware not tested). Because silent low and zero counts occurred with
successful exporter responses, prefixd ships no SNMP router-count alert; see
[Is my rule working?](../../how-to/is-my-rule-working.md#junos).

## Setup

One virtual router running Junos 25.4R1.12 (AS 64500, `198.51.100.9`) peered
over eBGP with `rustbgpd 0.90.1` (AS 64501, `198.51.100.10` /
`2001:db8:0:10::10`), injecting `/32` rules in `203.0.113.0/24` and `/128` rules
in `2001:db8:113::/48` directly without prefixd. Read-only SNMPv2c on `fxp0.0`
(`mgmt_junos`) was queried via `snmpbulkwalk` (`-Cr25`), `snmp_exporter 0.31.0`
(walking `1.3.6.1.4.1.2636.3.5.2.1.4` and getting `1.3.6.1.2.1.1.3.0`,
`max_repetitions: 25`), and `Prometheus 3.15.0`.

## Settled counts and walk times

At 0 FlowSpec rules, `jnxFWCounterTable` still contains `__default_arp_policer__`
(`jnxFWCounterType="3"`). Each drop rule adds one `type="2"` (counter) row; each
rate-limit rule (`rate=12500`) adds a `type="2"` counter and a `type="3"` policer
(`100K_...`) in `__flowspec_default_inet__` and `__flowspec_default_inet6__`.
Settled counts matched `show firewall filter` and `inetflow.0` / `inet6flow.0`:

| Settled rules | SNMP v4 `type=2`/`3` | SNMP v6 `type=2`/`3` | `snmpbulkwalk` | `snmp_exporter 0.31.0` |
| --- | --- | --- | --- | --- |
| 0 | absent | absent | 0.097 s | 0.015 s |
| 1 v4 drop / 1 v6 drop | 1/0 / 0/0 | 0/0 / 1/0 | 0.095 s / 0.129 s | 0.017 s / 0.015 s |
| 2 v4 + 2 v6 (1 drop, 1 rate each) | 2/1 | 2/1 | 0.054–0.060 s | 0.0032–0.0034 s |
| 10 v4 + 10 v6 (5 drop, 5 rate each) | 10/5 | 10/5 | 0.063–0.073 s | 0.0052–0.0067 s |
| 250 v4 drop / 250 v6 drop | 250/0 / absent | absent / 250/0 | 5.63–5.72 s / 5.59–5.75 s | 5.50–5.60 s / 5.50–5.75 s |
| 250 v4 (125 drop, 125 rate) | 250/125 | absent | 8.34–8.84 s | 8.22–8.28 s |
| 250 v4 + 250 v6 (mixed, 750 rows) | 250/125 | 250/125 | 15.88–16.47 s | 16.44–16.47 s |

## Fill delay, churn and persistent general error

- **Fill delay:** single-rule latency after speaker RPC was 554.4–1121.3 ms on
  install (9 clean samples; sample 4 hit `genError`) and 1020.8–1146.3 ms on
  withdrawal (10 samples). After a 250-rule burst, `show firewall filter` and
  `inetflow.0` held 250 rules while `jnxFWCounterTable` filled over 35.86 s
  (250 IPv4 drop), 35.55 s (250 IPv6 drop), and 39.8 s in an incremental trace
  (`0 -> 30 -> 69 -> 117 -> 167 -> 229 -> 250`, exit code 0).
- **Walks during churn:** with 50 untouched baseline IPv4 rules and 15 swapped
  continuously (24 cycles), 42 of 60 `snmpbulkwalk` runs missed at least one
  untouched rule and 32 of them returned fewer than 50 rules in total (minimum 0),
  all exit code 0; 13 of 60
  `snmp_exporter 0.31.0` scrapes returned fewer than 50 rules (10 to 30), all
  HTTP 200 and `up=1`.
- **Persistent general error:** polling during `0 -> 1` filter creation triggered
  SNMP `genError` in `mib2d` three times, persisting over 48 seconds across
  further IPv6 and IPv4 additions while `show firewall filter` stayed active,
  clearing only when all FlowSpec rules were withdrawn. `snmp_exporter 0.31.0`
  returned HTTP 200 (`up=1`, `snmp_scrape_pdus_returned=1`, zero firewall rows).
- **Refusals and restarts:** policy-refused, validation-refused, and
  `drop-excess` excess rules did not appear; BGP session loss cleared SNMP to 0;
  Graceful Restart kept stale rules until End-of-RIB; after `restart
  routing`, every query from 11.2 to 17.8 s returned 0 rules with exit code 0, and
  the query at 19.1 s returned all of them.

## Exporter failure behavior and labels

| Condition (60 active rules except row 1) | `snmp_exporter 0.31.0` | `Prometheus 3.15.0` `up` | Reported count |
| --- | --- | --- | --- |
| Healthy (60 rules / 0 rules) | HTTP 200 | `1` | `60` / absent |
| SNMP off, wrong community, or unreachable | HTTP 500 | `0` | absent |
| Mid-walk UDP drop after 25 rows (proxy) | HTTP 500 | `0` | absent |
| Mid-walk SNMP `GenErr` after 25 rows (proxy) | HTTP 200 | `1` | `24` (silent partial) |
| Live `mib2d` `genError` on FlowSpec filter | HTTP 200 | `1` | `0` (silent empty) |
| `metric_relabel_configs` `labeldrop` on `jnxFWCounterName` | HTTP 200 | `1` | `1` (collisions dropped) |

`jnxFWCounterName` exposes matched destination and source addresses, protocols
and ports (for example `203.0.113.10,198.51.100.55,proto=17,dstport=53`).

## Limits

Measured on one virtual router running Junos 25.4R1.12 with `rustbgpd 0.90.1`,
`snmp_exporter 0.31.0`, and `Prometheus 3.15.0`. Physical MX hardware, line-card
PFEs, other Junos releases, Junos Evolved, and prefixd were not tested.
