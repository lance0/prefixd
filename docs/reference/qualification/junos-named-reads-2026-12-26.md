# Reading named FlowSpec state from Junos — 2026-12-26 UTC

Test of the smaller read proposed in
[ADR 043](../../adr/043-router-evidence.md#amendment-2026-12-26-router-reports-in-the-dashboard):
NETCONF requests that name one neighbor, instance, table and filter. It covers
what the replies contain, what reading costs, and how long a session lives.
Rules were injected with `rbgp`. **prefixd and its router reader were not run.**
A lab script sent the requests.

> vJunos-router 25.4R1.12 and cJunosEvolved 25.2R1.8-EVO are affected by the
> Junos FlowSpec flaws in [JSA112187](https://supportportal.juniper.net/JSA112187).
> See the [fixed releases](../../how-to/juniper.md#junos-flowspec-flaws-october-2026).

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-26, 18:50Z to 20:46Z, one router at a time, on a shared and busy host |
| Router | vJunos-router 25.4R1.12, AS 64500, `198.51.100.9` |
| Second router | cJunosEvolved 25.2R1.8-EVO, same addresses |
| Speaker | rustbgpd 0.90.3, AS 64501, `198.51.100.10`, one eBGP session with IPv4/IPv6 FlowSpec and unicast |
| Router policy | The [guarded recipe](../vendors.md#juniper-junos--guarded-recipe). The FlowSpec prefix limits were raised to 1,000 for the cost test |
| Login | The key-only `rp-observe` class from the [earlier receipt](junos-router-evidence-2026-12-22.md), over port 830 |

One read is seven requests in one session:

| Request | Named by |
| --- | --- |
| `get-bgp-neighbor-information`, first and last | `neighbor-address` |
| `get-instance-information` with `extensive` | `instance-name` `master` |
| `get-route-information` with `all`, `extensive`, per family | `table` |
| `get-firewall-filter-information`, per family | `filtername` |

## Named replies

Four states were read on vJunos: no rules; one accepted and one refused rule per
family; after the last withdrawal; and session down. The named neighbor,
`master` instance and filters had the same elements as in the unnamed replies,
and the same values apart from timers.

- With no rules the instance reply still named `inetflow.0` and `inet6flow.0`
  with zero counts, and the neighbor reply showed end-of-RIB for both families.
- The route reply held the refused rule with `Rejected by import policy`.
- `instance-name` matches by prefix: `master` also returned an instance named
  `master2`. A reader must select the exact name.
- An unknown neighbor, instance or filter returned an empty wrapper, not an
  error. An unknown table returned `route-table-error`.
- With the session down, routes and filters were empty. Only the neighbor reply
  tells this apart from "no rules".

## Re-advertising

With `family inet flow` and an export policy toward the downstream peer, the
IPv4 route gained a second non-empty `tsi` element about the advertisement. The
first still held `KRT in dfwd` and the action. The current `prefixd-router-check`
source accepts only one non-empty element, so it would refuse this reply. This was
enabled for the test only; the recipe does not re-advertise.

## Second build

The same class and requests worked on cJunosEvolved, and the route replies had
the same elements. Two accepted and one refused rule per family gave:

| Check | vJunos | cJunosEvolved |
| --- | --- | --- |
| Accepted rule in the route table | `KRT in dfwd` | `KRT in dfwd` |
| Action text | `discard,count` | `discard` |
| Entry in the dynamic filter | Yes, with a policer for a limit | **None, for drops and limits** |

No packets were sent in this part. In an [earlier run](junos-import-recipe-2026-12-20.md#cjunosevolved)
on this build the drops worked and the limit did not, so the empty filter
proves neither. A reader can only answer "unknown" here.

## Cost

One read on vJunos, rules one third limits and two thirds drops:

| Rules per family | Reads | Median (range) | All replies | Largest reply |
| ---: | ---: | --- | ---: | ---: |
| 0 | 20 | 0.17 s (0.10–0.34) | 24 kB | 8 kB |
| 200 | 20 | 2.33 s (2.04–4.37) | 765 kB | 329 kB |
| 500 | 10 | 4.65 s (4.09–4.84) | 1.9 MB | 824 kB |

Then three-minute periods with and without reading alternated. In each, single
drop rules were added and removed while 200 packets per second ran to the target.
The add time runs from the speaker command to the last packet that arrived. Idle
is the router's one-minute CPU figure.

| Standing rules per family | Wait between reads | Adds | Median add (range) | Mean idle (range) |
| ---: | --- | ---: | --- | --- |
| 500 | No reads | 97 | 4.05 s (3.34–4.10) | 96.4% (95–97) |
| 500 | Nine times the read, about 39 s | 96 | 3.88 s (3.37–4.32) | 92.0% (90–93) |
| 500 | 10 s | 97 | 4.04 s (3.37–4.14) | 82.5% (81–83) |
| 500 | 30 s, separate run | 49 | 4.04 s (3.26–4.09) | 92.0% (91–93) |
| 500 | No reads, separate run | 24 | 4.06 s (3.49–4.09) | 97.0% (97–97) |
| 200 | No reads | 48 | 3.87 s (3.46–4.05) | 97.0% (97–97) |
| 200 | 30 s | 48 | 3.88 s (3.49–4.05) | 94.2% (94–95) |

Reading did not slow adds measurably. Of the 100 that overlapped a read, the
slowest took 4.32 s, against 4.10 s without reads. Standing rules did slow them: with none, 13 adds took 1.01 s (0.38–1.02). A burst of 200 rules per
family was sent in 4.1 s. All routes were visible after 4.8 s, almost all still
queued, and route and filter agreed for all of them after 8.8 s.

**Interrupted run.** The first cost run stopped after two periods because the
host ran short of memory. Its one period with 30 s waits showed 85–87% idle
against 95–96% without reads, twice the later cost. It is not in the table.

## Session life and router logs

- A session with one small request every 300 s was still open after one hour.
- With `idle-timeout 2` in the class, the router closed a silent session cleanly
  about two minutes after its last request. Requests every 35 s kept another one
  open until the lab ended, more than four minutes later.
- On vJunos the first request in a new session took 1.4 to 1.8 s.
- With `file interactive-commands interactive-commands any` configured, each
  read wrote 11 lines: seven commands and four about a helper process. At one
  read every 30 seconds that is about 30,000 lines a day in the log that also
  holds operators' commands.
- `match "!(.*User 'observer'.*)"` on that file removed the login and command
  lines of the user `observer` and kept those of another user. The four helper
  lines stayed.

## Not tested

- Hardware, line cards, other Junos releases, and a router with many peers,
  instances or full tables.
- iBGP, route reflectors, VPN tables, IPv6 re-advertising, and FlowSpec rules
  from several sources.
- Remote syslog, TACACS+ accounting, and reading for more than one hour.
