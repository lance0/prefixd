# FRR router test sheet, 2026-12-22 UTC

**FRR received and withdrew the rule with `pbrd` off.** The image had no
`ipset` or `iptables` executable. Selecting the route alone did not drop
packets. This run says nothing about enforcement with `pbrd` enabled.

I ran the [FRR sheet](../../how-to/router-test-frr.md) and
[shared commands](../../how-to/router-test.md) from 03:13 to 03:15 UTC.

## Setup

I used prefixd 0.30.0 in enforced mode, PostgreSQL 16, rustbgpd 0.88.0 and
FRRouting 10.7.1_git on Linux 7.0.0-30-generic. Three isolated networks met
at the FRR container: speaker, sender and receiver. The two Python processes
ran in separate endpoint network namespaces. Each endpoint used a route via
FRR to the other network. The endpoints shared no link. I checked the sender's
next hop with `ip route get 203.0.113.10` and both connected routes on FRR.

Only IPv4 FlowSpec ran on the external session. I used a fresh database,
one operator, a one-active-rule quota, no detector input, a dedicated permit
map inbound and deny map outbound. I did not rely on `maximum-prefix 1`:
`show running-config` put that setting under IPv4 **unicast**, even when I
entered it from FlowSpec. I removed it before testing. I configured FRR live
through `vtysh`. It warned about missing startup configuration files. I checked
the running configuration and session before sending anything.

The router had no hardware filter pool. I used the interop daemon settings.
The image also lacked `nft`. I checked the sheet's `pgrep -x pbrd` command
separately on the same image on December 22: it returned 1 with the daemon
absent, while `pgrep -x sh` found the running shell.

## Results

I sent 20 distinct one-byte UDP payloads per port in each phase. I checked
the peer, routes and PBR views before and after each pair.

| Phase | Selected paths | UDP/9001 received | UDP/9100 received |
| --- | ---: | ---: | ---: |
| Baseline | 0 | 20 | 20 |
| Discard active | 1 | 20 | 20 |
| Withdrawn | 0 | 20 | 20 |
| Import refused | 0 | 20 | 20 |
| Withdrawn, original map restored | 0 | 20 | 20 |

`show bgp ipv4 flowspec json` reported one valid best path from the test
peer for `203.0.113.10/32`, protocol 17, destination port 9001. Detail JSON
showed `FS:rate 0.000000`. The PBR views stayed empty. Linux kept its three
default policy rules and three connected routes. There was no observed kernel
installation and no traffic loss to reverse on withdrawal.

For the second five-minute rule I replaced the inbound map with a new deny
map. The BGP map invocation count rose from 0 to 2 and its deny sequence
from 0 to 4. These count policy evaluations, not distinct announcements.
The session stayed up. prefixd reported active in both cases. I withdrew each
ID and confirmed `withdrawn`. I restored the permit map, removed the test deny
map, verified zero active mitigations and removed the containers, volumes,
networks and test credentials.
