# Router reports on the rule page — 2026-12-27 UTC

Lab run of [ADR 043](../../adr/043-router-evidence.md): the shipped Compose files
with `docker-compose.router-check.yml`, one reader container, and one router at a
time. It covers what the rule page says and when, and whether a dead or stuck
reader affects bans. **No packets were sent, so nothing here shows dropped traffic.**

> vJunos-router 25.4R1.12 and cJunosEvolved 25.2R1.8-EVO are affected by the
> Junos FlowSpec flaws in [JSA112187](https://supportportal.juniper.net/JSA112187).
> See the [fixed releases](../../how-to/juniper.md#junos-flowspec-flaws-october-2026).

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-27, 00:25Z to 01:20Z on vJunos and 01:27Z to 01:37Z on cJunosEvolved, on a shared and busy host |
| Builds | Controller, reader and dashboard from one commit each: `b21b6676` for the run above, `6fd6b9d3` and `cdc402a5` for the repeats |
| Repeated with `6fd6b9d3` | On vJunos, 02:07Z to 02:42Z, after a review had changed the code: every row for vJunos and for the files, except "still adding it" and the row for one read right after the rule |
| Repeated with `cdc402a5` | On vJunos, 03:21Z to 03:27Z, after a second review: only the rows for the kinds of rules, before the first export and for a waiting rule |
| Router | vJunos-router 25.4R1.12, then cJunosEvolved 25.2R1.8-EVO; AS 64500, `198.51.100.9` |
| Speaker | rustbgpd 0.90.3, AS 64501, `198.51.100.10`, one eBGP session over IPv4 with IPv4 and IPv6 FlowSpec |
| Router policy and login | The [guarded recipe](../vendors.md#juniper-junos--guarded-recipe) and the key-only account from the [setup guide](../../how-to/juniper.md), over port 830 |
| Reader | `prefixd-router-check --watch` over ssh, 30 s between reads unless noted |
| Differences from the shipped files | Container names, one loopback port, the lab network for the reader, higher rule quotas, 1,800 s rules |

The setup guide was followed from an empty clone, with the lab's management address
and one Compose file more for the differences above. Its two `sudo` lines were run in
a container instead. The reader connected at the first try.

**Junos Evolved, the ban times and the separation were tested with the first build
only.** Two later changes were tested without a router: a read counts only when it began
after the export was first seen, so a new rule can wait for one read more, and a file
that cannot be read for a moment does not make an old report new. rustbgpd 0.90.3 was
the shipped speaker during the runs; a newer one was not tested here.

## What the page said

Each text was read from the page in a browser.

| State made in the lab | "Reported by routers" on vJunos |
| --- | --- |
| Drop for UDP, TCP and ICMP, IPv4; UDP and ICMPv6, IPv6 | edge-1 reports a matching rule. Does not prove that traffic is dropped. |
| UDP limit, IPv4 and IPv6 | edge-1 reports a matching limit of 5 Mbps. More can pass in total. |
| Address missing in the router's policy | edge-1 refused it: import policy |
| Rule with two ports | Not checked on edge-1. This kind of rule is not compared yet. |
| Before the first export | Not checked. No current export to a router is known. |
| New rule, reader waiting 120 s | Unknown for edge-1. Waiting for a read that began after the rule was sent and the session came up. |
| One read right after the rule | Unknown for edge-1. The route is active, but the filter has no entry for it. The next read matched |
| Rule over the router's prefix limit | Not seen in the latest read of edge-1. First shown after 37, 57 and 75 s in three runs |
| Foreign rule for the same address with a rate the reader does not compare | Unknown for edge-1. Another entry for this address could not be read. A rule for another address stayed "matching"; 28 s after the foreign rule was removed this one matched again |
| Withdrawal while the speaker was down | Not checked. This rule is being removed. |
| After the withdrawal | Not checked. This rule is not active. |
| Reader killed | Unknown for edge-1. The latest report is too old. Check the reader. Shown 89 s after the kill; until then the last answer stayed, with its time |
| Reader stopped normally, or never started | Not checked. There is no router report for this rule. |
| Speaker stopped | Read earlier; unknown now. After the next export read: Not checked. No current export to a router is known. The rule matched again 15 s after the speaker was back |
| Router reboot | After 26 s: Read earlier; unknown now. After 53 s: Not checked. No current export to a router is known. For some seconds: Unknown for edge-1. The reader cannot connect to the router. 148 s after the reboot command the rule matched again |

**"edge-1 is still adding it" was never caught live.** In bursts of up to 400 rules,
one read held 47 such rows, but none was a rule of prefixd. For the page, a report
with that state was put into the volume by hand.

The router prints `203.0.113/24` for `203.0.113.0/24`. The reader reported it as
`203.0.113.0/24`.

### Junos Evolved

| State | Page |
| --- | --- |
| Accepted drops and limits, IPv4 and IPv6 | Unknown for edge-1. The route is active, but the filter has no entry for it. |
| Refused rule | edge-1 refused it: import policy. Junos 25.2R1.8-EVO was not tested with prefixd. |
| Two ports | Not checked on edge-1. This kind of rule is not compared yet. |
| Rule over the router's prefix limit | Not seen in the latest read of edge-1. Junos 25.2R1.8-EVO was not tested with prefixd. First shown after 118 s |
| Router reboot | First "The router has no session with the speaker.", then the text for accepted rules again after 245 s. This page was from before the change above |

This is the [known empty filter](junos-named-reads-2026-12-26.md#second-build) of this
build. It never gave a "matching" answer.

## Files that cannot be used

These were put into the volume by hand with the reader stopped. The controller did
not restart and logged one line per change.

| File | Page |
| --- | --- |
| Half a report, another schema, 10 MiB, a bad version text, a link to another file, a pipe | Unknown for 198.51.100.9. A router report file cannot be used. |
| The same for another router only | The same: no other report covers this router |
| A broken file beside a good report of this router | The good report counts |
| A temporary file only | Not checked. There is no router report for this rule. |
| Two reports for one router address | Unknown for 198.51.100.9. Two reports are for the same router address. |
| A time one hour ahead | Unknown for edge-1. A clock was set, or the report has a time in the future. |

## Bans with a dead reader

Bans and unbans through the API, and rules left to expire:

| Reader | Ban, median (max) | Unban, median (max) | Expired after the deadline |
| --- | ---: | ---: | --- |
| Running | 18 ms (23) | 19 ms (23) | 0.7 to 0.8 s |
| Paused, report volume 100% full | 30 ms (53) | 38 ms (80) | 0.3 to 0.5 s |
| Stopped | 28 ms (53) | 41 ms (89) | 1.0 to 1.2 s |

The rows ran one after the other on a busy host. An earlier row with the reader
running gave 45 ms (381) and 71 ms (256), so the differences are noise.

## Separation

- The report volume is mounted read-only in the controller and is a 32 MiB tmpfs.
- The reader is not in the network of PostgreSQL and the controller, and their names
  do not resolve there. Connections to their addresses on ports 5432
  and 8080 failed from the reader, while port 830 of the router was open.
- The log of the reader held no address of a rule, no reply text and no key.

## Not tested

- Router hardware, other Junos releases, more than one router at a time, and packets.
- iBGP, route reflectors, VPN tables, sessions over IPv6, and GoBGP.
- Load on the router. See [the earlier cost test](junos-named-reads-2026-12-26.md#cost).
- More than about one hour of reading.
