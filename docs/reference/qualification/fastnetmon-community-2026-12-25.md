# FastNetMon Community 1.2.10 — 2026-12-25 UTC

This record moves the tested FastNetMon Community version from 1.2.9 to 1.2.10.
It repeats the interop lane, the recording probe and the starter kit with the
1.2.10 image, compares the notify calls with the
[1.2.9 record](fastnetmon-community-2026-11-16.md), and checks the counters that
the [heartbeat sender](../../how-to/detectors/fastnetmon.md#community-heartbeats)
reads.

**Result:** the notify script needs no change. FastNetMon 1.2.10 calls it with
the same arguments and the same report text as 1.2.9.

The lane is control-plane evidence in FRR's BGP table. No packets were
forwarded, FRR installed no filter, and all traffic was synthetic. Nothing here
covers FastNetMon Advanced, detection quality or a router's enforcement.

## Setup

| Item | Value |
| --- | --- |
| FastNetMon | Community 1.2.10, `ghcr.io/pavel-odintsov/fastnetmon-community:1.2.10@sha256:f4fe32ed7086b8eea55489e6e97cc1a3ec7dbd42f23fa2fd963e033f6c98b481` (index digest; the `linux/amd64` image was built 2026-12-17). Released 2026-12-15 |
| Added packages | [`fastnetmon.Dockerfile`](../../../lab/interop/fastnetmon.Dockerfile) installs Ubuntu 24.04's current packages: `curl 8.5.0-2ubuntu10.17` and `jq 1.7.1-3ubuntu0.24.04.4`. `python3 3.12.3-0ubuntu2.1` is already in the 1.2.10 image |
| prefixd | The released `ghcr.io/lance0/prefixd:0.31.1@sha256:b71c505de159f3834b6a0ba4a847f65c718e68f907ce87d404c73e457ae85109`, built from `bba56891`. Lane files, notify script and heartbeat sender from main `65beafe0` plus this change. The lane's own receipt prints the checkout's commit next to the version; the image is older than that commit |
| Speaker and router | rustbgpd 0.90.0, `ghcr.io/lance0/rustbgpd:0.90.0@sha256:59982e146b0df660442ba9402ab3276355321cba4e27d357d74ca8448c82f741`; FRR 10.7.1, `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2` |
| Host | Linux 7.0.0-30-generic, Docker 29.2.1, Compose 5.1.0, containerlab 0.74.3, containers limited to 16 CPU threads |

## Commands

```bash
docker tag ghcr.io/lance0/prefixd:0.31.1 prefixd:interop
lab/interop/run-fastnetmon.sh
lab/interop/fastnetmon-probe.sh OUT_DIR
PREFIXD_TEST_FASTNETMON=1 python3 scripts/test-compose.py FastNetMonKit
```

Each passed on its first run.

## Notify path to FRR

Run at 12:30:50Z with the lane's `credentials` auth mode and tokens that the
runner mints.

| Step | Result |
| --- | --- |
| 01 token negative controls | A wrong-source ingest token and an operator token got `403`, a legacy shared bearer `401`. No event, mitigation or FRR rule |
| 02, 03 `fastnetmon_api_client` ban and unban, IPv4 | `unknown`, police 1 Mbit/s at FRR; then withdrawn |
| 04, 05 the same ban twice, then an unban | `accepted`, then `extended` on the same mitigation; then withdrawn |
| 06, 07 the script run directly with a captured flood | `udp_flood`, police 5 Mbit/s for UDP to the address; then withdrawn |
| 08, 09 ban and unban, IPv6 | Rule for `2001:db8:113::10/128`; then withdrawn |
| 10 ban of a NetFlow v5 flood | FastNetMon measured 3625 packets/s; `udp_flood`, police 5 Mbit/s for UDP to the address |
| 11 FastNetMon's own unban | 27 s after the ban call, with `ban_time = 20`; the script's token withdrew the rule |

## Differences from 1.2.9

The probe ran at 12:29:10Z. Its
[transcript](../../../lab/interop/fixtures/fastnetmon/probe-1.2.10/transcript.txt)
and [recorded calls](../../../lab/interop/fixtures/fastnetmon/probe-1.2.10/calls/)
were compared line by line with those of 1.2.9.

| What | 1.2.9 | 1.2.10 |
| --- | --- | --- |
| Arguments of all seven calls | | Identical |
| Stdin of the three manual bans and three unbans | | Identical |
| Stdin of the detected ban | | Identical except for the time of each of the 20 sampled flows |
| Notify calls during a 45 s flood, and after it | 1, then 2 | The same |
| Detection to ban call | 1.0 s | 1.0 s |
| Ban call to timer unban | 63 s | 62 s |
| `fastnetmon_api_client` answers and exit statuses | | Identical |
| FastNetMon's log lines for these calls | | Identical except for the times |
| Tools in the official image | No `python3` | `python3` present. `curl` and `jq` are still missing, and so is `/var/log/fastnetmon_attacks` |

The rest of the transcript differs only in the date, the image names and
digests, the container's address, one lock wait (1001 and 1002 ms), and `jq`
and `python3` in the lane's image, which gained them after the 1.2.9 probe.

`tests/fastnetmon_vector.rs` replays the recorded calls of both versions
through the notify script.

### In the source

Read from
[`v1.2.9` to `v1.2.10`](https://github.com/pavel-odintsov/fastnetmon/compare/v1.2.9...v1.2.10):

- **Script call:** the code that builds the arguments and the report, and that
  starts the script, is unchanged. The only addition to that function is a call
  to the new rustbgpd action, after the script, ExaBGP and GoBGP calls.
- **Ban and unban timing:** the ban, unban and cleanup code is unchanged.
- **Manual bans:** a ban through the API now records the customer network, for
  IPv4. Only FastNetMon's own BGP actions read it. The report doesn't print it.
- **rustbgpd action:** it is a build option, off by default, and the official
  image is built without it. The image's sample configuration lists the
  settings, but with `rustbgpd = on` FastNetMon started as usual and logged
  nothing about it.
- **`networks_list`:** an IPv4 `/0` entry is now skipped with
  `IPv4 /0 prefix is not allowed`. The 1.2.9 image with the same list logged an
  allocation of `-2147483648` records, and its API never answered.
- **Input checks:** sFlow, NetFlow v9 and IPv6 fragment parsing have new bounds
  checks for malformed input.

## Heartbeat counters

The unchanged `prefixd-fastnetmon-heartbeat.py` ran beside each version's
official image, in its network and PID namespaces, with metrics on loopback. A
local receiver stood in for the controller and answered `204`.

| Input | Counter | Heartbeat sent, both versions |
| --- | --- | --- |
| `FASTNETMON_COUNTER=off` | Not read | `{}` |
| `netflow`, no flows yet | 0 | `traffic_age_seconds: null` |
| `netflow`, after one NetFlow v5 export of 20 records | 20 | `traffic_age_seconds: 0` |
| `sflow`, no samples yet | 0 | `traffic_age_seconds: null` |
| `sflow`, after one valid flow sample | 1 | `traffic_age_seconds: 0` |
| `sflow`, after a sample whose header length doesn't fit | 2 | `traffic_age_seconds: 0` |

1.2.10 rejects the last sample and counts it in the new
`fastnetmon_sflow_invalid_raw_packet_header`, the only metric name that differs.
`fastnetmon_sflow_flow_samples` still counts it, so an exporter that sends only
broken samples looks alive to the heartbeat, as it did with 1.2.9.

## Starter kit

The kit's live test took 75 s: `fastnetmon-demo.sh` refused an enforced
controller without sending a flood, then followed one flood in dry-run from
FastNetMon's ban to the rule and its withdrawal by FastNetMon's own unban. It
used the released 0.31.1 controller, with images already downloaded. The
[2026-12-22 record](fastnetmon-starter-2026-12-22.md) has the clean-machine
timing and the other failure controls, which were not repeated.

## Not covered

- The `linux/arm64` image, and the Debian, Ubuntu, Red Hat and snap packages.
- The systemd timer of the heartbeat sender, and a real controller behind it.
- sFlow, IPFIX, NetFlow v9 or mirrored traffic as the source of a ban.
- An upgrade of a running FastNetMon. A restart can lose its ban list.
- FastNetMon's own BGP actions, including the rustbgpd action.
- FastNetMon Advanced; see the
  [open items](fastnetmon-community-2026-11-16.md#fastnetmon-advanced-unqualified).
