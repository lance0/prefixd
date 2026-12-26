# prefixd Lab Environment

Containerlab topologies for testing FlowSpec with routers.

## FlowSpec interop lab (maintained)

`interop/` holds the lab that CI runs in the
[Interop workflow](../.github/workflows/interop.yml). It drives prefixd's
HTTP API and checks the exact rules FRR receives. Its layout follows
rustbgpd's M22 FlowSpec lab.

```
prefixd ── loopback gRPC ── speaker (AS 65010, 10.0.0.1) ── eBGP ── FRR 10.7.1 (AS 65002, 10.0.0.2)
   └── loopback ── PostgreSQL           (one network namespace)
```

| Leg | Topology | Speaker image |
|-----|----------|---------------|
| rustbgpd | `interop/frr-rustbgpd.clab.yml` | `ghcr.io/lance0/rustbgpd:0.90.3`, digest-pinned |
| GoBGP | `interop/frr-gobgp.clab.yml` | `jauderho/gobgp` digest that CI pins as 4.10.0 |

CI runs `flowspec` and `amplification` with both speakers, plus `blackhole` with
rustbgpd. A separate RTBH job runs the upstream-blackhole recipe scenario with
rustbgpd and no prefixd image. Each job keeps its timeout and uploads any
generated receipt even after failure. Artifact names include the scenario,
speaker and workflow attempt; failed scenarios are not retried by the lab
runner. The jobs retain the existing path filters and nightly schedule.

Both speakers negotiate IPv4 and IPv6 FlowSpec with FRR; rustbgpd also
negotiates IPv4 and IPv6 unicast for the blackhole scenario below. After each step,
`interop/flowspec_frr.py` waits up to 60 s for FRR's IPv4 and IPv6 tables to
hold exactly the expected rules. It reads `show bgp <family> flowspec json`
and `... detail json`. A rule matches on destination, protocol, destination
port and traffic-rate action (`FS:rate <bytes/s>`, where 0 is discard). Each
path must be FRR's valid best path from the speaker. The steps are:

1. Manual discard: UDP/53 to 203.0.113.10.
2. Manual police at 8 Mbit/s: TCP/80 to 203.0.113.20, shown as `FS:rate 1000000.000000`.
3. Detector event: a `udp_flood` event for 203.0.113.30 with UDP/123. The lab
   playbook polices it at 5 Mbit/s (`FS:rate 625000.000000`).
4. Operator withdrawal of the discard. The rule leaves FRR and the API reports `withdrawn`.
5. TTL expiry: a 15 s discard appears, then leaves FRR, and the API reports `expired`.
6. Speaker restart: `docker stop` empties FRR. After `docker start`, prefixd's
   reconciliation restores both active rules, and its
   `prefixd_reconciliation_repairs_total{status="success"}` counter rises by at least two.
7. IPv6 discard: UDP/53 to 2001:db8:113::10/128.
8. Report six UDP destination ports for 203.0.113.70 and 2001:db8:113::70.
   Each report must yield a five-port rule and a one-port rule at 2.5 Mbit/s
   each, without a session reset or change to the other mitigations.
9. Unban both IPv4 rules together. Withdraw the IPv6 rules one at a time,
   checking the remaining rule after the first withdrawal.
10. Withdraw everything. Both tables end empty.

On a mismatch, the step fails and prints a unified diff of the expected and
observed rules. Run it locally with Docker and containerlab:

```bash
just interop-frr            # both legs; or: just interop-frr gobgp
CLAB="sudo containerlab" just interop-frr   # if you are not in clab_admins
```

The recipe builds `prefixd:interop` from the working tree and runs the oracle's
negative controls (`lab/interop/test_flowspec_frr.py`). It then runs
`lab/interop/run-frr.sh` for each leg. The script destroys any leftover lab,
writes per-run secrets under `lab/interop/.run/`, deploys, tests, collects logs
and always destroys the lab. It deletes the secrets afterwards and fails the run,
deleting the receipt, if a secret reached it. The receipt lands in `target/interop/frr-<speaker>-<UTC stamp>/`:

| File | Contents |
|------|----------|
| `receipt.json` | Result, date, versions (prefixd, commit, speaker, FRR, containerlab, kernel), image references and per-step expectations |
| `summary.md` | Step table; CI appends it to the job summary |
| `commands.log` | Every API request and docker command, without credentials |
| `frr/` | Raw FRR JSON before and after every step |
| `logs/` | prefixd, speaker, FRR and PostgreSQL logs |

This is control-plane evidence: FRR stores the rules in its BGP table and does
not program a dataplane here. Recorded results are in the
[vendor matrix](../docs/reference/vendors.md#frr--verified-control-plane).
The lab does not touch the Compose stack or other labs. It uses its own lab
names and the management subnets 172.31.231.0/24 and 172.31.232.0/24.

For controller-to-speaker tests without a receiving router, use
[`scripts/test-rustbgpd.sh`](../scripts/test-rustbgpd.sh) or
[`scripts/test-gobgp.sh`](../scripts/test-gobgp.sh). They create and clean up
their own isolated fixtures.

### Blackhole scenario (rustbgpd)

`just interop-frr-blackhole` runs `run-frr.sh rustbgpd blackhole`, which
qualifies [ADR 027](../docs/adr/027-blackhole-mitigations.md) host routes at
FRR. The same topology carries them over IPv4 and IPv6 unicast. FRR's import
route-maps `RTBH-IN-V4` and `RTBH-IN-V6` accept only routes carrying BLACKHOLE
(`65535:666`), rewrite the next hop to 192.0.2.1 or 2001:db8:ffff::1, and
static `blackhole` routes for those addresses make zebra install the host
route as discard. prefixd's own configured next hops (192.0.2.66 and
2001:db8:ffff::66) do not resolve at FRR, so without the route-map nothing is
installed as discard.

`interop/blackhole_frr.py` creates an Admin with `prefixdctl`, logs in and
creates each blackhole through `POST /v1/mitigations`. For every watched
prefix it reads `show bgp <afi> unicast <prefix> json`, `show ip[v6] route
<prefix> json` and the FRR container's `ip -j route show exact <prefix>`. A
prefix is *discard* when FRR holds one valid best path from the speaker with
exactly `65010:666` and `65535:666`, zebra has selected and installed it with
only blackhole FIB next hops, and the kernel route has type `blackhole`. It is
*absent* when none of the three views has it, and *stale* when it is discard
but FRR holds the path only as a Graceful Restart helper. FRR adds `no-export`
to every route carrying BLACKHOLE (RFC 7999 section 3.2), so the oracle expects
it at FRR but not in prefixd's response. Over the IPv4 session rustbgpd sends
IPv6 unicast only because the lab sets `local_ipv6_nexthop`; without it the
IPv6 routes are suppressed. The steps are:

1. Baseline and negative control: the victims and two never-announced host
   routes are absent.
2. IPv4 and IPv6 blackholes for 203.0.113.50 and 2001:db8:113::50 become discard.
3. Negative control: unbinding both route-maps leaves the routes received but
   not discard. Rebinding restores discard.
4. Speaker restart: while the speaker is stopped FRR keeps both routes as
   stale discard. After the speaker starts, the step records each state
   change until prefixd repair restores both as discard, and the repairs
   counter rises by at least two.
5. Operator withdrawal removes both routes.
6. A 15 s TTL blackhole per family appears, then expires and is removed.
7. Negative case: a 20 s blackhole per family stays discard at FRR for 30 s past
   its expiry while prefixd is stopped and the speaker is up. Manual blackholes
   are unleased, so nothing expires them without the controller. Restarting
   prefixd expires and removes them.
8. RPKI: the `rtr` node (StayRTR) serves ROAs that make every lab host route
   RPKI-Invalid for AS 65010. From rustbgpd 0.87.0, rustbgpd validates
   prefixd's empty-AS_PATH blackholes against its own AS and rates them
   Invalid. The lab speaker permits BLACKHOLE ahead of its Invalid deny, so a
   ban still reaches FRR as discard and the speaker reports validation state
   `invalid`. Negative control: the driver rewrites the per-run speaker
   configuration copy to put the Invalid deny first and restarts the speaker.
   Prefixd reconciliation re-adds the blackhole, rustbgpd withholds it from
   FRR, and prefixd's export evidence reports it withheld with reason
   `export_policy`; restoring the order returns the ban to discard.
9. FRR then validates against the same cache and rates the ban Invalid. An
   Invalid filter after the BLACKHOLE permit keeps it as discard; one ahead
   of the permit (negative control) removes it, and removing that filter
   restores it.

The receipt lands in `target/interop/frr-rustbgpd-blackhole-<UTC stamp>/`, with
raw BGP, zebra and kernel JSON per prefix under `frr/`. It is control-plane and
FIB evidence inside the FRR container; no packets are forwarded. The dated
[FRR blackhole receipt](../docs/reference/qualification/blackhole-frr-2026-10-19.md)
records the results, and the
[RPKI blackhole receipt](../docs/reference/qualification/blackhole-rpki-frr-2026-10-20.md)
records the earlier 0.79.0 RPKI steps.

### Amplification scenario

`just interop-frr-amplification` runs `run-frr.sh <speaker> amplification` for
rustbgpd and GoBGP. It qualifies [ADR 028](../docs/adr/028-amplification-matches.md)
source-port, packet-length and fragment rules at FRR. The lab configs enable
`allow_fragment_match` and `allow_packet_length_match`. The lab playbooks
discard the event's reflector source ports and police non-first fragments at
20 Mbit/s. Events with `top_dst_ports` select a 30 s variant that adds
`packet_length: {min: 1000, max: 65535}`. `interop/amplification_frr.py` sends
FastNetMon-shaped `udp_amplification` events through `POST /v1/events` and
uses the FlowSpec oracle, which compares every component FRR reports. The
steps are:

1. NTP plus memcached (`top_src_ports: [11211, 123]`) for 203.0.113.60 and
   2001:db8:113::60: one source-port discard and one IsF police rule per
   family. Near-miss expectations (another port set, an extra rule, no
   fragment rule) must not match.
2. Detector unban withdraws both rules per family.
3. Negative result: restart prefixd with a copy of the configuration at
   `max_ports: 8`, above the default of 5. A 20-port report gives
   8-value source-port rules. FRR 10.7.1 accepts at most five values per
   component, so it resets the session (NOTIFICATION 3/9), then the step
   unbans.
4. prefixd restarts with `max_ports: 5`.
5. The 20-port report becomes four 5-port rules plus the fragment rule per family.
6. Speaker restart: prefixd repair restores all ten rules.
7. Unban withdraws them.
8. Packet length: the 30 s variant's rules arrive, then expire.
9. Negative control: a second prefixd whose configuration copy sets
   `allow_fragment_match: false` refuses the playbooks at startup.

The driver also sets FRR's `local-install eth1` at runtime and saves what FRR
reports; FRR 10.7.1 installed none of these rules. The dated
[FRR amplification receipt](../docs/reference/qualification/amplification-frr-2026-10-19.md)
records the results.

### FastNetMon Community lane

`just interop-fastnetmon` runs `interop/run-fastnetmon.sh`, and CI runs it as
the Interop job `FastNetMon Community (rustbgpd/FRR)`. The topology,
`interop/fastnetmon-rustbgpd.clab.yml`, is the rustbgpd FRR lab plus a
FastNetMon Community node. Its image, `interop/fastnetmon.Dockerfile`, pins the
official image by digest and adds `curl` and `jq`. FastNetMon runs the
bundled `scripts/prefixd-fastnetmon.sh` as its notify script and posts to
prefixd on loopback with a source-bound ingest token that the runner mints.
Containers are named `prefixd-fnm-*`.

`interop/fastnetmon_frr.py` waits for the script's outcome line after each
trigger, then checks the mitigation and FRR's tables with the FlowSpec oracle.
The steps are:

1. `fastnetmon_api_client ban` and `unban` for an IPv4 victim.
2. The same ban twice, which extends one mitigation, then an unban.
3. The script run directly, twice, with captured detected-ban stdin, then an
   unban.
4. IPv6 ban and unban.
5. A NetFlow v5 flood from `interop/netflow_v5.py`, which FastNetMon detects,
   then FastNetMon's own unban once its 20 s `ban_time` has passed.

The receipt lands in `target/interop/fastnetmon-rustbgpd-<UTC stamp>/`. It
holds the script log, FastNetMon's log and attack-details files, and prefixd's
events. `interop/fastnetmon-probe.sh OUT_DIR` answers the FastNetMon lab checks
in a single recording container; add `outgoing` to record a flood that a customer
address sends. The
[tested versions](../docs/how-to/detectors/fastnetmon.md#tested-versions) link the
dated records of both.

### Upstream-blackhole recipe scenario (rustbgpd)

`just interop-frr-rtbh` runs `run-frr.sh rustbgpd rtbh`, which qualifies the
FRR router recipe in the
[ADR 029 amendment](../docs/adr/029-upstream-blackholing.md#amendment-2026-12-25-edge-router-first-and-selected-providers).
**prefixd cannot send marked routes yet:** the topologies and driver inject
routes directly at rustbgpd with `rbgp`; no prefixd controller, database or
`prefixd:interop` image is involved. The topology,
`interop/rtbh-frr.clab.yml`, has a rustbgpd speaker (AS 64500), one FRR edge
router (AS 64501), two FRR provider receivers (AS 64502 keeping `65535:666`
and AS 64503 replacing it with `64503:666`), one unselected eBGP peer, and a
second border router (AS 64501) over iBGP with its own unselected eBGP peer.
IPv4 and IPv6 unicast travel over IPv4 transport on every session. Configs are
in `interop/configs/rtbh/`.

`interop/rtbh_frr.py` starts from the operator's own maps (own-prefix outbound
terms and normal inbound terms, with no permit-all) and adds the edge and border
RTBH terms in the ADR install order. The speaker sets its on-link IPv6 address
`2001:db8:10::1` as `local_ipv6_nexthop`, so the edge resolves a valid best path
for IPv4 and IPv6; baseline and install steps 1 and 2 require that valid best
path before any receiver absence counts. The edge and border2 keep
`bgp ebgp-requires-policy` at the FRR 10.7.1 default (enabled) and bind explicit
inbound and outbound maps on every eBGP neighbor. It checks the edge router's
BGP table, zebra RIB and kernel FIB for discard, inspects each provider's raw
`received-routes` (wire communities before its own import policy) and stored
JSON, and checks edge `advertised-routes` plus every receiver's JSON. Every
"must not arrive" assertion at a provider or peer reads both the BGP table and
the pre-import `received-routes` (saved in the receipt), because a provider
import map that refuses `no-export` would hide a leaked no-export route from
its table; FRR keeps a filtered prefix key with an empty entry in
received-routes, so key presence counts as received. Every such assertion
follows a fresh unmarked control route that reached that receiver; edge-local
absence follows a fresh speaker route. The 22 steps cover:

1. Baseline with operator maps and no RTBH terms: marked routes stay local
   through FRR's automatic `no-export` with valid best IPv4 and IPv6 edge
   paths; control routes reach every receiver.
2. Negative control: setting the old unreachable IPv6 next hop
   `2001:db8:0:1::1` leaves the edge IPv6 path invalid and not best, so the new
   valid-best path check fails while the old path check and receiver absence
   pass; restoring the on-link next hop restores a valid best path.
3. Negative control: skipping step 1 (binding only the edge speaker
   import/discard term) leaks marked routes to unselected and provider eBGP
   peers.
4. Install order: refuse marked imports from every non-speaker eBGP peer and
   reject marked routes toward every eBGP peer on the edge and border2; permit
   each marker only toward its provider ahead of the generic reject, matching
   the host prefix list; accept marked routes without `no-export` and discard
   locally from the trusted speaker.
5. Negative control: a temporary export term that sets `no-export` toward
   provider A is absent from provider A's BGP table because its import map
   refuses `no-export`, so the old table check passes; pre-import
   `received-routes` shows the leak and the new absence check fails.
6. Negative controls: dropping the provider B marker match, removing the import
   community removal, adding `no-export` on marked import, removing the edge
   unselected reject, and removing the border2 reject each leak or block
   delivery as expected.
7. Own-prefix outbound shape: an unmarked route outside the operator's prefixes
   reaches no provider or peer from the edge or border2; rebinding a temporary
   open-permit replacement map leaks it.
8. Import marker guard: all four non-speaker eBGP sessions (`unselected`,
   `provider-b` and `provider-a` on the edge; `unselected2` on `border2`) send
   four marked routes each (16 total, inside and outside customer space; marker
   B from `provider-a`, marker A from the other three). Each router's inbound
   guard refuses them and no other node learns them. Removing each session's
   own guard alone fails that session's check and leaks its inside routes to
   the marked provider while the other three stay guarded; also dropping the
   provider host-prefix match leaks outside routes as blackholes.
9. Marker isolation: provider A only, provider B only, both markers, and local
   unmarked blackholes staying local. Removing the local `no-export` leaks the
   local blackhole to providers.
10. Append and replace: adding marker B keeps provider A's route and reaches B;
    replacing with marker B loses A.
11. Withdrawal and a 3 s expiry stand-in as the speaker withdrawal; both wait
    until BGP, zebra and the kernel on the edge all report absent, alongside the
    receiver table and received-routes checks.
12. Remove `local_ipv6_nexthop` from the speaker config and restart: IPv6 stops
    arriving while IPv4 over the same session and edge-originated IPv6 export
    continue; restoring it returns IPv6 delivery.

The receipt lands in `target/interop/frr-rustbgpd-rtbh-<UTC stamp>/` with
`receipt.json`, `summary.md`, `commands.log`, raw JSON under `frr/` and logs.
The dated [FRR upstream recipe receipt](../docs/reference/qualification/upstream-blackhole-frr-2026-12-25.md)
records the results. It is control-plane and kernel FIB evidence only; no
packets are forwarded, no provider acceptance is claimed, and the expiry step
is not a product TTL worker.

## Juniper lab (vJunos-router, rustbgpd)

`vjunos-rustbgpd.clab.yml` is the lab behind the [Juniper guide](../docs/how-to/juniper.md)
and its [receipt](../docs/reference/qualification/junos-end-to-end-2026-12-20.md). It is
run by hand, not by CI.

```
source ── ge-0/0/1 [router AS 64500] ge-0/0/2 ── FRR (AS 64510, customer blocks)
                      ge-0/0/0
                         └── speaker (AS 64501) ── prefixd
```

You need your own vJunos-router image, licensed from Juniper and packaged with
[vrnetlab](https://github.com/hellt/vrnetlab). We do not supply or link one. The router
takes 8 vCPUs, 14 GB of memory, hardware virtualization and 3 to 5 minutes to boot.

1. Put your image tag in `vjunos-rustbgpd.clab.yml`, then run
   `containerlab deploy -t lab/vjunos-rustbgpd.clab.yml`.
2. Wait until you can log in over SSH. The container can say `unhealthy` while the
   router still boots.
3. Follow the guide. Its example values are this lab's values. Two things differ. Leave
   out `docker-compose.router.yml` and use the lab file in `.env` instead:

   ```text
   COMPOSE_FILE=docker-compose.yml:docker-compose.inventory.yml:lab/vjunos-rustbgpd/docker-compose.lab.yml
   ```

   That file also renames containers: in `docker compose ps`, the guide's `prefixd` is
   `pfx-e2e-prefixd`, and its `prefixd-rustbgpd` is `pfx-e2e-rustbgpd`.

4. Send the pings from the source: `docker exec pfx-e2e-source ping 203.0.113.10`.

To stop, run `docker compose down -v`, then
`containerlab destroy -t lab/vjunos-rustbgpd.clab.yml --cleanup`.

## Nokia

**SR Linux.** `interop/srlinux-probe.clab.yml` peers SR Linux 25.10.1 with
the digest-pinned rustbgpd 0.88.0 image. It is a manual probe, not a CI leg.
SR Linux does not support BGP FlowSpec. The dated 2026-10-18 result used
rustbgpd 0.77.0 and has not been rerun on a later version. The
[vendor matrix](../docs/reference/vendors.md#nokia-sr-linux--not-supported)
records the commands and output.

**SR OS.** No lab is provided. The containerised SR OS (SR-SIM) needs an image
and licence from Nokia, and none is available to this project. SR OS stays
untested.

## Legacy topologies

The topologies below use the explicit **GoBGP compatibility profile**. They
do not qualify rustbgpd or prove dataplane enforcement. For the primary stack,
use the [rustbgpd quickstart](../docs/tutorials/quickstart.md). Use the startup
commands below only for a fresh, isolated lab; changing an existing deployment's
target does not change its existing [speaker ownership binding](../docs/how-to/upgrading.md#speaker-ownership-upgrade).

## Lab Options

| Lab | Router | Virtualization | Notes |
|-----|--------|----------------|-------|
| `cjunos-flowspec.clab.yml` | cJunosEvolved | KVM (Intel or AMD) | **Recommended for Juniper testing** |
| `vjunos-flowspec.clab.yml` | vJunos-router | Nested KVM | Bare metal only (no VMs) |

## cJunosEvolved Lab (Juniper PTX)

cJunosEvolved is a containerized Junos Evolved router emulating a PTX10002-36QDD. It peers with the prefixd docker-compose GoBGP instance over a shared Docker network.

```
prefixd -> prefixd-gobgp (AS 65010) -> cJunosEvolved (AS 65003)
                 │                            │
                 └── clab-mgmt-evo network ───┘
                     172.30.31.0/24
```

### Prerequisites

1. **KVM support**: `ls /dev/kvm`
2. **Download cJunosEvolved** from [Juniper](https://support.juniper.net/support/downloads/?p=cjunos-evolved) (free, no account)
3. **Load image**: `docker load -i cJunosEvolved-25.4R1.13-EVO.tar.gz`
4. **GoBGP compatibility stack running**, from the repository root:
   `docker compose --profile gobgp up -d --pull always --no-build`.
   Do not also enable the rustbgpd profile.

### Quick Start

```bash
# Deploy cJunos lab
cd lab
sudo clab deploy -t cjunos-flowspec.clab.yml

# First configure configs/gobgp.conf with this lab's neighbor 172.30.31.3,
# peer AS 65003 and IPv4 FlowSpec family; the shipped peer is a placeholder.
# Connect GoBGP's network container to the clab network
docker network connect clab-mgmt-evo prefixd-gobgp-net --ip 172.30.31.10

# Restart GoBGP after editing its config; the controller stays connected
docker restart prefixd-gobgp

# Wait ~3-5 min for cJunos to boot, then verify BGP session
docker exec prefixd-gobgp gobgp neighbor
# Should show 172.30.31.3 as Established

# Inject test FlowSpec rule
docker exec prefixd-gobgp gobgp global rib add -a ipv4-flowspec \
  match destination 192.168.1.100/32 protocol tcp destination-port 80 \
  then discard

# Verify on cJunos (admin/admin@123)
ssh admin@172.30.31.3
show route table inetflow.0
```

### Important Notes

- cJunos shows "License key missing; requires 'BGP' license" - this is a warning only, FlowSpec still works
- GoBGP neighbors must be configured with `family ipv4-flowspec` ONLY - cJunos rejects `inet-unicast` capability in the Open message (Open Message Error subcode 7)
- The `FXP0ADDR` token in startup config is replaced by the entrypoint with the mgmt IP (note: it's `FXP0ADDR`, NOT `FXP0ADDRESS`)
- Boot time is ~3 minutes on modern hardware

### Cleanup

```bash
docker network disconnect clab-mgmt-evo prefixd-gobgp-net
sudo clab destroy -t cjunos-flowspec.clab.yml --cleanup
```

## vJunos-router Lab

> **Warning**: vJunos-router **cannot run inside a VM** (documented Juniper limitation).
> It requires a bare-metal server with KVM (Intel VMX or AMD-V).
> If you're running in a VM or cloud instance, use cJunosEvolved or the
> [maintained FRR interop lab](#flowspec-interop-lab-maintained).

See `vjunos-flowspec.clab.yml` for the topology definition.

---

## Resource Requirements

| Router | RAM | CPU | Boot Time | KVM Required |
|--------|-----|-----|-----------|--------------|
| cJunosEvolved | 8 GB | 4 cores | ~3-5 min | Yes |
| vJunos-router | 5 GB | 4 cores | ~10 min | Yes (bare metal) |

## Troubleshooting

### cJunos: Open Message Error
GoBGP is advertising `inet-unicast` alongside `inet-flow`. Configure the neighbor in `gobgp.conf` with only `ipv4-flowspec` AFI-SAFI.

### cJunos: ZTP running / config not applied
The startup config must use `FXP0ADDR` (not `FXP0ADDRESS`) for the management IP token.

### vJunos: stuck booting in VM
vJunos does not support nested virtualization. Use cJunosEvolved or the
[maintained FRR interop lab](#flowspec-interop-lab-maintained).

### BGP session stuck in Active/Idle
Check network connectivity between containers and ensure both sides are on the same Docker network.
