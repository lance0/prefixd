# Try prefixd with FastNetMon Community

See an attack go from detection to a FlowSpec rule and back out again, on one
machine, with no router. The kit adds FastNetMon Community to the local
Compose stack. One command sends it a synthetic flood and shows the event, the
rule that prefixd chose, and its withdrawal.

This is an evaluation kit. prefixd always runs in dry-run here: it records what
it would announce and sends nothing to a BGP speaker or router. The kit says
nothing about how well FastNetMon detects attacks, or how large a machine
either program needs.

You need Docker Engine and Docker Compose 2.24.4 or later. Use a fresh clone on
a machine that runs no other prefixd stack, because the container names are
fixed. **Never add the kit to a stack that has announced rules:** it switches
the controller to dry-run, and those rules lapse.

## Start the kit

```bash
git clone https://github.com/lance0/prefixd.git
cd prefixd
scripts/compose-bootstrap.sh env rustbgpd
echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.fastnetmon.yml' >> .env
docker compose up -d --wait --pull always --no-build nginx prefixd-rustbgpd
scripts/compose-bootstrap.sh rustbgpd
docker compose up -d fastnetmon
```

- The second `compose-bootstrap.sh` asks you to choose a dashboard password. It
  also writes FastNetMon's token, bound to the `fastnetmon` source,
  to `.prefixd/fastnetmon.token`. FastNetMon can't start before that file
  exists.
- The last command builds a small image: FastNetMon's official one plus
  `curl`, `jq` and `python3`.
- The dashboard is at <http://localhost>. If port 80 is in use, choose another
  as in [host ports](quickstart.md#host-ports), and add that override file to
  the end of the `COMPOSE_FILE` line. The demo itself doesn't use port 80.

## Run the demo

```bash
scripts/fastnetmon-demo.sh
```

It takes about 40 seconds and prints something like this:

```text
Controller mode: dry-run. Rules are recorded, and nothing reaches a BGP speaker or router.

1. Sending a synthetic UDP flood as NetFlow: 20000 packets/s to 203.0.113.10 port 53, for 15 seconds.
   FastNetMon banned 203.0.113.10, and prefixd recorded the event: udp_flood, measured at 3654 packets/s (event 882b8bd2-8efa-4975-b880-feecee1f8d07).

2. prefixd chose this rule (mitigation 55d8a4a8-f24e-4698-ae4b-6fb9bf738597):
   police to 5 Mbit/s, traffic to 203.0.113.10/32, IP protocol 17, destination ports: all
   It expires at 2026-12-22T02:24:25.935205+00:00 if nothing withdraws it first.
   It covers the flood: UDP to 203.0.113.10 port 53.

3. The flood has stopped. Waiting for FastNetMon to lift its ban, which takes about 30 seconds.
   FastNetMon lifted the ban, and prefixd withdrew the rule at 2026-12-22T02:22:55.995735+00:00 (Detector unban: fastnetmon).

Done: ban, event, rule and withdrawal all happened. No rule was sent to a router.
```

No attack traffic is sent. The flood is a set of NetFlow records that describe
one, sent inside the FastNetMon container. The rate FastNetMon reports is its
own average, so it is lower than the rate in the records.

`203.0.113.10` belongs to the example DNS service in the sample inventory, and
the sample `udp_flood` playbook limits a UDP flood to 5 Mbit/s for 120 seconds.
FastNetMon's unban ends the rule earlier. Look at the same event and mitigation
in the dashboard, then run the demo again if you like.

The demo exits nonzero and names the step if anything didn't happen. It refuses
to run against a controller that is not in dry-run.

New installations set `reports_end: true` for `fastnetmon` in the sample
`correlation.yaml`, so prefixd shows the attack as open until FastNetMon's unban
and renews a qualifying live FlowSpec rule at half TTL up to its stop. A rule
whose attack closes without an unban ends at its deadline. If FastNetMon stops or
loses its ban list without an unban, the attack closes at the longer of the two
`timers.open_attack_max_age_seconds` values: six hours from receipt by default
for both police and discard.

## Send it your own traffic

The kit accepts NetFlow on UDP 2055 and sFlow on UDP 6343. Prefixes and
thresholds are yours to set:

1. The kit's sample `correlation.yaml` keeps `reports_end: true` for
   `fastnetmon`; if you start from an existing file, add the source and key from
   the [FastNetMon guide](../how-to/detectors/fastnetmon.md#long-attacks).
2. Copy the FastNetMon files, and edit the copies:

   ```bash
   cp lab/interop/configs/fastnetmon.conf lab/interop/configs/fastnetmon-networks .prefixd/
   ```

   - In `.prefixd/fastnetmon-networks`, list your prefixes, one per line.
   - In `.prefixd/fastnetmon.conf`, raise `threshold_pps` above your normal
     per-host peak, and set `sflow = on` if you use sFlow. For NetFlow v5, set
     `netflow_sampling_ratio` to your router's sampling rate. The shipped
     threshold and 20-second `ban_time` suit only the demo.
     The 120-second UDP rule covers that demo window. Before increasing
     `ban_time`, [size rule TTLs and quotas](../how-to/detectors/fastnetmon.md#cover-the-community-ban-window).
3. Describe the same prefixes in `configs/inventory.yaml`. prefixd creates no
   rule for an address that no customer there owns. See the
   [inventory reference](../reference/configuration.md#inventoryyaml).
4. In `.env`, change the `COMPOSE_FILE` line and add the others. Put the
   address of this machine that your routers can reach in place of
   `192.0.2.50`:

   ```dotenv
   COMPOSE_FILE=docker-compose.yml:docker-compose.fastnetmon.yml:docker-compose.inventory.yml
   FASTNETMON_CONF=./.prefixd/fastnetmon.conf
   FASTNETMON_NETWORKS=./.prefixd/fastnetmon-networks
   FASTNETMON_LISTEN=192.0.2.50
   ```

5. Apply the changes, then point your router's flow export at that address:

   ```bash
   docker compose up -d --wait --no-build --force-recreate prefixd-rustbgpd fastnetmon
   ```

Flow records carry no authentication, so allow those two ports from your
routers only. Every ban then shows up in the dashboard as a dry-run mitigation.
The demo needs the sample prefix in both files, so it stops working once you
remove it.

For **mirrored traffic**, FastNetMon must read the network interface itself,
which this container can't do. Install FastNetMon on the machine that receives
the mirror and connect it with the
[notify script](../how-to/detectors/fastnetmon.md#installation). Do the same if
you already run FastNetMon: it can post to this dry-run controller at
`http://<this machine>`, over a network you trust.

## Monitor the collector

This optional exercise needs controller and dashboard images with detector
heartbeats. If the detector edit dialog in step 1 has no **Longest gap
(seconds)** field, the pinned images predate them. Build both from this
checkout, point Compose at the local tags, and restart:

```bash
printf 'PREFIXD_IMAGE=prefixd:heartbeat\nPREFIXD_DASHBOARD_IMAGE=prefixd-dashboard:heartbeat\n' >> .env
docker compose --profile rustbgpd build prefixd-rustbgpd dashboard
docker compose up -d --wait --no-build nginx prefixd-rustbgpd
```

The kit stays in dry-run. Use a private evaluation machine with rootful Docker:
the companion shares FastNetMon's network and PID namespaces, reads a root-only
token and sends HTTP over the kit network.

Operational incidents and operational alerts open only on an active enforced
controller. The kit's dry-run controller shows the watch states in
`prefixdctl status`, health detail and the dashboard, but opens no
[incident](../how-to/alerting.md#when-a-detector-goes-silent). To exercise
incidents against FastNetMon, run the controller with `mode: enforced` and an
alert destination that sets `operations: true`; see
[send operational incidents](../how-to/alerting.md#send-operational-incidents).

1. In **Settings** > **Detectors**, edit `fastnetmon`, set **Longest gap
   (seconds)** to `90`, review and save. Leave **Expects traffic counters** off
   for the quiet demo. For a steady feed, check it and set
   `FASTNETMON_COUNTER=netflow` or `FASTNETMON_COUNTER=sflow` in `.env`; the
   companion reads that variable when it starts, so recreate it after a change.
2. In a fresh demo, run `cp lab/interop/configs/fastnetmon.conf .prefixd/`
   and add `FASTNETMON_CONF=./.prefixd/fastnetmon.conf` to `.env`. If a custom
   copy already exists, use that instead. In the copy replace `prometheus = off`
   with the [three loopback settings](../how-to/detectors/fastnetmon.md#choose-what-to-watch).
   For the sFlow counter, also set `sflow = on` there.
   Do not publish port 9209.
3. Copy the kit grant and start both services together. Recreating FastNetMon
   loses its ban list. Repeat this step after replacing the collector or token
   so the companion joins the new namespaces and reads the new file.

   ```bash
   sudo install -o root -g root -m 0400 .prefixd/fastnetmon.token .prefixd/heartbeat.token
   docker compose --profile rustbgpd --profile heartbeat up -d --force-recreate fastnetmon fastnetmon-heartbeat
   docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl status < .prefixd/cli.token
   ```

   That copy holds the same grant as the ban hook, so revoking the token to
   test recovery also stops FastNetMon's ban reports. Mint a separate ingest
   token bound to `fastnetmon` for the companion when the two must be revoked
   apart.

Allow a timer cycle for startup. The companion checks PID 1 and the same
loopback metrics as the [host timer](../how-to/detectors/fastnetmon.md#check-results).
It has separate temporary counter state. Stopping FastNetMon also stops
the companion. Check that the watch turns silent after the gap, then start
both again as above. For a traffic watch, progress arrives only with a
heartbeat, so stale traffic opens on the first beat that reports an age at or
past the gap: up to the gap, one sender period and one check. If a live
FlowSpec rule must stay installed while flows stop for that test, raise
`ban_time` in the custom `fastnetmon.conf`; the demo's 20 seconds unbans the
victim and ends its attack before the gap.

If FastNetMon crashes, Docker restarts it without the companion, and the watch
stays silent. Recreate only the companion, which keeps the collector's ban list:

```bash
docker compose --profile rustbgpd --profile heartbeat up -d --no-deps --force-recreate fastnetmon-heartbeat
```

To return to the default kit, clear the traffic checkbox and gap and save.
Run `docker compose --profile rustbgpd --profile heartbeat rm -sfv fastnetmon-heartbeat`
and `sudo rm .prefixd/heartbeat.token`. Keep `.prefixd/fastnetmon.token`:
the ban hook still needs it.

## Blackhole or FlowSpec?

FastNetMon Community can announce a blackhole route by itself, and that is often
enough. It needs no second system.

| | FastNetMon's own blackhole | FastNetMon with prefixd |
| --- | --- | --- |
| During an attack | All traffic to the address is dropped, so the attack takes it offline but your links and other customers are protected | A rule can drop or limit only part of the traffic, such as UDP, so the address can stay reachable |
| What you need | BGP to your router or upstream | A controller, PostgreSQL and a BGP speaker to run, and routers that support FlowSpec |
| What decides | FastNetMon's thresholds | The same thresholds, then your playbooks, limits, safelist and inventory |

- **Use the direct blackhole** when attacks are rare, when losing one address
  for a while is acceptable, or when floods fill your upstream links. A rule on
  your own router can't help with a link that is already full.
- **Consider prefixd** when the attacked address must stay up, when customers
  need different responses, when several detectors feed one decision, or when
  you need a record of who added and removed each rule.

prefixd can also turn a FastNetMon ban into a
[blackhole](../how-to/detectors/fastnetmon.md#blackholes-rtbh). Whichever you
choose, let only one of them write to a BGP speaker; see
[choose the mitigation owner](../how-to/detectors/fastnetmon.md#choose-the-mitigation-owner).
In this kit FastNetMon's BGP actions are off.

## Move on from dry-run

The kit never enforces. When the dry-run mitigations look right, keep your
edited files, [remove the kit](#remove-everything) and set up the real thing:

1. Start a normal stack with the [quickstart](quickstart.md) and your inventory.
2. Follow [dry-run rollout](../cookbook/dry-run-rollout.md) to rehearse there,
   and then to switch to enforced.
3. Connect your own FastNetMon with the
   [FastNetMon guide](../how-to/detectors/fastnetmon.md), including thresholds
   you chose for your network.
4. Peer with your router and check that it installs the rules. A dry-run
   rehearsal proves nothing about a router.

## Remove everything

```bash
docker compose --profile rustbgpd --profile heartbeat down --volumes --rmi local
rm -rf .env .prefixd
```

This deletes the containers, the network, the database, the FastNetMon image
that Compose built, and every token. Then delete the clone. The downloaded
images stay in Docker until you remove them with `docker image rm`.

## If something goes wrong

- **`bind source path does not exist: .../fastnetmon.token`:** run
  `scripts/compose-bootstrap.sh rustbgpd` before you start FastNetMon.
- **`401` in the demo's output:** the token file doesn't match the database,
  for example after `docker compose down --volumes`. Remove `.prefixd`, run
  `scripts/compose-bootstrap.sh rustbgpd`, then
  `docker compose up -d --force-recreate fastnetmon`.
- **FastNetMon did not ban the address:** read its log with
  `docker compose exec fastnetmon tail /var/log/fastnetmon.log`, and the notify
  script's with
  `docker compose exec fastnetmon tail /var/log/prefixd-fastnetmon.log`.
- **`prefixdctl update verify` refuses the layout:** it accepts the plain stack
  only. Remove the kit first.

The [dated receipt](../reference/qualification/fastnetmon-starter-2026-12-22.md)
records what was tested, how long it took and what was not covered. The
[tested versions](../how-to/detectors/fastnetmon.md#tested-versions) list the
FastNetMon versions that the kit has run with.
