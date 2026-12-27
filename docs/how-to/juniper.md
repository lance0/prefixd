# Block an attack on a Juniper MX router

prefixd turns an attack report into a short-lived drop rule on your router. This
guide blocks ping to **one test address**, shows you the rule on the router, and
takes everything out again.

```text
attack report ──> prefixd ──> rustbgpd ── BGP ──> your router drops the packets
                  decides     BGP speaker
```

The rule travels over BGP as **FlowSpec**: a small firewall filter sent as a route.

Already have a dedicated test peer? Use the [Junos test sheet](router-test-junos.md)
to check UDP discard and refusal at a separate receiver. The [IOS XR](router-test-ios-xr.md)
and [FRR](router-test-frr.md) sheets use the same [blank result form](router-test.md#blank-result-form).

## What is proven, and what is not

| Tested | Not tested |
| --- | --- |
| One virtual MX (vJunos-router 25.4R1.12) over eBGP | Hardware, line-card filter memory, many rules |
| Drop, rate limit, blackhole, unban, expiry and restarts, IPv4 and IPv6 | iBGP, several routers, other Junos releases |
| At most 10.5 Mbit/s | Real attack rates |
| Events sent with `curl` | A real detector on this exact path |
| Marked upstream-blackhole router policy (control plane and router tables, Junos 25.4R1.12, speaker driven directly) | Forwarded packets, MX hardware, real providers, the routes that prefixd sends |

The numbers are in the [test receipt](../reference/qualification/junos-end-to-end-2026-12-20.md)
and the [upstream-blackhole recipe receipt](../reference/qualification/upstream-blackhole-junos-2026-12-25.md).

**prefixd cannot see whether the router kept a rule.** If the router drops or refuses
one, prefixd still shows it as `active`. Always
[check on the router](#6-look-in-all-three-places). To check a live rule during an
attack, see [Is my rule working?](is-my-rule-working.md).

## 1. Check your router first

```junos
show version
show chassis hardware
show chassis fpc
show chassis network-services
```

| Look for | Why |
| --- | --- |
| A Junos release with the [October 2026 fixes](#junos-flowspec-flaws-october-2026) | 21.2R1 or later is **not** enough by itself: many later releases are affected too. 21.2 is only where [Juniper added `drop-excess`](https://networkingdocs.hpe.com/documentation/us/en/software/junos/cli-reference/topics/ref/statement/prefix-limit-edit-protocols-bgp.html), which the router configuration uses. Juniper does not say whether that covers FlowSpec from the start. Only 25.4R1 was tested |
| MPC line cards | We found no Juniper statement that older DPC cards apply FlowSpec. Treat them as unknown |
| `Enhanced-IP` mode, for IPv6 | Juniper supports the [IPv6 protocol match](https://networkingdocs.hpe.com/documentation/en_US/junos/topics/reference/configuration-statement/flow-ipv6-edit-routing-options.html), which prefixd uses, only on MPCs in this mode |

**Do not change the mode just for this test.** The change
[needs a reboot, and ordinary DPC cards do not work in that mode](https://networkingdocs.hpe.com/documentation/us/en/software/junos/chassis/topics/topic-map/chassis-guide-tm-config-ntwrk-srvics-mode.html).

### Junos FlowSpec flaws, October 2026

Checked on 2026-12-22. **Upgrade the router before you open the session.** On
2026-10-14 Juniper published [JSA112187](https://supportportal.juniper.net/JSA112187).
Four of its flaws let a BGP neighbor harm the router through FlowSpec.
Juniper lists **no workaround** for any of them.

| Flaw | Applies when | Effect |
| --- | --- | --- |
| [CVE-2026-101990](https://www.cve.org/CVERecord?id=CVE-2026-101990), critical (9.8) | The router re-advertises FlowSpec routes | The routing process crashes. On Junos OS the neighbor may also run code |
| [CVE-2026-102178](https://www.cve.org/CVERecord?id=CVE-2026-102178), critical (9.8) | The same, with BGP update threading on | The routing process crashes, or the neighbor takes over the routing engine |
| [CVE-2026-101948](https://www.cve.org/CVERecord?id=CVE-2026-101948), high (7.5) | A FlowSpec import policy is used, **as in this guide**. On Junos OS only 25.2, 25.4 and 26.2 are listed | The routing process crashes |
| [CVE-2026-101949](https://www.cve.org/CVERecord?id=CVE-2026-101949), high (7.5) | VPN FlowSpec is re-advertised and BMP post-policy RIB-out monitoring is on. This guide uses neither | The routing process crashes |

First release in each branch that fixes all four:

| Branch | Junos OS | Junos OS Evolved |
| --- | --- | --- |
| 23.2 | 23.2R2-S7.7 | 23.2R2-S7.7-EVO |
| 23.4 | 23.4R2-S8.13 | 23.4R2-S8.11-EVO |
| 24.2 | 24.2R2-S5.5 | 24.2R2-S5.6-EVO |
| 24.4 | 24.4R2-S5 | 24.4R2-S5-EVO |
| 25.2 | 25.2R2-S2 | 25.2R2-S2-EVO |
| 25.4 | 25.4R1-S3 | 25.4R1-S3-EVO |
| 26.2 | 26.2R1-S2 | 26.2R1-S2-EVO |

- Releases before 23.2 are affected and have no fix of their own. Move to a branch
  in the table.
- For 23.2, 23.4 and 24.2, compare the last number too. Juniper rebuilt those
  releases, so an earlier build with the same `S` number is still affected.
- Junos OS Evolved has fixes in 25.2X100-D35-EVO and 25.4X300-D40-EVO as well.
  23.4X100-EVO is affected, and no fix is listed for it.

This is a dated note, not a list that is kept current. Check Juniper's page for
changes and newer advisories.

**Before you open the session:**

1. Compare `show version` with the table, and upgrade if your release is older.
2. Cannot upgrade yet? Do not open the FlowSpec session on a production router. Run
   prefixd in [dry run](../cookbook/dry-run-rollout.md) until then.
3. Keep the import policy. It limits the speaker to rules for your own addresses, and
   Juniper does not list removing it as a workaround.
4. Check which other neighbors have `family inet flow` or `family inet6 flow`. The
   `PREFIXD-OUT` policy only stops routes toward the speaker, not toward them. Turn
   FlowSpec off where you do not need it. This lowers the exposure and does not
   replace the upgrade.

**The tested release is affected.** vJunos-router 25.4R1.12 is older than 25.4R1-S3.
The tests recorded no crash, but they did not look for these flaws, so that is no
sign of safety. No fixed release has been tested with this guide yet.

### Check the router limit

To check `drop-excess` on your release, type this in configuration mode. The `?` only
lists the choices:

```junos
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet flow prefix-limit ?
```

Then erase the line. If you entered it by mistake, `rollback 0` discards it together
with every other uncommitted change.

<details>
<summary><code>drop-excess</code> is not in the list</summary>

Upgrade, or choose one of these. We tested neither, so we give no configuration.

- **`maximum` alone** only writes a log message. The router then has no limit of its
  own, and prefixd's quota is the only one.
- **`teardown`** closes the BGP session at the limit. **Every** rule disappears at once,
  in the middle of an attack.

</details>

## 2. What you need

- A Linux host with Git, `curl`, Docker and Docker Compose, and a network port in the
  same subnet as a router interface. The BGP speaker uses the host's own address there,
  and nothing else on the host may use port 179.
- A private or spare AS number for the speaker.
- Two addresses in your own block that answer ping and that no customer uses: one to
  block, one as a control.
- A machine on the far side of the router to ping from.

## 3. Prepare prefixd

```bash
git clone https://github.com/lance0/prefixd.git
cd prefixd
scripts/compose-bootstrap.sh env rustbgpd
echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.inventory.yml:docker-compose.router.yml' >> .env
```

The last file, `docker-compose.router.yml`, runs the speaker on the host's network. Do
not leave it out: an eBGP router sends packets that may cross only one hop, and Docker's
normal port forwarding is a second hop, so the session would never come up. It needs
Docker Compose 2.24.4 or later. If the host has a firewall, allow TCP port 179 from the
router only.

`prefixdctl update verify` refuses this three-file `COMPOSE_FILE` layout with
`drift: unsupported Compose layout or override` because it checks only the plain and
inventory Compose layouts. To verify a signed release and its image digests before
installing or upgrading on this layout, run `scripts/release-manifest.py verify-release`
from a trusted checkout (requires Python 3.11+, `gh`, `cosign` 3.1.6 and Docker Buildx;
add `--from-version <installed>` when verifying an upgrade), as in
[Verify a signed release](upgrading.md#verify-a-signed-release):

```bash
tag=v0.32.0
work=$(mktemp -d)
gh release download "$tag" --repo lance0/prefixd --dir "$work"
commit=$(gh api "repos/lance0/prefixd/commits/refs/tags/$tag" --jq .sha)
scripts/release-manifest.py verify-release \
  --manifest "$work/prefixd-release-manifest.json" \
  --bundle "$work/prefixd-release-manifest.sigstore.json" \
  --tag "$tag" --version "${tag#v}" --commit "$commit" \
  --assets "$work" --check-registry
rm -rf "$work"
```

The stack also uses host ports 80, 9091, 3001 and, on loopback, 9179. If 80, 9091 or 3001
is taken, change it in `docker-compose.override.yml` as in
[host ports](../tutorials/quickstart.md#host-ports). Add that file to the end of the
`COMPOSE_FILE` line, or Compose ignores it, and use your port in the commands below.

Replace these example values with yours, here and on the router:

| Example | Meaning | Where |
| --- | --- | --- |
| `64501` | Speaker AS | `rustbgpd.toml`, `prefixd.yaml`, router `peer-as` |
| `64500` | Router AS | `rustbgpd.toml` |
| `198.51.100.10` | Speaker address: the host's own address on that subnet | `rustbgpd.toml`, `prefixd.yaml`; router `neighbor` lines |
| `198.51.100.9` | Router address facing the speaker | `rustbgpd.toml` |
| `2001:db8:0:10::10` | The host's own IPv6 address on that subnet | `rustbgpd.toml` |
| `203.0.113.0/24`, `2001:db8:113::/48` | Your customer blocks | `inventory.yaml`, router `route-filter` lines |
| `ge-0/0/2` | An interface FlowSpec must **not** filter, such as in-band management | Router |

**`configs/rustbgpd.toml`**: uncomment the example `[[neighbors]]` block and
change these lines.

```toml
[global]
asn = 64501
router_id = "198.51.100.10"

[[neighbors]]
address = "198.51.100.9"
remote_asn = 64500
description = "junos-edge"
families = ["ipv4_flowspec", "ipv6_flowspec", "ipv4_unicast", "ipv6_unicast"]
local_ipv6_nexthop = "2001:db8:0:10::10"
```

No IPv6 on this link? Leave out `local_ipv6_nexthop` and `"ipv6_unicast"`.

**`configs/prefixd.yaml`**: change two lines.

```yaml
bgp:
  local_asn: 64501
  router_id: "198.51.100.10"
```

**`configs/inventory.yaml`**: replace the content. prefixd acts only on addresses listed
here.

```yaml
customers:
  - customer_id: cust_example
    name: "Example Customer"
    prefixes:
      - "203.0.113.0/24"
      - "2001:db8:113::/48"
```

Check the speaker file and download the images, but do not start anything yet:

```bash
docker compose run --rm --no-deps rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml
docker compose pull
```

The first command must end with `config OK: /etc/rustbgpd/config.toml`.

## 4. Configure the router, then start prefixd

Do the router first.

1. Open the [router configuration](../reference/vendors.md#juniper-junos--guarded-recipe),
   replace the example values, and paste all 41 lines in configuration mode. If Junos
   refuses any line, run `rollback 0` and start again.
2. Do the short check that page describes. The lines accept rules only for single
   addresses inside your blocks.
3. Commit with a safety timer, which leaves time to start prefixd:

   ```junos
   commit check
   commit confirmed 10
   ```

4. Start prefixd and wait until the line whose NAME is `prefixd` says `healthy`. The
   NAME `prefixd-rustbgpd` is the speaker:

   ```bash
   docker compose up -d --no-build
   docker compose ps
   ```

5. Create the first Admin and the access tokens. The script asks for a new password
   twice:

   ```bash
   scripts/compose-bootstrap.sh rustbgpd
   ```

6. Paste these shortcuts into your terminal. They last until you close it:

   ```bash
   pctl() { docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl "$@" < .prefixd/cli.token; }
   speaker() { docker compose exec -T rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock "$@"; }
   event() {
     printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/fastnetmon.token)" |
       curl -sS -K - http://localhost/v1/events -H 'Content-Type: application/json' \
         -d '{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","source":"fastnetmon","victim_ip":"'"$2"'","vector":"icmp_flood","confidence":0.9,"action":"'"$1"'"}'
     echo
   }
   ```

   The helper sends `confidence: 0.9` so one event meets the shipped `min_sources: 1` and `confidence_threshold: 0.5`; omitted or null confidence counts as 0.0 and returns `awaiting_corroboration` with a reason instead of blocking the address.

7. Check the BGP session from both sides:

   ```bash
   speaker neighbor
   ```

   ```text
   Neighbor     AS    State       Uptime   Rx Pfx Tx Pfx  Description
   198.51.100.9 64500 Established 00:00:15      0      0  junos-edge
   ```

   On the router, `show bgp summary` must say `Establ` for `198.51.100.10`.
8. Now run `commit` on the router. Without it, Junos rolls back after 10 minutes.

`Status: healthy` in prefixd does **not** prove that this session is up. Check the
session itself.

## 5. Block one address

From the far side of the router, start a ping to the test address `203.0.113.10` and one
to the control address `203.0.113.11`. Both must answer. Then report an attack on the
first:

```bash
event ban 203.0.113.10
```

Look for a `mitigation_id` in the answer (shortened here):

```text
{"status":"accepted","mitigation_id":"2c7917f1-...","rules":[{"outcome":"created", ...}]}
```

`accepted` means prefixd created a mitigation. Check the pings to verify the
router is filtering traffic. `awaiting_corroboration` means prefixd recorded
the event without creating or extending a rule. Read `reason` to see which
threshold the group missed.

In our tests the ping stopped within 6 seconds. The control address must keep
answering. The rule ends by itself after 5 minutes.

## 6. Look in all three places

**prefixd** decided to block:

```bash
pctl mitigations list --status active
```

**The speaker** holds the rule:

```bash
speaker flowspec
```

```text
match [dest=203.0.113.10/32, proto==1] action [drop] from 0.0.0.0 (ipv4_flowspec)
```

**The router** has the rule and counts packets. Only this proves anything:

```junos
show route table inetflow.0
show firewall filter __flowspec_default_inet__
```

```text
203.0.113.10,*,proto=1/term:2
                   *[BGP/170] 00:00:11, localpref 100, from 198.51.100.10

Name                                    Bytes    Packets
203.0.113.10,*,proto=1                    504          6
```

For IPv6, use `inet6flow.0` and `__flowspec_default_inet6__`.

### Check UDP discard with prefixd-router-check

This optional check is for **vJunos-router 25.4R1.12**, not a physical MX
or the ping example above. That release is [affected by the October 2026
flaws](#junos-flowspec-flaws-october-2026), so use the check only in an
isolated lab. It reads both global FlowSpec families on one
direct external BGP session over IPv4. It checks whether Junos reports the
rule in `dfwd` and the dynamic filter, not whether packets reached a receiver.
It cannot distinguish two installations of the same rule.

Build `cargo build --locked --bin prefixdctl --bin prefixd-router-check` on a machine with
OpenSSH at `/usr/bin/ssh`. Enable NETCONF over SSH on port 830 and assign
this class to a dedicated key-only account:

```text
set system services netconf ssh
set system login class rp-observe permissions view
set system login class rp-observe allow-commands "^show firewall$"
set system login class rp-observe deny-commands "^(request|show configuration|clear|configure|start shell|restart)( .*)?$"
set system login class rp-observe deny-configuration ".*"
set system login user observer class rp-observe
```

**This account can read every firewall filter**, including unrelated ones.
Skip the check if you cannot grant that access. Verify the effective rights
before use. The reader checks the reported permissions and command grants.
It never tries a write. Create a dedicated key with
`ssh-keygen -t ed25519 -N '' -f observer` and install `observer.pub` on the router.
The private key must belong to the user that runs the check and have mode 0600, as
`ssh-keygen` creates it. A key that others can open is refused. Pin the verified
router host key under `[192.0.2.1]:830` in a dedicated known-hosts file.
Use absolute paths without spaces or SSH substitutions. No agent or password
prompt is available.

Save `router.json` with the management address, the speaker (`peer`) and
the router's BGP address (`local`):

```json
{
  "profile": "vjunos-router-25.4R1.12",
  "router": "192.0.2.1",
  "user": "observer",
  "key": "/etc/prefixd/observer",
  "known_hosts": "/etc/prefixd/router_hosts",
  "peer": "198.51.100.10",
  "local": "198.51.100.9"
}
```

For live rules, point `prefixdctl` at the enforced controller for this
router's POP. Verify the direct peer pair yourself: the list cannot tell
which router should receive each rule. Use a Viewer session or an Operator
token. Give the credential only to the left side of the pipe:

```bash
set -o pipefail
target/debug/prefixdctl --token-file "$HOME/.prefixd-ops-cli.token" mitigations list --router-check |
  target/debug/prefixd-router-check --config router.json --rules - --json
```

Check the POP and list time on stderr. Each result includes a mitigation
ID. These are [live intents](../reference/cli.md#prefixd-router-check),
not confirmed exports. A withdrawal or replacement can race the read.
List again before acting. A rule that expires during the check gets
`unknown` with reason `expired` without discarding the other results.
An empty list says nothing about router health or withdrawal success.

For a manual check instead, save `rules.json` with 1 to 512 rules.
Each input must fit in 1 MiB.

```json
[
  {"dst_prefix":"203.0.113.31/32","protocol":17,"dst_ports":[9001],"action_type":"discard"},
  {"dst_prefix":"2001:db8:113::31/128","protocol":17,"dst_ports":[9001],"action_type":"discard"}
]
```

These four fields are the smallest projection of `prefixdctl --format json
mitigations get <id>` for this profile. Use the host prefix, adding `/32`
or `/128` to `victim_ip` if `dst_prefix` is absent. First verify that the
rule is global and has no other predicates or actions. Never strip a source
match, VPN scope or other restriction to fit the example. Extra fields make
a rule unsupported.

```sh
target/debug/prefixd-router-check --config router.json --rules rules.json
target/debug/prefixd-router-check --config router.json --rules rules.json --json
```

Rows follow input order, starting at 1. `installed` requires two matching
observations. `pending` means Junos queued programming. `refused` means
import policy rejected the path. `missing` means a complete stable read
lacked the rule. A missing filter alone cannot prove that. `unknown` means
the reader could not verify coverage, including a down peer, incomplete
reply, changed session or another build. The reader checks both negotiated
families and expects only this peer's qualified paths in each checked table.
Other host rules can share a table, including the shipped 1, 5 and 10 Mbit/s
police rules and the shipped ICMP discard. A different UDP destination
port does not overlap. A portless UDP rule on the same host does.
See [mixed tables and skip counts](../reference/cli.md#prefixd-router-check).
It allows 10 seconds to connect and 20 seconds to read, with at most 4 MiB
and 4,096 inventory rows per reply.

Exit 0 means all installed. Exit 1 means missing or refused. Exit 2 takes
precedence over 1 for unknown, pending or unsupported. Exit 3 means a usage,
input or connection error, including no live rules or a stale list.
The check makes no changes to prefixd or the router.

### Show the router reports on the rule page

A second container can read each router every 30 to 120 seconds. The rule page then
has a line **Reported by routers**, with the time of the read. It is optional, needs
rustbgpd and changes nothing about how rules are added or removed. If the router
does not answer, the line says "Unknown" and everything else goes on.

It uses the account and class from above, with a key of its own. Only this container
gets that key. It is not in the network of PostgreSQL and the controller, and the
controller can only read its reports. It can still reach ports that the host publishes,
such as the dashboard, but has no login for them.

In the prefixd folder, create the key and print its public half:

```bash
mkdir -p .prefixd/routers
ssh-keygen -q -t ed25519 -N '' -C prefixd -f .prefixd/routers/key
cat .prefixd/routers/key.pub
```

Allow it on the router, with the printed line between the quotes:

```text
set system login user observer authentication ssh-ed25519 "ssh-ed25519 AAAA... prefixd"
```

Read the host key of the router and print its fingerprints:

```bash
ssh-keyscan -p 830 192.0.2.1 > .prefixd/routers/known_hosts
ssh-keygen -lf .prefixd/routers/known_hosts
```

**Compare them with the router itself** in a session that you already trust, such as
its console. For example, as a user with shell access:

```junos
start shell command "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
```

Create one settings file per router. The file name names the router on the page:

```bash
cat > .prefixd/routers/edge-1.json <<'JSON'
{
  "router": "192.0.2.1",
  "user": "observer",
  "key": "/etc/prefixd-router/key",
  "known_hosts": "/etc/prefixd-router/known_hosts",
  "peer": "198.51.100.10",
  "local": "198.51.100.9"
}
JSON
chmod 755 .prefixd/routers
chmod 644 .prefixd/routers/edge-1.json .prefixd/routers/known_hosts
sudo chown 998:999 .prefixd/routers/key
sudo chmod 600 .prefixd/routers/key
```

`peer` is the speaker and `local` the router in their BGP session. `peer` must be the
speaker that prefixd uses. With another speaker of the same router, the page would talk
about the rules of that one. User 998 in the container runs the reader, and the key must
be readable for that user only.

Add the file to the end of `COMPOSE_FILE` in `.env` and start the container. This
restarts the controller once; active rules stay:

```bash
grep -q '^COMPOSE_FILE=' .env || echo 'COMPOSE_FILE=docker-compose.yml' >> .env
sed -i 's/^COMPOSE_FILE=.*/&:docker-compose.router-check.yml/' .env
docker compose up -d
docker compose logs router-check
```

No output from the last command is good: the reader logs failures only. What the page
says:

| Text | Meaning |
| --- | --- |
| edge-1 reports a matching rule, or a matching limit | The route, its programming text and the filter entry agree. It does not prove that traffic is dropped, and more than the limit can pass in total. Only a [test with a receiver](router-test-junos.md) proves the effect |
| edge-1 is still adding it | The router has the route and has not finished with the filter |
| edge-1 refused it: import policy | The address is missing in the router's policy. See [When it does not work](#when-it-does-not-work) |
| Not seen in the latest read | One complete read did not have it. Look again after the next read, then check the [router limit](#check-the-router-limit) |
| Unknown | The reason is behind it. It never means that the rule is missing |
| Not checked | No report for this router, or a kind of rule that is not compared yet |
| Read earlier; unknown now | The exports were read before a BGP session changed or the speaker or the page stopped answering. Wait for the next read |

Compared are rules for one address with no protocol, with UDP or TCP and at most one
port, which drop or limit to 1, 5 or 10 Mbit/s, and ICMP drops. That leaves out rules
with several ports, sources, fragments, lengths or TCP flags.

To remove it, take the file out of `COMPOSE_FILE` again and run
`docker compose up -d --remove-orphans`.

Without Compose, run `prefixd-router-check --watch` yourself. See
[fields, codes and waits](../reference/cli.md#repeated-reads-with---watch).

One external BGP session per router over IPv4 is covered, in the main routing
instance. Junos Evolved leaves the filter empty, so its accepted rules stay "Unknown". See
the [lab run](../reference/qualification/junos-router-reports-2026-12-27.md).

If the router logs commands, each read adds 11 lines, up to 30,000 a day. This
leaves out the lines that name the account. Four of the 11 do not name it and
stay:

```text
set system syslog file interactive-commands match "!(.*User 'observer'.*)"
```

## 7. Unblock it

```bash
event unban 203.0.113.10
```

The answer says `"status":"withdrawn"`, and the ping returns within seconds. That is the
whole loop.

## Going to production

1. **Dry run first.** prefixd then decides but sends nothing. Withdraw every active rule,
   then follow [dry-run rollout](../cookbook/dry-run-rollout.md). To check,
   `pctl status` must say `Mode: dry-run`. Never switch to dry run while rules are active.
2. **Keep the two address lists equal.** A block in `inventory.yaml` that is missing from
   the router's policy gets no protection, and prefixd does not notice.
3. **Keep the router's limit above prefixd's quota.** The router allows 250 rules and
   prefixd 200 (`quotas.max_active_per_pop`). Above its limit, the router drops new
   rules. Send the router's `BGP_DROP_PREFIX_LIMIT_EXCEEDED` message to your alerting.
4. **Review the actions** in [playbooks](../reference/configuration.md#step-selection).
   The shipped `udp_flood` action limits traffic to 5 Mbit/s; it does not drop it all.
5. **Protect your own addresses.** Add router and management addresses to the
   [safelist](../reference/configuration.md#safelist).
6. **Use HTTPS** if anything outside this host talks to prefixd. See
   [TLS](deployment.md#tls-configuration).
7. **Connect your detector**: [FastNetMon](detectors/fastnetmon.md) or a
   [generic webhook](detectors/generic-webhook.md).

## When it does not work

| What you see | Cause and fix |
| --- | --- |
| Session never `Established` | Wrong AS on one side; or speaker not in the router's subnet |
| Speaker stays at `OpenSent`, router says `Active` | [The router is next to a Docker host](troubleshooting.md#ebgp-router-next-to-a-docker-host). Add `docker-compose.router.yml` to `COMPOSE_FILE`, then run `docker compose up -d --no-build` |
| Session stays `Idle` after router changes | The speaker waits longer after each refused connection. rustbgpd 0.88.0 can wait up to 5 minutes. Since 0.90.0 it waits at most 1 minute when the router rejects or shuts down the session, and does not add to the wait after a router reset or configuration change. `speaker neighbor 198.51.100.9 reset` ends it |
| `awaiting_corroboration` with `"mitigation_id":null` | The signal group is below its thresholds; read `reason`. With the shipped settings, the first event for this attack has no `confidence`, or one below 0.5 |
| `accepted_no_mitigation` | The address is not in `inventory.yaml` |
| `accepted_no_playbook` | No playbook handles this attack type. A name prefixd does not know gets a `422` that lists the valid ones |
| `no allowed ports for service` | The inventory limits that address to certain ports |
| `too many ports` | A manual request exceeded `guardrails.max_ports` (default 5). An oversized static source-port list fails playbook load, reload or edit. Detector [destination ports split across rules](../reference/api.md#destination-ports-and-splitting). |
| In prefixd, not in `inetflow.0` | Look for hidden routes with `show route table inetflow.0 hidden extensive`, then for `Prefix-limit dropped routes` in `show bgp neighbor 198.51.100.10` |
| Hidden: `Rejected by import policy` | The block is missing from the router's policy |
| Hidden: `Flow-route fails validation` | The `no-validate` line is missing for that family |
| On the router, but its counter stays 0 | The traffic does not match, or enters through the excluded interface |
| Control address is blocked too | Not this rule. Check the route to that address |
| A rule ends late | Verified on vJunos with prefixd 0.30.0: up to one reconciliation interval late; newer versions normally remove a rule within about two seconds while the controller is active (not measured on Junos) |

After a rule was dropped at the limit, it does not come back by itself. See
[what happens at the limit](../reference/vendors.md#what-happens-at-the-limit). For
everything else, see [troubleshooting](troubleshooting.md).

## Optional: blackholes

A blackhole drops **all** traffic to one address, good and bad. Use it when the attack
fills your links and one address must be given up. Only an Admin can create one by hand,
and it needs rustbgpd.

You already have the four `families`, `local_ipv6_nexthop` and the router side. Two
things are left.

1. Add this to `configs/prefixd.yaml`. The router replaces these next hops with its own
   discard, so they need no route:

   ```yaml
   blackhole:
     enabled: true
     next_hop_ipv4: 192.0.2.66
     next_hop_ipv6: "2001:db8::66"
   ```

   ```bash
   docker compose up -d --no-build --force-recreate --no-deps prefixd-rustbgpd
   ```

   The restart can take a minute.

2. Once `docker compose ps` says `healthy` for `prefixd` again, create an Admin token
   that ends after an hour:

   ```bash
   (set -C; umask 077; docker compose exec -T prefixd-rustbgpd prefixdctl tokens create \
     --name blackhole-test --scope admin --expires-in 1h > .prefixd/admin.token)
   ```

   If the command fails, `.prefixd/admin.token` may exist from an earlier step.
   Delete it only if it is empty or its token has expired, then run the command
   again with a new `--name`: names are never reused.

Blackhole the test address. You must type it twice:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/admin.token)" |
  curl -sS -K - http://localhost/v1/mitigations -H 'Content-Type: application/json' \
    -d '{"reason":"blackhole test","victim_ip":"203.0.113.10","confirm_victim_ip":"203.0.113.10",
         "action":"blackhole","ttl_seconds":600}'
```

On the router, the route must say `Discard`:

```junos
show route 203.0.113.10/32 exact
```

Blackholes do not appear in the FlowSpec tables or counters. Remove it with its ID from
`pctl mitigations list --status active`:

```bash
pctl mitigations withdraw <id> --reason "test done"
```

**If prefixd stops, a blackhole stays on the router**, unless you turn on
[leased blackholes](../reference/configuration.md#leased-blackholes).

For the router-side policy that translates internal provider markers into
upstream blackhole communities, see the
[guarded Junos upstream-blackhole recipe](../reference/vendors.md#juniper-junos--guarded-upstream-blackhole-recipe)
and its [dated lab receipt](../reference/qualification/upstream-blackhole-junos-2026-12-25.md).
That recipe covers the router side only; see
[blackhole at transit providers](transit-blackhole.md) for the whole setup.

## Take it out again

Keep this order. Do not start by stopping prefixd. For pausing automation, bulk
withdrawal, emergency recovery or removing provider blackholes and scrubber
diversions, see [The way back](way-back.md).

1. Stop your detector from sending events.
2. Withdraw every active rule:

   ```bash
   pctl mitigations list --status active,escalated,withdrawing --all
   pctl mitigations withdraw <id> --reason "taking FlowSpec out"
   ```

3. Check that nothing is left: the list in step 2 says `No mitigations found.`, which
   covers blackholes too, `speaker flowspec` says `No FlowSpec routes`, and `inetflow.0`
   and `inet6flow.0` are empty on the router. If you enabled optional blackholes above,
   also confirm `speaker rib received 0.0.0.0 -a ipv4_unicast` (and `ipv6_unicast`) and
   `show route 203.0.113.10/32 exact` on the router hold no prefixd discard route.
4. Remove the router configuration. Use your own interface name. The two
   `routing-options` lines delete **all** flow settings, so if you had others, delete only
   `term-order` and `interface-group`:

   ```junos
   delete protocols bgp group PREFIXD
   delete policy-options policy-statement PREFIXD-IN
   delete policy-options policy-statement PREFIXD-OUT
   delete policy-options community PREFIXD-BLACKHOLE
   delete policy-options community PREFIXD-NO-EXPORT
   delete routing-options flow
   delete routing-options rib inet6.0 flow
   delete interfaces ge-0/0/2 unit 0 family inet filter group
   delete interfaces ge-0/0/2 unit 0 family inet6 filter group
   commit check
   commit
   ```

5. Outside configuration mode, this must print nothing of prefixd's. An empty
   `rib inet6.0;` can stay under `routing-options`; it is harmless:

   ```junos
   show configuration | display set | match "PREFIXD|flow|filter group"
   ```

6. Stop the stack with `docker compose down`. To delete its data too, add `-v` and delete
   `.prefixd/`, which holds the token files, and `.env`.

If only prefixd stops, rustbgpd removes the FlowSpec rules about a minute after prefixd
has stopped; stopping can take another 30 seconds. Rules with time left come back when
prefixd starts again. **With the other supported speaker, GoBGP, they stay on the router with no
time limit.**
