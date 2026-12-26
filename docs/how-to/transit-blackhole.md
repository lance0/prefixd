# Block an address at your transit providers

When an attack fills your transit link, a filter behind that link is too late. A
blackhole at your transit provider stops the traffic before the link. The price: the
address is offline for everyone who reaches it through that provider, its real users
included. Use it when one address down is better than everything down.

prefixd sends the route to your own edge router. The edge router passes it to the
providers you chose. prefixd sees the first step only:

```text
prefixd -> speaker -> your edge router -> transit provider
|--- prefixd can check this ---|-- you must check this --|
```

With a VPN default scope, check the router's import policy before confirming.
This blackhole goes into the global routing table and may not stop traffic in a VRF unless the router imports the route into that VRF.

Only an Admin can create or change such a blackhole, by hand, for at most one hour.
Detectors never do.

## Set it up

1. **Ask each provider** for its blackhole communities, the smallest prefix it accepts
   (you need `/32` and `/128`), the origin AS it expects and the prefix limit of your
   session. The limit must be higher than your normal routes plus
   [`blackhole.max_active_per_pop`](../reference/configuration.md#blackhole);
   otherwise a blackhole can take the whole session down.
2. **Prepare the edge router** with the recipe for
   [Junos](../reference/vendors.md#juniper-junos--guarded-upstream-blackhole-recipe) or
   [FRR](../reference/vendors.md#frr--guarded-upstream-blackhole-recipe). Keep the
   order of the steps. There is no recipe for other routers yet.
3. **Decide about Graceful Restart** on the session between the speaker and the edge
   router. [Both choices have a price](#graceful-restart-on-or-off). Turn long-lived
   Graceful Restart (LLGR) off on this session: with it, a route can stay far longer.
4. **Add the provider to prefixd** in
   [`blackhole.upstreams`](../reference/configuration.md#transit-providers), without a
   `tested_ipv4` or `tested_ipv6` date. Check the file with `prefixd --check`, then
   restart prefixd.

## Practice test

Do this before you need it, once for each provider and address family.

1. Take an address of yours that nobody uses, inside inventory and inside the
   provider's `prefixes`. Give a test host this address.
2. Start a ping to it from a network that reaches you **through this provider**. A
   looking glass or a traceroute shows the path.
3. Create a short blackhole. `confirm_untested_providers` is needed because there is no
   test date yet. `$PREFIXD_TOKEN` is an Admin token; this way it does not show in the
   process list:

   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
   curl -sS -K - "$PREFIXD_API/v1/mitigations" -H "Content-Type: application/json" \
     -d '{"action": "blackhole", "victim_ip": "203.0.113.10",
          "confirm_victim_ip": "203.0.113.10", "ttl_seconds": 600,
          "reason": "practice test transit-a", "upstreams": ["transit-a"],
          "confirm_untested_providers": ["transit-a"]}'
   ```

4. Wait for the next check of prefixd (30 seconds by default) and read the lines:

   ```bash
   prefixdctl mitigations get <id>
   ```

   ```text
   Providers:      transit-a: sent to edge router. Drop not confirmed.
                   transit-b: not selected. The attack can still fill this link.
                   This address can be offline for its users too. Less traffic in your detector does not prove that the attack has ended.
   ```

5. On the edge router, check that the route goes to this provider with the right
   communities, and to no other peer. The recipe has the commands.
6. The ping must stop. That is not enough: it also stops when only your edge router
   drops the traffic, and then the link stays full. Check that packets for the address no
   longer arrive on the transit interface, and ask the provider whether it has the route.
7. Withdraw the blackhole. The ping must come back and the route must be gone from the
   edge router:

   ```bash
   prefixdctl mitigations withdraw <id> --reason "practice test done"
   ```

8. Write today's date into `tested_ipv4` or `tested_ipv6`. Check the file with
   `prefixd --check` and restart prefixd: it reads the date only at its start. Repeat the
   test after a change at the provider or on the edge router.

## During an attack

You can do all of this [in the dashboard](#in-the-dashboard) or with the API and
`prefixdctl`:

1. Find the links that are full. Choose the providers behind them.
2. Create the blackhole. Put the real address into both address fields, and use the
   shortest time that helps:

   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
   curl -sS -K - "$PREFIXD_API/v1/mitigations" -H "Content-Type: application/json" \
     -d '{"action": "blackhole", "victim_ip": "203.0.113.10",
          "confirm_victim_ip": "203.0.113.10", "ttl_seconds": 1800,
          "reason": "transit-a is full", "upstreams": ["transit-a"]}'
   ```

   This is for providers with a test date for the address family. Leave
   `confirm_untested_providers` out for them, or the answer is `400`. Without a date, name
   exactly these providers there, as in the practice test.
3. Read the lines after about 30 seconds. Then look at the link itself: only less
   traffic there shows that it works.
4. To end it early, withdraw it. An Operator or Admin can do this. When a detector says
   that the attack is over, the blackhole stays:

   ```bash
   prefixdctl mitigations withdraw <id> --reason "attack is over"
   ```

5. Before the end prefixd sends the alert
   [`attack.ending`](alerting.md#blackholes-at-transit-providers). If the attack goes
   on, [add a provider or set a later end](#change-a-running-blackhole) on the running
   rule; otherwise create a new blackhole after the old one ended.

> This address can be offline for its users too. Less traffic in your detector does not
> prove that the attack has ended: the traffic can be gone before your detector sees it.

### In the dashboard

An Admin opens **Rules → Add by hand → Blackhole an address**.

1. Type the address, tick the providers, and choose when it ends. Nothing is chosen in
   advance. With no provider ticked, only your own routers get the route.
2. The next step says what is lost and until when. Type the address again. A provider
   without a test for this address family has a red warning and needs its own tick.
3. The page of the rule has the line of each provider, with the
   [same words as below](#what-each-line-means). The lists show the worst line in short.

**Change** on the page of the rule adds providers or sets a new end. If somebody else
changed the rule in the meantime, it shows the new state, keeps what you typed and asks
again. If your role, the configuration or the end of the rule no longer allows the change,
it says why. If the controller did not confirm that it saved, the dashboard says so and
has no button to send again: look at the rules for the address and at **Changes** first.

As long as such a blackhole runs, the Overview, the Live view and the wall say that the
address has a blackhole at transit providers and that the attack can still go on. The attack
itself can leave the list: your detector may not see it any more.

## Change a running blackhole

In the dashboard, use [**Change**](#in-the-dashboard) on the page of the rule.

A live rule can be changed without a withdrawal: add one or more providers, set a later
end, or both. The rule keeps its ID, key, owner, next hop and standard communities. The
speaker replaces the route in place.

Read the rule for its current `updated_at`, then send the change:

```bash
UPDATED_AT=$(prefixdctl -f json mitigations get "$ID" | jq -er .updated_at)
prefixdctl mitigations upstreams "$ID" \
  --upstream transit-b --ttl-seconds 900 \
  --expected-updated-at "$UPDATED_AT" \
  --reason "Transit link full"
```

- **Only additions.** `--upstream` adds a provider and never replaces the set. A
  provider already on the rule is a no-op. To remove one provider, withdraw the whole
  rule; all its markers go away.
- **New end.** `--ttl-seconds` sets the remaining time from now, not added time, at
  most `min(blackhole.max_ttl_seconds, 3600)` (one hour by default). On a rule that
  already has providers, the new end cannot be earlier than the current one (`422`).
  Adding a provider alone leaves the end as it is. On a local rule, adding the first
  provider requires `--ttl-seconds` and can replace the end with an earlier one.
  `guardrails.max_lifetime_seconds` and the attack age do not limit this change.
- **Exact version.** `--expected-updated-at` must be the `updated_at` from the detail
  response, copied exactly. A stale value returns `409`. After a lost reply or `503`,
  read the rule again before retrying; do not reuse the old value.
- **Untested provider.** Adding a provider without a test date for the victim's address
  family needs `--confirm-untested-provider NAME` for each new name. Only names being
  added are confirmed. The API answer lists missing names in `details.providers`.
- **Checks.** The safelist, inventory ownership and every selected provider's
  `prefixes` are checked again for the whole rule. A safelist entry, lost ownership,
  prefix or inventory loss refuses the change with `422`. A provider already on the
  rule that left the configuration or changed its marker returns `409`; withdraw the
  whole rule. A down edge-router session does not refuse the change. The change uses
  no blackhole quota or creation-rate slot, and pausing automation does not stop it.
- **Waiting unban.** A real change clears a waiting detector unban deferral and writes
  `unban_deferral_cleared` to the audit log.
- **Answers.** `200` means the change was saved and the speaker accepted the route, or
  nothing changed. `202` with `announcement_outcome: "unconfirmed"` means the change
  was saved but the speaker add is not confirmed; prefixd retries automatically
  while the rule is live. Check `status` and `expires_at`: a withdrawn or expired
  rule will not be added again. Neither answer proves delivery.
- **Alert.** Ten minutes before the rule ends, `attack.ending` warns once for each
  unchanged end. A new end gets its own warning; adding only a provider does not
  repeat it.

After a real change the provider lines show `unknown` until the next check reads the
new route; the text says it is not checked yet. An added provider gets its line in the
change answer as `unknown` and gets its state after that check.

## What each line means

| Line | It means | It does not mean |
| --- | --- | --- |
| `sent to edge router. Drop not confirmed.` | At the last check the speaker had exactly this route and had sent it to every edge router of the provider | That the router installed it or passed it on, or that the provider took it or drops anything |
| `waiting for session` | At least one edge router of this provider has no session. It gets the route when the session is back | That nothing was sent: another edge router of this provider can have the route |
| `unknown` | prefixd does not know. The text after it says why | That it failed |
| `not selected` | You left this provider out | |

**A dead router can look connected.** If a router loses power or the path to it breaks,
its session stays up until the BGP hold timer ends. Until then `sent to edge router`
can be wrong. You set the timer with `hold_time` of the neighbor in
[`rustbgpd.toml`](../../configs/rustbgpd.toml) (30 seconds in the shipped file); the
lower value of both sides counts. The same is true for a withdrawal: see
[after it ended](#after-it-ended).

| Text after `unknown` | What to do |
| --- | --- |
| Not checked yet | Nothing. Normal after you create or change a rule; read again after the next check |
| This controller is in standby and does not check rules | Ask the active controller |
| The last check failed | See the controller log: the speaker or the database could not be read, or the check ran out of time |
| The speaker did not have the route | Read again after the next check: prefixd adds the route again. If it stays, see the controller log. In dry-run mode prefixd does not add it |
| The speaker had a different route | Find out what else writes routes to this speaker |
| Edge router … is connected, but the speaker did not send it the route | See the `Export:` lines of `prefixdctl mitigations get` for the reason, often the export policy or a missing address family |
| Edge router … is not a peer of the speaker | Correct `edge_routers` in `blackhole.upstreams` |
| The speaker has more than one peer with the address … | Check the edge router by hand. Give its session to the speaker an address that no other peer has |
| Provider … is no longer in the configuration, or its marker changed | Check the edge router by hand. Put the provider back, or withdraw the rule |

Two more texts can follow the line of a selected provider: the address is no longer in
the inventory, or no longer in the provider's prefixes. The blackhole stays until its
end. Withdraw it if the address is not yours any more.

Health reports `upstream_blackhole_not_sent` while a selected provider of any live rule
is not at `sent to edge router`. A rule that no check has seen yet does not count.

## After it ended

The rule shows a warning if an edge router was not connected when prefixd withdrew the
route:

```text
withdrawn here. 198.51.100.9 was not connected and may still send this route to transit-a. Check the router.
```

The router normally drops the route together with the session. With Graceful Restart it
keeps it for a while. Look on the router; if the route is still there and you cannot
wait, [remove it by hand](#remove-the-route-by-hand). `prefixd could not check the edge
routers` means the same check, for every edge router of this provider. You also see it if
the rule ended while prefixd ran in dry-run mode: then prefixd withdrew nothing, and the
speaker can still have the route too. The warning stays on the rule as a record; it does
not go away when you have checked.

**No warning is no proof that the route is gone.** If the connection broke without a
sign, the session still looks connected for up to one hold time. prefixd then saves no
warning, although the router and the providers still have the route. "Withdrawn" and
"expired" say what prefixd did, not that the address works again. Test the address
itself.

## How long a blackhole can stay

| What happens | How long the route stays | Measured in a lab |
| --- | --- | --- |
| Normal end or withdrawal | Seconds. A failed delete is repeated until it works | |
| prefixd stops for good | At most one lease (`blackhole.lease_seconds`, 60 seconds by default) plus the time rustbgpd needs to work | 58 to 59 s at the speaker, the edge router and both providers |
| The session between speaker and edge router is closed properly | Gone at once | 0.2 to 0.3 s at the providers |
| That session breaks without a sign, Graceful Restart off | Up to one hold time | 14 to 15 s |
| That session breaks without a sign, Graceful Restart on | Up to the hold time plus the restart time | 135 s at the edge router and **both** providers |
| The session between edge router and provider breaks without a sign | At this provider up to the hold time of that session, longer if Graceful Restart is on there. The others lose it as usual | 30 s, the other provider at once |
| The database is down, prefixd runs | Until the latest end of **any** leased rule of this controller, plus one margin and one lease. A blackhole of one hour that ends last stays about 62 minutes with the default settings. A leased FlowSpec rule that ends later keeps it longer. See the [formula](failover-and-backup.md#how-long-can-a-rule-remain) | |

The three rows about a session that breaks without a sign start with a withdrawal right
after the break. The numbers are from two runs per setting with rustbgpd 0.90.1, an FRR
10.7.1 edge router, two FRR routers as providers, a hold time of 30 seconds, a restart time
of 120 seconds and a lease of 60 seconds. The hold timer of the edge router was already
about half over when the session broke, so it is 15 and 135 seconds here. It can be the
full 30 and 150 ([receipt](../reference/qualification/upstream-blackhole-controller-frr-2026-12-25.md)).
Real providers and other routers were not tested.

### Graceful Restart on or off

rustbgpd turns Graceful Restart on for a neighbor unless you set
`graceful_restart = false`, as the shipped example file does. Its restart time is `gr_restart_time`, 120 seconds by default.

| | Graceful Restart on | Off, or a short `gr_restart_time` |
| --- | --- | --- |
| The connection to the edge router breaks | An address that you unblock stays blocked for up to the hold time plus the restart time if the session does not come back: for example 30 + 120 = 150 seconds. If it comes back without End-of-RIB, the stale-path timer of the router counts | It stays blocked for up to the hold time, plus the short restart time if there is one |
| rustbgpd restarts | The edge router can keep the routes meanwhile, but not always. Before a planned stop you need `rbgp prepare-restart` or notification Graceful Restart. FRR 10.7.1 drops FlowSpec rules in any case and keeps a blackhole only until End-of-RIB; prefixd then adds it again. See [restarts](upgrading.md#move-rustbgpd-to-0903) | The edge router drops **all** blackholes and FlowSpec rules of this session until rustbgpd is back and prefixd has added them again. The attack comes through in that time |

Choose what hurts more: an address that stays offline for two minutes longer, or less
protection while rustbgpd restarts. With Graceful Restart on, removing the route by hand
is the faster way out.

## Remove the route by hand

Use this if prefixd cannot withdraw the route, or if the edge router still has it after a
withdrawal, and you need the address back. A proper close of the session removed the
route from both providers within 0.3 seconds in the
[FRR lab](../reference/qualification/upstream-blackhole-controller-frr-2026-12-25.md).
The commands below for a route that is already stale, and those for Junos, were not
tested.

The addresses, AS and group names are the examples of the recipes. **Use your own:** the
neighbor must be the speaker, not a provider.

1. **If prefixd still answers, withdraw the rule first.** Otherwise the route comes back
   with the session.
2. **On the edge router, shut the BGP session to the speaker down.** This removes
   **every** route from prefixd on this router: all blackholes and all FlowSpec rules.

   Junos, with the group `PREFIXD` for the speaker:

   ```junos
   configure
   deactivate protocols bgp group PREFIXD
   commit and-quit
   ```

   FRR, in `vtysh`, with edge AS 64501 and the speaker at 198.51.100.1:

   ```text
   configure terminal
   router bgp 64501
    neighbor 198.51.100.1 shutdown
   end
   ```

   This should also remove routes that the router kept as stale.

3. Check that the edge router no longer has the route, and no longer announces it to the
   provider. The recipe has the commands. If a Junos router still keeps it as stale, run
   `clear bgp neighbor 198.51.100.1 stale-routes` with the address of your speaker.
4. Check with the provider that the route is gone.
5. Turn the session on again only after prefixd works and the rule is withdrawn or
   expired. Use the same steps with `activate protocols bgp group PREFIXD` on Junos or
   `no neighbor 198.51.100.1 shutdown` on FRR.

To stop one provider only and keep everything else, take back the step of the recipe
that permits its marker. The guard then refuses the route toward that provider. The edge
router itself still drops the traffic.
