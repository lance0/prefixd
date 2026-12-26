# The way back

Pick the line that matches what is wrong now.

| What is wrong | Do this |
| --- | --- |
| One rule blocks good traffic | [1. Undo one rule](#1-undo-one-rule-and-keep-it-from-coming-back) |
| Detectors keep adding bad rules | [2. Pause automation](#2-stop-all-automatic-rules) |
| Every prefixd rule must go | [3. Withdraw everything](#3-withdraw-everything) |
| prefixd, PostgreSQL or the dashboard does not answer | [4. Recover without prefixd](#4-prefixd-its-database-or-the-dashboard-does-not-answer) |
| Need proof the router has no rule left | [5. Check the router](#5-check-that-the-router-is-clean) |
| Removing prefixd for good | [6. Remove prefixd](#6-remove-prefixd) |

CLI examples assume `PREFIXD_API` and `PREFIXD_TOKEN_FILE` are set.
With Compose, run `docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl ... < .prefixd/cli.token` (`prefixd-gobgp` for GoBGP).

The quickstart's `cli.token` is an Operator token. Steps marked **Admin** need an Admin token. Make one while everything works, and use it as `.prefixd/admin.token`:

```bash
(set -C; umask 077; docker compose exec -T prefixd-rustbgpd prefixdctl tokens create --name way-back --scope admin > .prefixd/admin.token)
```

## 1. Undo one rule and keep it from coming back

**FlowSpec, local blackhole or provider blackhole** (**Operator** or **Admin**):
- Dashboard: open the rule from **Rules**, click **Withdraw**, enter a reason and click **Withdraw rule**.
- Withdrawing a provider blackhole removes all of its providers.
- CLI:
  ```bash
  prefixdctl mitigations list --status active,escalated --all
  prefixdctl mitigations withdraw <id> --reason "false positive"
  ```

**Scrubber diversion** (**Admin**):
- Dashboard: open **Settings → Scrubbers**, click **Withdraw**, enter a reason and confirm.
- CLI (Admin token or `--session-cookie`):
  ```bash
  prefixdctl diversions list
  prefixdctl diversions withdraw <id> --reason "false positive"
  ```

**Keep it from coming back** (**Admin**): a new detector report can add a withdrawn rule again.
- Dashboard: open **Settings → Protected addresses**, click **Protect an address** and save the address.
- CLI (Admin token or `--session-cookie`):
  ```bash
  prefixdctl safelist add 203.0.113.10/32 --reason "hold off while investigating"
  ```
- Safelisting blocks new FlowSpec rules, blackholes, provider blackholes and diversions for that destination.
- It does not block a [source-only rule](vpn-flowspec.md) in a VRF. Such a rule matches on where traffic comes from, so it can still drop traffic to a protected address.
- It withdraws overlapping blackholes and subnet FlowSpec rules at once, and starts to withdraw overlapping diversions within 5 seconds. A diversion is gone only when `prefixdctl diversions list` no longer shows it as `withdrawing`; that takes at least 30 seconds, or 2 minutes after a controller restart.
- It does not withdraw an existing `/32` or `/128` FlowSpec rule; withdraw that rule too.
- Remove the entry later with `prefixdctl safelist remove 203.0.113.10/32`.

## 2. Stop all automatic rules

Role: **Admin**.
- Dashboard: open **Settings → System**, click **Pause automation**, enter a reason and confirm.
- CLI (Admin token or `--session-cookie`):
  ```bash
  prefixdctl automation pause --reason "bad detector reports"
  ```
- **Stopped:** new automatic FlowSpec rules, detector blackholes and automatic TTL extensions at this POP.
- **Left in place:** active FlowSpec rules, blackholes, provider blackholes and diversions.
- **Still running:** detector unbans, TTL expiry, reconciliation, lease renewal, safelist and manual actions.
- Pause survives restarts and failovers; held events never replay on resume.
- Never switch a live enforced stack to `mode: dry-run` as a pause.
- Check or resume later with `prefixdctl automation status` or `prefixdctl automation resume --reason "detector fixed"` (add `--yes` without a terminal).
- See [Automation Pause](../reference/api.md#automation-pause) and [Automatic Mitigations Are Paused](troubleshooting.md#automatic-mitigations-are-paused).

## 3. Withdraw everything

Pause automation first (step 2) so detectors do not add rules back.

**Several locations:** steps 2 and 3 act on one location (POP) only. Repeat both, and the check at the end, with `PREFIXD_API` or the dashboard of each location.

**FlowSpec, local blackholes and provider blackholes** (**Operator** or **Admin**):
- Dashboard: open **Rules**, select rows (up to 100 at once), click **Withdraw selected** and confirm.
- Repeat for remaining pages.
- CLI (lists targets and asks for confirmation; add `--yes` without a terminal):
  ```bash
  prefixdctl mitigations withdraw --all-active --reason "withdraw all"
  ```

**Scrubber diversions** (**Admin**): withdraw each active row in **Settings → Scrubbers**, or use the CLI:
```bash
prefixdctl diversions list
prefixdctl diversions withdraw <id> --reason "withdraw all"
```

Confirm nothing remains active or pending (**Viewer** or higher):
```bash
prefixdctl mitigations list --status active,escalated,withdrawing --all
prefixdctl diversions list
```

## 4. prefixd, its database or the dashboard does not answer

**Only the dashboard is down:** steps 1 to 3 still work with `prefixdctl`.

**PostgreSQL is down, prefixd runs:** nothing can be changed; prefixd answers `503`.
Diversions end within 30 seconds. prefixd keeps renewing leased rules for
a limited time, so a rule can stay for minutes after its own end
([the exact limit](failover-and-backup.md#how-long-can-a-rule-remain)). Unleased rules stay. If the rules must go now, continue below.

**prefixd is down:** first look at what ends by itself.

| Rule kind | Speaker and setting | When prefixd stops |
| --- | --- | --- |
| FlowSpec | rustbgpd as shipped (`leased_flowspec: true`) | Ends within one lease (60 s default) |
| FlowSpec | GoBGP, or rustbgpd without `leased_flowspec: true` | Stays |
| Local blackhole | rustbgpd with blackholes enabled and `blackhole.leased: false` (the default) | Stays |
| Local blackhole | rustbgpd with `blackhole.leased: true` | Ends within one lease (60 s default) |
| Provider blackhole | rustbgpd | Ends within one lease (60 s default) |
| Scrubber diversion | rustbgpd | Ends within 30 s |

A router can keep a route longer than the speaker does. See
[controller stop and failure behavior](../reference/speaker-backends.md#controller-stop-and-failure-behavior).

### If the rules must go now

1. **Stop prefixd and every standby.** A running controller puts deleted rules back.
   ```bash
   docker compose stop prefixd-rustbgpd   # GoBGP: prefixd-gobgp
   ```
   Leased rules now end by themselves within one lease.
2. **Rules that stay: stop the speaker.** This ends every rule it announces.
   ```bash
   docker compose stop rustbgpd           # GoBGP: gobgp
   ```
   Without Graceful Restart, a router drops the routes when the session closes.
   With it, a router can keep them for the restart time, or longer with
   long-lived Graceful Restart. Keeping routes on Junos was not tested.
3. **Rules still on the router: shut down its session to the speaker.** Use your own
   AS, address and group name. Leave rules from other tools alone.

   FRR (run on FRR 10.7.1; routes were gone in [under 0.5 seconds](../reference/qualification/upstream-blackhole-controller-frr-2026-12-25.md)):
   ```text
   configure terminal
   router bgp 64500
    neighbor 198.51.100.1 shutdown
   end
   ```
   Junos (not run by this project; see [Remove the route by hand](transit-blackhole.md#remove-the-route-by-hand)):
   ```junos
   configure
   deactivate protocols bgp group PREFIXD
   commit and-quit
   ```
4. **Check the router** (step 5).
5. **Before you start again:** rules that are still active in the database are announced
   again. Wait until they have expired, or withdraw them right after the start.

To delete a single leftover rule at the speaker instead, see
[Possible late FlowSpec add](troubleshooting.md#possible-late-flowspec-add).

## 5. Check that the router is clean

Speaker read-back checks local state only; check the router too.
Without Compose, leave out `docker compose exec rustbgpd` or `docker compose exec gobgp`.

- **rustbgpd FlowSpec:** `docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock flowspec -a ipv4_flowspec` (repeat for `ipv6_flowspec` and VPN families).
- **rustbgpd blackholes:** `docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock rib received 0.0.0.0 -a ipv4_unicast` (and `ipv6_unicast`).
- **GoBGP:** `docker compose exec gobgp gobgp global rib -a ipv4-flowspec` (repeat for `ipv6-flowspec`).

**Junos** (run on vJunos-router 25.4R1.12; [FlowSpec](../reference/qualification/junos-end-to-end-2026-12-20.md), [filter evidence](../reference/qualification/junos-router-evidence-2026-12-22.md), [blackhole](../reference/qualification/upstream-blackhole-junos-2026-12-25.md)):
```junos
show route table inetflow.0
show route table inet6flow.0
show firewall filter __flowspec_default_inet__
show firewall filter __flowspec_default_inet6__
show route 203.0.113.10/32 exact
show route forwarding-table destination 203.0.113.10/32
show route advertising-protocol bgp 198.51.100.6 203.0.113.10/32 exact
```
Check the route tables, because empty firewall filters disappear; replace `198.51.100.6` with your provider peer.

**FRR** (run on FRR 10.7.1; [FlowSpec](../reference/qualification/attack-to-review-2026-12-23.md), [redirect](../reference/qualification/redirect-frr-2026-12-23.md), [blackhole](../reference/qualification/upstream-blackhole-frr-2026-12-25.md)):
```text
show bgp ipv4 flowspec
show bgp ipv6 flowspec
show bgp ipv4 unicast 203.0.113.10/32 json
show ip route 203.0.113.10 json
show bgp ipv4 unicast neighbors 198.51.100.6 advertised-routes 203.0.113.10/32 json
```
Repeat the unicast commands for `ipv6` and `show ipv6 route`; replace `198.51.100.6` with your provider peer.

- **Cisco IOS XR** (not run by this project): `show flowspec ipv4 detail` and `show bgp vpnv4 flowspec`.
- For VRF rules on IOS XR (not run by this project): `show flowspec vrf <name> ipv4 detail`.
- **Arista EOS** (not run by this project): `show bgp flow-spec ipv4` and `show flow-spec ipv4`.
- Confirm provider blackholes and diversions are gone at the provider or scrubber, and test traffic ([Is my rule working?](is-my-rule-working.md)).

## 6. Remove prefixd

Keep this order; do not start by stopping prefixd.

1. Pause automation (step 2).
2. Disable detector webhooks and notify scripts, then revoke detector tokens (`prefixdctl tokens revoke <name>`).
3. Withdraw every active rule and diversion (step 3) until nothing stays active or pending.
4. Confirm the speaker and every router are clean (step 5).
5. Back up PostgreSQL if audit logs or incident history must stay ([Back up a recoverable set](failover-and-backup.md#back-up-a-recoverable-set)).
6. Keep the configuration if you may need it: the `prefixd-config` volume holds inventory, playbooks and other settings saved in the dashboard; `configs/` holds the main file and the speaker's.
7. Roll back provider-blackhole router policies in reverse order ([Junos](../reference/vendors.md#juniper-junos--guarded-upstream-blackhole-recipe), [FRR](../reference/vendors.md#frr--guarded-upstream-blackhole-recipe)).
8. Remove the speaker BGP session and FlowSpec import policies ([Take it out again](juniper.md#take-it-out-again)).
9. Run `docker compose down` to keep volumes, or `docker compose down -v` after backup to delete them.
10. Delete `.prefixd/` and `.env`; on bare metal, disable services, remove credentials and drop the archived database.
