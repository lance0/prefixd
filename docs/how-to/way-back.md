# The way back

Start at the shortest step that fits: undo one rule, pause, withdraw all, recover or remove prefixd.

## What happens if prefixd stops

Check this first; it sets how urgent [step 4](#4-prefixd-its-database-or-the-dashboard-does-not-answer) is.

| Rule kind | Speaker and setting | When prefixd stops |
| --- | --- | --- |
| FlowSpec | rustbgpd, shipped (`leased_flowspec: true`) | Ends within one lease (`blackhole.lease_seconds`, 60 s default) |
| FlowSpec | rustbgpd (`leased_flowspec: false` or omitted) or GoBGP | Stays announced |
| Local blackhole | rustbgpd (`blackhole.leased: false`, default) | Stays announced |
| Local blackhole | rustbgpd (`blackhole.leased: true`) | Ends within one lease (60 s default) |
| Provider blackhole | rustbgpd (requires `blackhole.leased: true`) | Ends within one lease (60 s default) |
| Scrubber diversion | rustbgpd (always guarded) | Ends within 30 s |

Lease expiry clears speaker intent only; Graceful Restart can hold routes longer on a router
([controller stop and failure behavior](../reference/speaker-backends.md#controller-stop-and-failure-behavior)).
CLI commands assume `PREFIXD_API` and `PREFIXD_TOKEN_FILE` (or `PREFIXD_TOKEN` for `curl`), or Compose `docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl ... < .prefixd/cli.token` (`prefixd-gobgp` for GoBGP).

## 1. Undo one rule and keep it from coming back

- **FlowSpec, local blackhole or provider blackhole** (**Operator** or **Admin**): in
  **Rules**, open the rule, click **Withdraw**, give a reason and click **Withdraw rule**
  (withdrawing a provider blackhole removes all its providers). CLI:
  ```bash
  prefixdctl mitigations list --status active,escalated --all
  prefixdctl mitigations withdraw <id> --reason "false positive"
  ```
- **Scrubber diversion** (**Admin**): in **Settings → Scrubbers**, click **Withdraw**, give a
  reason and confirm. CLI (Admin token or `--session-cookie`):
  ```bash
  prefixdctl diversions list
  prefixdctl diversions withdraw <id> --reason "false positive"
  ```
- **Keep it from coming back** (**Admin**): a new detector report can add the rule again.
  Safelist the address in **Settings → Protected addresses → Protect an address**, or CLI:
  ```bash
  prefixdctl safelist add 203.0.113.10/32 --reason "hold off during investigation"
  ```
  Safelisting blocks all new rules (FlowSpec, blackholes, provider blackholes, diversions),
  withdraws overlapping blackholes and subnet FlowSpec rules and drains diversions within 5 s.
  **It does not withdraw an existing `/32` or `/128` FlowSpec rule**; withdraw that rule too. Remove later with `prefixdctl safelist remove 203.0.113.10/32`.

## 2. Stop all automatic rules (pause)

Role: **Admin**. Open **Settings → System → Pause automation**, give a reason and confirm.
`prefixdctl` has no pause command; from the CLI, use an Admin `$PREFIXD_TOKEN`:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
  curl -sS --fail-with-body -K - -X POST "$PREFIXD_API/v1/automation/pause" \
    -H 'Content-Type: application/json' -d '{"reason":"bad detector reports"}'
```

- **Stopped:** new automatic rules and TTL extensions at this POP (FlowSpec and detector
  blackholes). Held events do not replay on resume. Pause persists across restarts and failovers.
- **Left in place:** active FlowSpec, blackholes, provider blackholes and diversions stay until
  expiry or withdrawal. Unbans, TTL expiry, reconciliation, lease renewal, safelist and manual actions continue.

Never use `mode: dry-run` as a pause: leased rustbgpd rules lapse within one lease, while GoBGP
rules stay and dry-run cannot withdraw them. Review and resume: [Automation Pause](../reference/api.md#automation-pause), [Automatic Mitigations Are Paused](troubleshooting.md#automatic-mitigations-are-paused).

## 3. Withdraw everything

Pause first (step 2) so detectors do not add rules back during cleanup.

- **FlowSpec, local blackholes and provider blackholes** (**Operator** or **Admin**): in
  **Rules** (**Active**), select rows (up to 100 at once), click **Withdraw selected (N)**,
  give a reason and confirm; repeat per page. CLI (`POST /v1/mitigations/withdraw` takes up to
  100 IDs per call; see [Bulk Withdraw Mitigations](../reference/api.md#bulk-withdraw-mitigations)):
  ```bash
  prefixdctl -f json mitigations list --status active,escalated --all |
    jq -r '.[].mitigation_id' |
    while read -r id; do prefixdctl mitigations withdraw "$id" --reason "withdraw all"; done
  ```
- **Scrubber diversions** (**Admin**): click **Withdraw** on each active row in
  **Settings → Scrubbers**, or CLI (Admin token or `--session-cookie`):
  ```bash
  prefixdctl diversions list | jq -r '.[] | select(.status != "withdrawn") | .id' |
    while read -r id; do prefixdctl diversions withdraw "$id" --reason "withdraw all"; done
  ```

Confirm nothing stays active or pending (**Viewer** or higher):

```bash
prefixdctl mitigations list --status active,escalated,withdrawing --all
prefixdctl diversions list
```

## 4. prefixd, its database or the dashboard does not answer

- **Dashboard down only:** prefixd still answers. Run steps 1–3 with `prefixdctl` or `curl`.
- **Database down, prefixd running:** writes return `503`. Diversions drop within 30 s. Leased
  FlowSpec and leased/provider blackholes keep renewing until the TTL bound (latest leased
  expiry plus margin and one lease); unleased rules stay. Stop prefixd or act below to clear sooner.
- **Warning before touching the speaker:** never delete FlowSpec or blackhole rules at rustbgpd
  or GoBGP while prefixd (or a standby) is running; reconciliation (30 s default) puts them back.
  Deleting a diversion at rustbgpd latches and drains it, but stop prefixd first so no writer races.
- **At the speaker:** if every active rule is leased on rustbgpd, stop prefixd
  (`docker compose stop prefixd-rustbgpd` or its service) and wait one lease (60 s; 30 s for
  diversions). To drop **all** rules immediately, including unleased blackholes and GoBGP rules,
  stop the speaker (`docker compose stop rustbgpd` or `docker compose stop gobgp`). For one
  leftover rule with all controllers stopped, see [Possible late FlowSpec add](troubleshooting.md#possible-late-flowspec-add).
  Never clear a router's rules from another tool.
- **At the router:** if the speaker is unreachable or Graceful Restart holds stale routes,
  shut down the BGP session to the speaker. This withdraws every prefixd rule on that router
  (FlowSpec, blackholes, provider blackholes and diversions). Use your own AS, neighbor and
  group name:
  - **FRR** (run on FRR 10.7.1 in the [upstream-blackhole lab](../reference/qualification/upstream-blackhole-controller-frr-2026-12-25.md); edge and providers cleared in 0.2–0.3 s):
    ```text
    configure terminal
    router bgp 64500
     neighbor 198.51.100.1 shutdown
    end
    ```
  - **Junos** (vendor-documented; not run by this project; see [Remove the route by hand](transit-blackhole.md#remove-the-route-by-hand)):
    ```junos
    configure
    deactivate protocols bgp group PREFIXD
    commit and-quit
    ```
  Re-enable the session or restart prefixd only after unwanted rules are withdrawn or expired,
  or prefixd will re-announce active intent on startup.

## 5. Check that the router is clean

Speaker read-back checks local state only; check the router too. On rustbgpd:
`rbgp --addr unix:///run/rustbgpd/grpc.sock flowspec -a ipv4_flowspec` (repeat for `ipv6_flowspec`,
`l3vpn_ipv4_flowspec`, `l3vpn_ipv6_flowspec`) and `rbgp --addr unix:///run/rustbgpd/grpc.sock rib received 0.0.0.0 -a ipv4_unicast`
(and `ipv6_unicast`). On GoBGP: `gobgp global rib -a ipv4-flowspec` and `-a ipv6-flowspec`.

- **Junos** (run on vJunos-router 25.4R1.12; [FlowSpec](../reference/qualification/junos-end-to-end-2026-12-20.md), [filter evidence](../reference/qualification/junos-router-evidence-2026-12-22.md), [blackhole](../reference/qualification/upstream-blackhole-junos-2026-12-25.md); check route tables because filters disappear when empty; use your provider peer for `198.51.100.6`):
  ```junos
  show route table inetflow.0
  show route table inet6flow.0
  show firewall filter __flowspec_default_inet__
  show firewall filter __flowspec_default_inet6__
  show route 203.0.113.10/32 exact
  show route forwarding-table destination 203.0.113.10/32
  show route advertising-protocol bgp 198.51.100.6 203.0.113.10/32 exact
  ```
- **FRR** (run on FRR 10.7.1; [FlowSpec](../reference/qualification/attack-to-review-2026-12-23.md), [redirect](../reference/qualification/redirect-frr-2026-12-23.md), [blackhole](../reference/qualification/upstream-blackhole-frr-2026-12-25.md); repeat unicast lines for `ipv6` and `show ipv6 route`):
  ```text
  show bgp ipv4 flowspec
  show bgp ipv6 flowspec
  show bgp ipv4 unicast 203.0.113.10/32 json
  show ip route 203.0.113.10 json
  show bgp ipv4 unicast neighbors 198.51.100.6 advertised-routes 203.0.113.10/32 json
  ```
- **Cisco IOS XR** (vendor-documented; not run by this project): `show flowspec ipv4 detail`, `show flowspec vrf <name> ipv4 detail`, `show bgp vpnv4 flowspec` (and `ipv6` / `vpnv6`).
- **Arista EOS** (vendor-documented; not run by this project): `show bgp flow-spec ipv4`, `show flow-spec ipv4`.

For provider blackholes and scrubber diversions, confirm absence with the provider or scrubber
and test traffic directly ([Is my rule working?](is-my-rule-working.md), [After it ended](transit-blackhole.md#after-it-ended)).

## 6. Remove prefixd

Keep this order. Do not start by stopping prefixd.

1. **Pause and disconnect detectors.** Run step 2, disable detector webhooks or notify scripts
   and revoke detector tokens on the database host (`prefixdctl tokens revoke <name>`).
2. **Withdraw everything.** Run step 3 until active rules, pending withdrawals and diversions are empty.
3. **Verify clean.** Confirm the speaker and every router hold no prefixd routes (step 5).
4. **Save data to keep.** Dump PostgreSQL (`pg_dump`; [Back up a recoverable set](failover-and-backup.md#back-up-a-recoverable-set))
   for audit logs and incident history, and copy `configs/` (or the `prefixd-config` volume).
5. **Remove router sessions and policy.** Roll back provider-blackhole policies in reverse order
   ([Junos](../reference/vendors.md#juniper-junos--guarded-upstream-blackhole-recipe),
   [FRR](../reference/vendors.md#frr--guarded-upstream-blackhole-recipe)), then remove the speaker
   BGP neighbor and FlowSpec import policies ([Take it out again](juniper.md#take-it-out-again)).
6. **Stop and delete prefixd.** On Compose, `docker compose down` removes containers and keeps
   volumes; add `-v` after your backup to delete volumes, then delete `.prefixd/` and `.env`.
   On bare metal, stop and disable `prefixd` and the speaker, remove credentials and drop the database after archiving the dump.
