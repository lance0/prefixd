# Test one FlowSpec discard on FRR

Use a maintenance window on an isolated Linux router. This changes one BGP
rule and then the test neighbor's inbound policy. Use an idle address you own,
never a production destination. Follow [shared setup, packet pair, add, undo
and form](router-test.md). All commands here and there come from [our
2026-12-22 FRR run](../reference/qualification/router-test-frr-2026-12-22.md).

Before you open the session, [check your router vendor's FlowSpec advisories](../reference/vendors.md#before-you-open-a-flowspec-session).

**Stop** on a reset, unexpected route or control loss. Withdraw by ID now,
isolate the test session if necessary and restore its original policy only
after the speaker is empty. Confirm removal and count again. No test on a
shared router: the dedicated empty speaker, one writer, single-rule quota
and one isolated transit path are the boundary. Do not rely on a unicast
prefix limit to constrain FlowSpec.

1. **Before.** Record the platform and kernel (`uname -r` on Linux). Run
   `pgrep -x pbrd` in the router's process namespace. A PID means the daemon
   is running, not that a filter is installed. Exit 1 means no match: expect
   receipt and withdrawal only, with both streams passing. If the check
   fails for another reason, record the daemon state as unknown.

   In `vtysh`, run the block below before and after each change. On Linux also
   run `ip rule` and `ip route`. Record existing entries and free filter space
   if the platform exposes it. For software-only forwarding without a hardware
   table record N/A, not infinite space. Check the route to the receiver and
   count the baseline. Require an established, empty IPv4 FlowSpec peer.

   ```text
   show version
   show bgp ipv4 flowspec summary
   show bgp ipv4 flowspec
   show bgp ipv4 flowspec json
   show bgp ipv4 flowspec detail json
   show pbr ipset
   show pbr iptable
   show pbr rule
   ```

2. **Add** the five-minute UDP/9001 discard. Look for the exact host `/32`,
   protocol 17, destination port 9001 and zero traffic rate from the expected
   peer on a valid best path. Compare PBR and Linux state with baseline. Count
   the pair. A BGP pass means receipt only. Empty PBR views, unchanged kernel
   rules and 20/20 on both ports mean no observed enforcement. Record that
   result even if FRR selected the route.
3. **Withdraw.** Require no test path or residual filter and both streams back.
4. **Refusal.** On this disposable peer only, replace its inbound permit map
   with a fresh deny map. Substitute your local AS and test speaker address.
   Record the BGP deny sequence's invocation count after the change.

   ```text
   configure terminal
   route-map SHEET-REFUSE deny 10
   exit
   router bgp 64500
   address-family ipv4 flowspec
   neighbor 198.51.100.10 route-map SHEET-REFUSE in
   end
   show route-map SHEET-REFUSE
   ```

   Add once more. Require a new deny hit, no selected test path or filter,
   the session still up and 20/20 on both ports. Absence without a deny hit
   is inconclusive. Withdraw, restore the original inbound map, remove the
   temporary map and repeat the baseline.

Share the [blank form](router-test.md#blank-result-form) without addresses,
AS numbers, hostnames, customers, descriptions or keys. This is one observation,
not a support statement.
