# Test one FlowSpec discard on IOS XR

**I have not run this on IOS XR.** The router commands below come from Cisco's
public Cisco 8000 documentation, read 2026-12-22. The [shared prefixd commands,
packet pair and form](router-test.md) come from my FRR test, not Cisco.

Before you open the session, [check your router vendor's FlowSpec advisories](../reference/vendors.md#before-you-open-a-flowspec-session).

Use a maintenance window, a dedicated test session and an unused address you
own. This adds one global IPv4 rule, then changes the test import policy for
one refusal. Keep production off the test path. **Stop** if space is low,
the session resets, another route changes or the control fails. Withdraw by
ID immediately. If removal is uncertain, isolate the test peer. Confirm the
entry is gone and traffic passes before restoring the saved policy.

1. **Before.** Record chassis, card models and exact XR build from inventory.
   Run `show controllers npu resources all location all` ([resource reference](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-monitoring/b-system-monitoring-cr-cisco8k/m-graceful-handling-of-oor-situations-commands-Cisco8000.html)).
   Record free ingress ACL resources per location. Do not convert shared
   resources to a rule count. Stop if you cannot establish headroom.
2. **Contain the test.** Require a dedicated controller with the [one-rule
   guard](router-test.md#before-you-send-anything). Require a neighbor import
   policy matching only the test `/32` with `destination-prefix in`, dropping
   everything else ([FlowSpec command reference](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/bgp/cumulative/command/reference/b-bgp-cr-cisco8000/m-bgp-flowspec-commands-8k.html)).
   Verify a hard one-route limit for this family on your build, or use only
   an isolated lab. Do not assume unicast limits apply. Check that local
   installation covers the test ingress. `local-install interface-all` has
   wider scope. Do not enable it on a production box for this drill.
3. **Check before and after each pair.** Use Cisco's [8000 FlowSpec guide](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/bgp/bgp-config-cisco8000/r-wrapper-bgp-flowspec/c-bgp-flowspec.html)
   for these commands and the import policy change below:

   ```text
   show bgp ipv4 flowspec
   show flowspec ipv4 detail
   show flowspec ipv4 nlri
   ```

   Record existing rules and baseline traffic. Add the five-minute discard.
   Compare the BGP path with the local `/32`, UDP, destination port 9001 and
   zero-rate action. Record `Matched` and `Dropped` deltas around the pair.
   Expect only port 9100 to arrive. A BGP row alone proves no installation.
4. **Withdraw** and verify both views return to baseline and both ports pass.
5. **Refuse.** With no test rule present, change only the test neighbor's
   IPv4 FlowSpec inbound policy to a reviewed drop-all policy. Add once more.
   Confirm export to the established peer, no selected test path or local
   entry, and both streams passing. Record the policy decision if available.
   Absence without evidence of rejection is inconclusive. Withdraw again,
   restore the original policy and repeat the baseline.

**VPN boundary.** The same Cisco guide shows `show bgp vpnv4 flowspec`,
`show bgp vpnv6 flowspec` and `show flowspec vrf NAME ipv4 detail` or `ipv6
detail`. These are separate views, not a VPN test. A global result says nothing
about RT import, VRF installation or other platforms. Do not move an interface.

Share [only the form](router-test.md#blank-result-form). Remove addresses, AS
numbers, hostnames, customers, descriptions, RD/RT values and keys. One result
does not establish support.
