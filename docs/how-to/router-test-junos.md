# Test one FlowSpec discard on Junos

Reserve a maintenance window. Use a dedicated test peer and an idle address
you own with no production traffic. This changes one rule and the peer's
import policy. Follow [shared setup, packet pair, add, undo and form](router-test.md).
**Stop** on low space, other changes, a reset or control loss. Withdraw by ID
at once. Isolate the test peer if needed. Verify removal and traffic before
restoring the original policy. Keep management outside the test path.

Before you open the session, [check your router vendor's FlowSpec advisories](../reference/vendors.md#before-you-open-a-flowspec-session).

1. **Before.** Record `show version`, `show chassis hardware` and
   `show system resource-monitor fpc` (Juniper [version](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-version.html),
   [hardware](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-hardware.html)
   and [resources](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-resource-monitor.html),
   read 2026-12-22). Record free filter counter memory per forwarding engine.
   This is not free match space. Check the card's filter budget separately
   and stop if you cannot establish headroom.
2. **Bound the import.** Use the [guarded recipe](../reference/vendors.md#juniper-junos--guarded-recipe)
   only on the test peer. Narrow acceptance to the test `/32` in `inetflow.0`,
   reject the rest and export nothing. Set the test family's `prefix-limit
   maximum` to 1 with `drop-excess`, not a warning alone. Keep the shared
   one-rule quota. See the [2026-12-20 limit test](../reference/qualification/junos-import-recipe-2026-12-20.md).
3. **Check before and after each pair.** Substitute the speaker address.
   Router checks: [our 2026-12-20 test](../reference/qualification/junos-end-to-end-2026-12-20.md)
   and [2026-12-22 reads](../reference/qualification/junos-router-evidence-2026-12-22.md).

   ```text
   show bgp neighbor 198.51.100.10
   show route table inetflow.0 extensive
   show route table inetflow.0 hidden extensive
   show firewall filter __flowspec_default_inet__
   ```

   Record existing paths and filters. Count the baseline. Add the five-minute
   discard. Require the expected active peer path, `KRT in dfwd`, discard
   action and exact `203.0.113.10,*,proto=17,dstport=9001` filter entry.
   Queued means pending, even with a term number. Count at the receiver:
   only port 9100 should arrive.
4. **Withdraw.** Check route and term removal and both ports passing.
5. **Refuse.** With the test table empty, make the dedicated import reject
   the test host too. Add again. Require `Rejected by import policy` on the
   hidden path, no active path or matching term and both ports passing.
   Withdraw the new ID, restore the policy and repeat the baseline.

On **vJunos-router 25.4R1.12 only**, after [reader setup](juniper.md#check-udp-discard-with-prefixd-router-check),
run this while each test mitigation is live, once in step 3 and again in
step 5. Match its ID to `installed` and then the new ID to `refused`.
Keep the manual withdrawal and receiver checks: an empty list proves neither.

```bash
set -o pipefail
prefixdctl --token-file "$HOME/.prefixd-ops-cli.token" mitigations list --router-check |
  prefixd-router-check --config router.json --rules - --json
```

Share the [form](router-test.md#blank-result-form), not private output. Remove
addresses, AS numbers, hostnames, customer names, descriptions and keys.
One result does not establish support.

<details>
<summary>Optional: collect evidence for a physical MX</summary>

**prefixd-router-check does not support physical MX routers today.** These
reads and the class come from the [2026-12-22 virtual lab](../reference/qualification/junos-router-evidence-2026-12-22.md).
Use an existing approved NETCONF service with a pinned host key. Give a
separate key-only test account this class only if access to **every firewall
filter** is acceptable. Otherwise skip this step. Remove the account and
class afterward. Never retry a denial as an administrator.

```text
set system login class rp-observe permissions view
set system login class rp-observe allow-commands "^show firewall$"
set system login class rp-observe deny-commands "^(request|show configuration|clear|configure|start shell|restart)( .*)?$"
set system login class rp-observe deny-configuration ".*"
```

Capture two consecutive sets at each point: baseline, installed before
withdrawal, refused while the hidden route exists, and after final withdrawal.
Send each line as a separate operation inside your client's NETCONF `rpc`
wrapper with a distinct message ID. Keep complete replies locally. Repeat
uptime and neighbor at the end of each set. Record denials or unsupported
operations as such, not as empty replies. The IPv6 reads are inventory only.

```xml
<get-software-information/>
<get-authorization-information/>
<get-system-uptime-information/>
<get-bgp-neighbor-information/>
<get-instance-information><extensive/></get-instance-information>
<get-route-information><all/><extensive/><table>inetflow.0</table></get-route-information>
<get-route-information><hidden/><extensive/><table>inetflow.0</table></get-route-information>
<get-route-information><all/><extensive/><table>inet6flow.0</table></get-route-information>
<get-route-information><hidden/><extensive/><table>inet6flow.0</table></get-route-information>
<get-firewall-information/>
<get-firewall-filter-information><filtername>__flowspec_default_inet__</filtername></get-firewall-filter-information>
<get-firewall-filter-information><filtername>__flowspec_default_inet6__</filtername></get-firewall-filter-information>
```

**Share only reconstructed excerpts.** Offline, use an XML editor to build
new documents from selected elements, not search-and-replace on raw files.
Keep namespaces, model/build, permission flags, relative times, session state,
master table counts, test path, programming state and matching filter names.
Use one private mapping across all phases. For example, map the speaker's
transport address to `198.51.100.10` before `+port` and in the gateway.
If its BGP router ID differs, use a different alias such as `192.0.2.42` in
both neighbor and route `peer-id`. Map the victim to `203.0.113.10` in both
route and counter strings. Map distinct ASNs to distinct documentation ASNs.
Keep prefix lengths and operators.
Drop unrelated rows, comments, usernames, serials, free text, raw errors and
unreviewed attributes. Label omissions separately so nobody treats excerpts
as complete inventories. Reparse locally, check the joins and have a second
person inspect every value. Keep the originals and mapping private. If unsure,
send just the form.

</details>
