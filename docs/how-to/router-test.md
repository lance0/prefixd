# One rule, one receiver: shared steps and result form

Open the [Junos](router-test-junos.md), [IOS XR](router-test-ios-xr.md) or
[FRR](router-test-frr.md) sheet beside this page. All commands here come from
[our FRR run on 2026-12-22](../reference/qualification/router-test-frr-2026-12-22.md).
Use an authenticated operator CLI pointed at the **test** controller. For a live
rule during an attack, use [Is my rule working?](is-my-rule-working.md).

## Before you send anything

Reserve a maintenance window. Use a dedicated test peer, isolated ingress and
a spare address you own with no production use. Substitute it for `203.0.113.10`
everywhere, including the router policy and prefixd inventory. Route traffic
from a separate sender (`192.0.2.10`) through the test router to that receiver.
Keep management off this path. Confirm the path and the return route.

Start with an empty enforced test controller and speaker. Allow only this
operator to write. Disable detector input. Set `quotas.max_active_global: 1`
on that controller. Negotiate only IPv4 FlowSpec, export to no other peer
and accept nothing back at the speaker. Apply the sheet's import restrictions.
Do not borrow a production session or change a shared quota.

**Stop** for an unexpected route, peer reset, low space, control packet loss
or unclear write outcome. Withdraw by ID below. If you lost the response,
use `prefixdctl mitigations list --status active` and identify your exact rule
before withdrawing. If you cannot confirm removal, isolate the dedicated peer
and remove its test import under your rollback plan. Verify the filter is gone
and traffic returns. TTL needs a running controller. Never wait for expiry as
your only undo, or clear unrelated rules.

## Count a pair

On the receiver, save this as `receive.py`. Run `python3 receive.py` for
each row. After `ready`, run the sender once within 10 seconds. Record both
counts. Use quiet hosts and wait for the receiver to finish between rows.

```python
import select, socket, time

counts = {}
for port in (9001, 9100):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("203.0.113.10", port))
    counts[sock] = set()
print("ready", flush=True)
end = time.monotonic() + 15
while (left := end - time.monotonic()) > 0:
    for sock in select.select(list(counts), [], [], left)[0]:
        data, source = sock.recvfrom(128)
        if source[0] == "192.0.2.10" and len(data) == 1 and data[0] < 20:
            counts[sock].add(data)
for sock, seen in counts.items():
    print(sock.getsockname()[1], len(seen))
```

On the sender, save as `send.py` and run `python3 send.py`:

```python
import socket, time

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("192.0.2.10", 0))
    for n in range(20):
        for port in (9001, 9100):
            sock.sendto(bytes([n]), ("203.0.113.10", port))
        time.sleep(0.05)
```

## Add and undo

First count **20/20 on both ports** without a rule. Run `prefixdctl status`
on the test endpoint. Require enforced mode, zero active mitigations and an
Established peer. Send once:

```sh
prefixdctl mitigations create 203.0.113.10 --protocol udp --dst-ports 9001 \
  --action discard --ttl-seconds 300 --reason "isolated router test"
```

Set `ID` to the returned `mitigation_id`. Check the match and expiry:

```sh
prefixdctl mitigations get "$ID"
```

Check the router before and after each pair. A discard should give **0/20**
on 9001 and **20/20** on 9100. Neither a successful write nor an empty
receiver alone proves a drop.
Undo even if it did not work:

```sh
prefixdctl mitigations withdraw "$ID" --reason "router test complete"
prefixdctl mitigations get "$ID"
```

Require `withdrawn`, router removal and **20/20 on both**. Pending is not
withdrawn. Only then run the refusal step with the same rule and a fresh ID.

## Blank result form

Copy this block, not console transcripts. Remove real addresses, AS numbers,
hostnames, customer names, descriptions, user identities, interface labels,
keys and tokens. Use stable aliases for peers, cards and test hosts. Share
only reviewed results. A report describes this run, not platform support.

```text
UTC date/time:
Platform / cards / software / kernel:
prefixd version / mode / speaker and version:
Peer family / validation / import guard / size limit:
Test path and evidence of ingress / receiver:
Free filter space before / during / after (units, location or unavailable):
Existing rules before / after:
Phase        peer + route/action    filter/kernel + counter delta    received 9001/20   9100/20
Baseline     __                     __                              __                 __
Add          __                     __                              __                 __
Withdraw     __                     __                              __                 __
Refusal      __                     __                              __                 __
Final undo   __                     __                              __                 __
Refusal evidence (or unknown):
Receipt / programming / forwarding verdicts separately:
Exceptions, stop reason, cleanup verified, UTC end:
```
