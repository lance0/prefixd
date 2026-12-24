# 046. Confirm large losses of protection

**Accepted, 2026-12-22**

An empty generated inventory or a broad safelist entry can stop new bans without touching an installed rule. Measure eligibility for new host rules, not router enforcement.

Compare the union of customer prefixes and assets minus the stored safelist, separately for IPv4 and IPv6. Ask before a reload empties inventory or removes at least 10% of eligible addresses or all coverage of at least 10% of eligible customers in either family. Compare address sets, not totals or customer IDs. Renames cost no coverage. A large allocation cannot hide many small customers.

Ask before adding a default route or a non-host exemption covering a whole customer prefix or all of an asset-only customer's addresses in a family. Also ask if a non-host entry meets the reload threshold or removes any customer's last eligible address in either family. Two halves of a prefix must not silently exempt the entire customer. Individual hosts never require review.

The safelist applies to every POP sharing the database. Only this controller's inventory contributes to the estimate. A network can remove protection elsewhere without triggering a prompt here.

The lifecycle lock serializes local writers only. Another POP can change the stored safelist between the snapshot and publication of a reload or safelist addition. For example, removing a default exemption during a reload can make addresses eligible that the estimate counted as exempt. The digest cannot detect a write after its baseline read. Coordinate changes across POPs.

Bind confirmation to the action, reviewed candidate, running inventory and safelist. Refuse the whole reload on mismatch. Keep the current trigger separate from the stale approval flag. Never bypass the existing role or controller fence.

Warn at startup rather than refusing service. Compute coverage on demand. No threshold setting or durable approval. Small successive losses, changed ownership at unchanged addresses and policy mistakes can escape this check.

## Amendment, 2026-12-24: a changed customer ID

"Renames cost no coverage" is about eligibility for new rules. It promises nothing for live rules. A rule keeps the customer ID of its admission, and repair and renewal both require the current owner to have that ID. After a reload that changes only the ID, the next full reconciliation pass withdraws enforced rules for networks. Rules for single addresses run to their current deadline without renewal, and an operator extension of a FlowSpec rule is refused; a new ban still extends them within the usual limits if its TTL ends later than that deadline. The reload asks for no confirmation. Change IDs when the customer has no live rule.
