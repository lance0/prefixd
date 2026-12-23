# 046. Confirm large losses of protection

**Accepted, 2026-12-22**

An empty generated inventory or a broad safelist entry can stop new bans without touching an installed rule. Measure eligibility for new host rules, not router enforcement.

Compare the union of customer prefixes and assets minus the stored safelist, separately for IPv4 and IPv6. Ask before a reload empties inventory or removes at least 10% of eligible addresses or all coverage of at least 10% of eligible customers in either family. Compare address sets, not totals or customer IDs. Renames cost no coverage. A large allocation cannot hide many small customers.

Ask before adding a default route or a non-host exemption covering a whole customer prefix or all of an asset-only customer's addresses in a family. Bind confirmation to the action, reviewed candidate, running inventory and safelist. Refuse the whole reload on mismatch. Never bypass the existing role or controller fence.

Warn at startup rather than refusing service. Compute coverage on demand. No threshold setting or durable approval. Small successive losses, changed ownership at unchanged addresses and policy mistakes can escape this check.
