### Upgrade notes

- **[Check stored safelist rows and configured prefixes](../docs/how-to/upgrading.md#safelist-ipv6-prefix-lengths).**
  An IPv6 length with a leading zero such as `2001:db8::/032` is now refused.
  Before upgrading, run the query on the upgrade page and delete each stored
  row by its exact text with the old release's dashboard, API or `prefixdctl
  safelist remove`, then remove the spelling from every `prefixd.yaml`. Delete
  the row before any reload: while it remains, configuration reloads and
  non-host safelist additions fail with `503 storage_unavailable`, renewal and
  ending passes for open attacks fail, protection coverage is unknown, and
  safelist overlap checks fail.
