### Upgrade notes

- **[Check stored safelist rows and configured prefixes](../docs/how-to/upgrading.md#safelist-ipv6-prefix-lengths).**
  An IPv6 length with a leading zero such as `2001:db8::/032` is now refused.
  Find rows PostgreSQL cannot cast with one query, delete each one by its exact
  stored text, and remove it from every `prefixd.yaml`. A controller still
  starts with such a row but reports protection coverage as unknown and
  safelist checks fail until it is removed.
