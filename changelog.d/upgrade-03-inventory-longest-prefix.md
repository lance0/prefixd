### Upgrade notes

- **[Check overlapping customer prefixes before
  upgrading](../docs/how-to/upgrading.md#inventory-ownership-by-longest-prefix).**
  Host reports now go to the longest containing prefix instead of the first
  customer in `inventory.yaml`. Run `prefixd --check`: duplicate networks or
  assets across customers are refused, and nested networks can change ownership.
  Affected live host rules stop renewing; adjust overlaps with no live rule.
