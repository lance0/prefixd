### Upgrade notes

- **[Check overlapping customer prefixes before upgrading](../docs/how-to/upgrading.md#inventory-ownership-by-longest-prefix).**
  Host reports now go to the customer with the longest containing prefix instead of
  the first customer in the file. A network or asset listed for two customers is
  refused at startup, `--check` and reload; a network nested inside another
  customer's network is allowed and can change the owner of its addresses. Only a
  live host rule whose address changes owner stops renewing: it keeps its customer,
  ends at its deadline and cannot be extended, while `attack.ending` and
  `attack.unprotected` report the loss. Change overlapping networks while those
  addresses have no live rule.
