### Upgrade notes

- **[Check overlapping customer prefixes before upgrading](../docs/how-to/upgrading.md#inventory-ownership-by-longest-prefix).**
  Address reports now go to the customer with the longest containing prefix instead
  of the first customer in the file. A network listed by two different customers,
  or an asset address listed in two customers, is refused at startup, `--check` and
  reload. Run the new `prefixd --check` before upgrading: addresses in networks of
  two customers can change playbook, customer quota and displayed name, and active
  host rules keep their recorded customer and stop renewing.
