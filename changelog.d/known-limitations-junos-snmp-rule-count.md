### Known limitations

- **Do not count Junos FlowSpec rules over SNMP.** On a virtual router the count
  was far too low, or zero, while rules changed, although the rules were
  installed and the query succeeded. Use the
  [`show firewall filter` commands](../docs/how-to/is-my-rule-working.md#junos)
  instead. The
  [receipt](../docs/reference/qualification/junos-snmp-rule-count-2026-12-25.md)
  has the measurements.
