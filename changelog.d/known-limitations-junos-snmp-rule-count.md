### Known limitations

- Counting Junos FlowSpec rules over SNMP (`jnxFWCounterTable`) can return a
  successful answer with a low or zero count during rule churn or a persistent
  general error, takes over 35 seconds to fill after a 250-rule burst, and
  exposes matched addresses in metric labels; use `show firewall filter`
  instead ([Is my rule working?](../docs/how-to/is-my-rule-working.md#junos),
  [receipt](../docs/reference/qualification/junos-snmp-rule-count-2026-12-25.md)).
