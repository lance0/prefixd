### Upgrade notes

- **[Check `timers.reconciliation_interval_seconds`](../docs/how-to/upgrading.md#reconciliation-interval-minimum).**
  `timers.reconciliation_interval_seconds: 0` is now refused at startup, on
  reload and by `prefixd --check` instead of panicking the reconciliation loop.
  Raise it to at least `1` (default `30`) before upgrading.
