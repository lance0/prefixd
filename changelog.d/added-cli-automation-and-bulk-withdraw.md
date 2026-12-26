### Added

- Operators can now pause and resume automatic mitigations from the command
  line with `prefixdctl automation status|pause|resume`, for example when the
  dashboard is down, and withdraw several or all active rules at once with
  `prefixdctl mitigations withdraw` after reviewing the target list and
  confirming ([CLI reference](../docs/reference/cli.md)).
