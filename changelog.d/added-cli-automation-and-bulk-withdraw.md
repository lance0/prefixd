### Added

- `prefixdctl automation status`, `pause` and `resume` control automatic
  mitigations from the command line, for example when the dashboard is down.
  Pause and resume need the Admin role. `prefixdctl mitigations withdraw` takes
  several IDs, or `--all-active` for every active rule at this controller's POP,
  which lists them and asks first ([CLI reference](../docs/reference/cli.md)).
