### Fixed

- **A renewed rule keeps its full unban hold.** A hold longer than the step's
  `ttl_seconds` was cut to the first expiry and stayed cut after a renewal, so an
  unban could withdraw the rule at once. The hold now runs from the latest ban up
  to the rule's current expiry. It still adds no time to a rule. `ttl_seconds` no
  longer has to cover the hold for attacks that are
  [renewed](../docs/reference/configuration.md#timers).
