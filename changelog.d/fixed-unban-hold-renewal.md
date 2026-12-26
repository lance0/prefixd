### Fixed

- **Renewed rules keep their full unban hold.** A hold longer than `ttl_seconds`
  was previously cut to the first expiry and stayed cut after renewal, allowing
  immediate withdrawal on unban. The hold now runs from the latest ban up to the
  rule's current expiry without adding time, so `ttl_seconds` no longer needs to
  cover the hold for [renewed attacks](../docs/reference/configuration.md#timers).
