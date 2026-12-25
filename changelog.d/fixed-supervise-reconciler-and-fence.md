### Fixed

- **Supervise the reconciliation loop, controller fence, lease renewal and
  scrubber controller.** Previously only the open-attack pass and open-attack
  renewal tasks were supervised, so a panic or unexpected exit in the
  reconciliation loop, controller fence, injection lease renewal (when active)
  or scrubber controller (when enabled) left the HTTP server accepting bans
  without expiring rules, renewing leases or repairing speaker state. An
  unexpected exit or panic in any of those watched tasks now logs an error
  naming the task and stops the process without delaying normal shutdown
  (read-only observers and the incident evaluator remain unsupervised).
- **Refuse `timers.reconciliation_interval_seconds: 0` before startup.** Setting
  `timers.reconciliation_interval_seconds` to `0` previously passed
  `prefixd --check` and startup and then panicked the reconciliation loop.
  Startup, reload and `prefixd --check` now refuse `0` and name the key. See
  [timers](../docs/reference/configuration.md#timers).
