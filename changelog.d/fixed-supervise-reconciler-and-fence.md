### Fixed

- **Supervise the reconciliation loop, controller fence and scrubber
  controller.** Previously only the open-attack tasks were supervised, so a
  panic or unexpected exit in reconciliation, the controller fence or the
  scrubber controller left the HTTP server accepting bans without expiring or
  repairing rules. An unexpected exit or panic in any of these tasks now stops
  the process with an error naming the task, without delaying normal shutdown.
- **Refuse `timers.reconciliation_interval_seconds: 0` before startup.** Setting
  `timers.reconciliation_interval_seconds` to `0` previously passed
  `prefixd --check` and startup and then panicked the reconciliation loop.
  Startup, reload and `prefixd --check` now refuse `0` and name the key. See
  [timers](../docs/reference/configuration.md#timers).
