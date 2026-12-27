### Changed

- **Pause and resume refuse a stale automation revision.** Sending
  `expected_revision` with pause or resume, now done by the dashboard and
  `prefixdctl automation pause|resume --expected-revision`, makes the controller
  answer `409 conflict_automation_revision` without changing the row or writing
  an audit entry when the POP's revision changed meanwhile. Without the field
  the request behaves as before. The dashboard shows who paused in between and
  keeps the typed reason; the CLI reads the current state after the refusal to
  show who paused and why. See the [API
  reference](../docs/reference/api.md#automation-pause).
