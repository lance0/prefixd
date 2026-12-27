### Changed

- **Pause and resume refuse a stale automation revision.** Sending
  `expected_revision` with pause or resume, now done by the dashboard and
  `prefixdctl automation resume`, makes the controller answer `409
  conflict_automation_revision` without changing the row or writing an audit
  entry when the POP's revision changed meanwhile. Without the field the request
  behaves as before. `prefixdctl automation pause` sends no revision so an
  emergency pause is never refused; the CLI has no revision flag and reads the
  current state after the refusal to show who started the other pause and when.
  The dashboard shows who paused in between and keeps the typed reason; after a
  failed read it refreshes health so a retry sends the new revision. Admins do
  not pass revision numbers. See the [API
  reference](../docs/reference/api.md#automation-pause).
