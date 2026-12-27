### Changed

- **Resuming automation cannot end somebody else's newer pause.** The dashboard
  and `prefixdctl automation resume` send which pause was on the screen. If
  another Admin has started a new one since, the controller changes nothing and
  answers `409 conflict_automation_revision`, and the message says who paused and
  when. API clients can send `expected_revision` with pause or resume; without it
  nothing changes for them. `prefixdctl automation pause` never sends it, so an
  emergency pause is not refused. See the
  [API reference](../docs/reference/api.md#automation-pause).
