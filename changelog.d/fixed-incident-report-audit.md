### Fixed

- **Incident reports keep their audit trail and limit operator details.** The
  incident report now selects audit entries by the incident's mitigation and
  event IDs before applying its 1,000-row limit, states when the event,
  mitigation or audit limit omits older rows, and hides audit actors and
  withdrawal reasons below the Operator role. See
  [incident reports](../docs/reference/api.md#generate-incident-report).
