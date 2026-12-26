### Upgrade notes

- **[Update clients for separate controller and detector
  incidents](../docs/how-to/upgrading.md#separate-detector-incidents-and-migration-041).**
  `GET /v1/health/detail` replaces `operations.incident` with
  `operations.incidents` and adds `kind`. WebSocket `operations_incident` frames
  add `kind`; webhooks, PagerDuty, and Opsgenie add `incident_kind`.
  `operations.recovered` now names ended causes in plain text. Match both
  `operations incident write failed` and `operations incident evaluation failed`
  in log alerts.
