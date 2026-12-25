### Upgrade notes

- **[Stop all controllers for migration
  041](../docs/how-to/upgrading.md#separate-detector-incidents-and-migration-041).**
  Migration 041 runs in the same one-way upgrade as migrations 040, 042
  and 043. It moves the database to schema 43 and makes older binaries refuse it.
  Back up at schema 39 and upgrade every controller sharing the database together
  with the dashboard. Migration 041 holds an `ACCESS EXCLUSIVE` lock on
  `operations_incidents` for the full migration, so reads and writes of this
  small table wait until it commits. `GET /v1/health/detail` replaces
  `operations.incident` with `operations.incidents` (a list ordered
  `controller`, then `detector`, with no legacy `incident` field) and adds
  `kind` (`controller` or `detector`). WebSocket `operations_incident` frames
  add `kind`; generic webhooks and PagerDuty/Opsgenie details add
  `incident_kind`. `operations.recovered` alert messages now also name the
  ended causes (`Operations recovered at <pop>: <causes>`). Failed incident
  writes now log `operations incident write failed` (with `kind`) instead of
  `operations incident evaluation failed`; update log alerts to match both.
  Open mixed incidents narrow to `controller` (stripping detector causes);
  controller-only and detector-only open incidents keep their `incident_id` and
  `causes`.
