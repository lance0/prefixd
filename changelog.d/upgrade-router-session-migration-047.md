### Upgrade notes

- **[Database migration 047 and `router_session_down` incident
  cause](../docs/how-to/upgrading.md#router-session-alerts-and-migration-047).**
  Schema 46 moves to 47 in one start (one-way: older binaries refuse schema
  47). Stop every controller sharing the database, verify a schema 46 backup,
  and upgrade all controllers together with the dashboard. Consumers of
  `operations.incidents`, WebSocket `operations_incident` frames, and
  operational webhooks should accept the new `router_session_down` cause and
  optional `detail` text.
