### Upgrade notes

- **[Database migration 047 and `router_session_down` incident
  cause](../docs/how-to/upgrading.md#router-session-alerts-and-migration-047).**
  Schema 46 moves to 47 in one start (one-way: older binaries refuse schema
  47). For `prefixdctl update apply`, leave the controller running. For a
  manual upgrade, stop every controller sharing the database, verify a schema
  46 backup, and upgrade all controllers together with the dashboard. In both
  cases, check that incident clients accept `router_session_down` and optional
  `detail` text.
