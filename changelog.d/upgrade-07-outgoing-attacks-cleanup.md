### Upgrade notes

- **[Replace copied event cleanup SQL and review custom `events`
  autovacuum](../docs/how-to/upgrading.md#attacks-sent-by-customers-and-migration-042).**
  The retention query now keeps customer outgoing attacks for 90 days instead of
  7, and migration 044 resets `autovacuum_vacuum_insert_*` on `events` (every
  10,000 inserts). Check filters on `event.outgoing_only` alerts (native
  FastNetMon outgoing vectors can change); `reject` audits add `customer_id`.
