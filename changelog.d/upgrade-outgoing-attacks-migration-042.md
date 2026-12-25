### Upgrade notes

- **[Attacks sent by customers and migration
  042](../docs/how-to/upgrading.md#attacks-sent-by-customers-and-migration-042).**
  Migrations 042 and 044 apply in the same one-way upgrade as migrations 040 to 044.
  Each blocks all reads and writes of `events` until it commits. With one million
  events in the test, migration 042 took 0.1 to 10 seconds and migration 044 under a
  second after it. Migration 044 also makes PostgreSQL vacuum `events` after every
  10,000 new events and replaces your own `autovacuum_vacuum_insert_*` values on that
  table. Attacks reported before the upgrade are not in the new record.
  Replace a copied cleanup job, because the old SQL deletes attacks sent by your
  own addresses after 7 days instead of 90. On the native FastNetMon endpoint such
  a report can now have another `vector`, and `reject` audit entries have the new
  field `customer_id`.
