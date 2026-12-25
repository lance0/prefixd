### Upgrade notes

- **[Attacks sent by customers and migration
  042](../docs/how-to/upgrading.md#attacks-sent-by-customers-and-migration-042).**
  Migration 042 applies in the same one-way upgrade as migrations 040, 041 and
  043, which moves the database to schema 43.
  It blocks all reads and writes of `events` until it commits, 0.1 to 4 seconds
  with one million events in the test. Attacks reported before the upgrade are not
  in the new record.
  Replace a copied cleanup job, because the old SQL deletes attacks sent by your
  own addresses after 7 days instead of 90. On the native FastNetMon endpoint such
  a report can now have another `vector`, and `reject` audit entries have the new
  field `customer_id`.
