### Upgrade notes

- **[Address lookups and migration
  043](../docs/how-to/upgrading.md#address-lookups-and-migration-043).** Migration
  043 runs in the same one-way upgrade as migrations 040, 041, 042 and 044, which
  moves the database to schema 44. It locks no table and keeps the existing indexes.
- **[PostgreSQL 16 is now required to
  start](../docs/how-to/upgrading.md#postgresql-16-minimum).** On an older server
  prefixd stops with an error before it changes the database. Move the database to
  PostgreSQL 16 or 18 before the upgrade.
