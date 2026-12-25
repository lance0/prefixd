### Upgrade notes

- **[Unban hold and migration
  040](../docs/how-to/upgrading.md#unban-hold-and-migration-040).** Migration 40
  applies in the same one-way upgrade as migrations 41, 42 and 43, moving the
  database to schema 43; follow the shared stop, backup and restore steps in the
  [migration 041 section](../docs/how-to/upgrading.md#separate-detector-incidents-and-migration-041).
  SQL reports that read `mitigations.unban_hold_until` need the new column name.
  In the API, `unban_hold_until` can now rise together with `expires_at`. A rule
  from before the upgrade keeps its shorter hold until its next ban.
