### Upgrade notes

- **[Stop all controllers for migration
  040](../docs/how-to/upgrading.md#unban-hold-and-migration-040).** The migration
  is one-way and older binaries refuse schema 40. Back up at schema 39 and
  upgrade every controller that shares the database together. SQL reports that
  read `mitigations.unban_hold_until` need the new column name. In the API,
  `unban_hold_until` can now rise together with `expires_at`. A rule from before
  the upgrade keeps its shorter hold until its next ban.
