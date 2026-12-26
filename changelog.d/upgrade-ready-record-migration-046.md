### Upgrade notes

- **[Ready record and migration
  046](../docs/how-to/upgrading.md#ready-record-and-migration-046).**
  Migration 046 adds the small table `controller_ready` in the same one-way upgrade
  as the other migrations of this release. A controller opens its port first, records
  its version and the time there, and only then changes rules and answers requests; a
  standby answers reads and records both when it takes over.
  A start that fails on a busy port no longer changes rules.
