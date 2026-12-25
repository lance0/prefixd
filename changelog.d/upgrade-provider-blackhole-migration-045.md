### Upgrade notes

- **[Transit providers and migration
  045](../docs/how-to/upgrading.md#transit-providers-and-migration-045).**
  Migration 045 adds the column `mitigations.upstreams` in the same one-way
  upgrade as the other migrations of this release. It blocks reads and writes of
  `mitigations` and `observed_rules` until it commits. No rule changes. The new
  configuration list `blackhole.upstreams` is read and checked, but no request can
  use it yet.
