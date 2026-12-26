### Upgrade notes

- **[Update SQL reports reading
  `mitigations.unban_hold_until`](../docs/how-to/upgrading.md#unban-hold-and-migration-040).**
  Migration 040 renames the column to `unban_hold_requested_until`, which can
  exceed `expires_at`; cap SQL reads with `CASE WHEN unban_hold_requested_until
  IS NOT NULL THEN LEAST(unban_hold_requested_until, expires_at) END`. In the
  API, `unban_hold_until` can now rise with `expires_at`.
