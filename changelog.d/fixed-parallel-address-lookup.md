### Fixed

- **Unbans no longer fail with `503` on PostgreSQL 16 parallel plans.**
  Migration 043 replaces `prefixd_victim_inet` with a parallel-safe function so
  bursts or missing `events` statistics no longer fail (PostgreSQL 17+ was
  unaffected; 0.31.0 and 0.31.1 have a
  [one-statement workaround](../docs/how-to/troubleshooting.md#unbans-answer-503-on-postgresql-16)).
- **Unbans stay fast during large attack bursts.** Unban, open-attack, and
  lost-rule lookups now disable PostgreSQL JIT compilation, cutting average
  unban time in a 200,000-attack burst test from over 3 seconds to under 1
  second on PostgreSQL 16 and 18.
