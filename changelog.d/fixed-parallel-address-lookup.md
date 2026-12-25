### Fixed

- **Unbans no longer fail for a parallel query plan on PostgreSQL 16.** After a
  burst of attacks, or while the `events` table had no statistics, PostgreSQL
  could plan the unban lookup with parallel workers and then refuse it with
  `cannot start subtransactions during a parallel operation`. The unban answered
  `503`, the rule stayed active and was renewed. Migration 043 keeps
  lookups by address out of parallel plans. PostgreSQL 17 and later were not
  affected. On 0.31.0 and 0.31.1 a
  [single statement](../docs/how-to/troubleshooting.md#unbans-answer-503-on-postgresql-16)
  fixes it without a restart.
- **Unbans stay fast during a burst of attacks.** With 200,000 attacks in six
  hours, PostgreSQL compiled the unban lookup for seconds and could run into its
  deadline. prefixd now decides an unban without that compilation: 0.4 instead of
  3.2 seconds on average in a test on PostgreSQL 16.
