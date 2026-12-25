### Fixed

- **Unbans no longer fail for a parallel query plan on PostgreSQL 16.** After a
  burst of attacks, or while the `events` table had no statistics, PostgreSQL
  could plan the unban lookup with parallel workers and then refuse it with
  `cannot start subtransactions during a parallel operation`. The unban answered
  `503`, the rule stayed active and was renewed. Migration 043 replaces the
  function that PostgreSQL refused. PostgreSQL 17 and later were not affected. On 0.31.0 and 0.31.1 a
  [single statement](../docs/how-to/troubleshooting.md#unbans-answer-503-on-postgresql-16)
  fixes it without a restart.
- **Unbans stay fast during a burst of attacks.** With more than 200,000 attacks in
  six hours, PostgreSQL compiled the unban lookup for seconds and could run into its
  deadline. prefixd now decides an unban without that compilation: in a test on
  PostgreSQL 16 and 18 the average fell from more than 3 seconds to less than 1. The
  reads of open attacks and lost rules skip it too.
