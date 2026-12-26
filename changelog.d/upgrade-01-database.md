### Upgrade notes

- **[Database upgrade: PostgreSQL 16 or later and one-way migrations 040 to
  046](../docs/how-to/upgrading.md#database-migrations-040-to-046).** Schema 39
  moves to 46 in one start; older binaries refuse schema 46, and prefixd now
  refuses PostgreSQL older than 16 before changing the database (16 and 18 are
  tested). Stop every controller sharing the database, verify a schema 39
  backup, and upgrade all controllers with the dashboard using the
  [0.31.1 to 0.32.0 guide](../docs/how-to/upgrading.md#v0311--0320). Migrations
  040, 041, and 045 lock `mitigations`, `operations_incidents`, and
  `observed_rules` briefly; 042 and 044 lock `events` for a full read (0.1 to
  10 s for 042 and under 1 s for 044 on 1 million events in tests); 043 and 046
  lock no existing tables.
