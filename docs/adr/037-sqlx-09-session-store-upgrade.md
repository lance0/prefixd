# ADR 037: Upgrade to sqlx 0.9 and the matching session stack

## Status

Proposed 2026-12-11, accepted 2026-12-11 and implemented in steps 0 to 2
(PRs 541, 542 and 543). No release includes it yet. The
[implementation notes](#implementation-notes-2026-12-11) record where the
build differed from this plan. It keeps the session model
of [ADR 008](008-session-auth-plus-bearer.md) and
[ADR 035](035-directory-group-mapping.md) and the migration runner rules in
`src/db/migrate.rs`.

## Context

Dependabot PR 507 bumps `tower-sessions-sqlx-store` from 0.15.0 to 0.16.0, and
the build fails. Version 0.16.0 requires `sqlx ^0.9` and
`tower-sessions-core ^0.15`. prefixd is on sqlx 0.8.6, tower-sessions 0.14.0 and
axum-login 0.18.0. The bump therefore puts two versions each of `sqlx-core` and
`tower-sessions-core` in the graph, and `src/auth/mod.rs` and
`src/api/routes.rs` fail with E0277 and E0308. A single version bump cannot fix
this. The fix is a coordinated migration, and it gates a later move from
chrono to jiff, because `jiff-sqlx` 1.0.0 requires sqlx 0.9.

This plan rests on the crates.io index and on the published crate sources:
sqlx, sqlx-core and sqlx-postgres 0.8.6 and 0.9.1; tower-sessions and
tower-sessions-core 0.14.0 and 0.15.0; tower-sessions-sqlx-store 0.15.0, 0.15.1
and 0.16.0; axum-login 0.18.0 and 0.19.0; time 0.3.47 and 0.3.55; and rmp-serde
1.3.1. It also uses the sqlx changelog shipped in the 0.9.1 crate and the
tower-sessions and tower-sessions-sqlx-store changelogs. Nothing was compiled
for the plan; the implementation notes record what the build showed.

## Decision

### 1. Target versions

| Crate | Now | Target | Requires |
| --- | --- | --- | --- |
| `sqlx` | 0.8.6 | 0.9.1 (2026-11-18) | Rust 1.94.0 (`rust-version`) |
| `tower-sessions` | 0.14.0 | 0.15.0 (2026-02-01) | `tower-sessions-core =0.15.0` |
| `tower-sessions-sqlx-store` | 0.15.0 | 0.16.0 (2026-11-11) | `sqlx ^0.9.0`, `tower-sessions-core ^0.15.0` |
| `axum-login` | 0.18.0 | 0.19.0 (2026-11-21) | `tower-sessions ^0.15.0` |

axum-login 0.19.0 supports tower-sessions 0.15, and its development
dependencies include tower-sessions-sqlx-store 0.16.0. No release is missing,
so the upgrade has no upstream blocker.

Two more crates move with these:

- **`tower-sessions-memory-store` 0.14.0 → 0.15.0** in step 1. tower-sessions
  pulls it in through its default `memory-store` feature, and the test router
  in `src/api/routes.rs` uses `MemoryStore`.
- **`time` 0.3.47 → 0.3.55 or later** in step 2. tower-sessions-sqlx-store
  0.16.0 requires `time ^0.3.55`, and both lockfiles pin 0.3.47. `time` carries
  the session cookie's expiry and the `expiry_date` that the store writes, so
  its lockfile change gets reviewed, and the golden-bytes test in section 7
  covers its encoding. time 0.3.55 declares Rust 1.88.

Store 0.16.0 also raises its floors to `thiserror ^2.0.21` and
`async-trait ^0.1.92`. The lockfile already has both versions, so neither
moves. No other crate depends on sqlx or tower-sessions: in `Cargo.lock` only
prefixd, axum-login and the tower-sessions crates do, and testcontainers and
utoipa do not. `fuzz/Cargo.lock` locks the same crates through its `prefixd`
path dependency and is regenerated in both steps.

### 2. Rust 1.89 → 1.94 minimum

sqlx 0.9.0 and 0.9.1 declare `rust-version = "1.94.0"`, as do sqlx-core and
sqlx-postgres 0.9.1. Under the sqlx MSRV policy this is the supported compiler
for the 0.9 cycle. jiff-sqlx 1.0.0 declares 1.94 as well. prefixd's minimum
becomes 1.94.0 in the same change that adopts sqlx 0.9. prefixd does not pin
sqlx 0.8 to keep 1.89.

This is a breaking change for source builds, and it gets an upgrade note and a
CHANGELOG entry. Container builds are unaffected: the controller Dockerfile
already builds with Rust 1.99.1.

Every maintained place that pins 1.89 changes together:

| File | Pin |
| --- | --- |
| `Cargo.toml` | `rust-version = "1.89"` |
| `justfile` | `msrv_toolchain := "1.89.0"` |
| `.github/workflows/ci.yml` | MSRV job name, `dtolnay/rust-toolchain@1.89.0` and the `rustc +1.89.0` and `cargo +1.89.0` version checks |
| `README.md` | "Rust 1.89 or later" for source builds |
| `CONTRIBUTING.md` | "Rust 1.89+", the CI toolchain sentence and the three `cargo +1.89.0 check` commands |
| `docs/tutorials/quickstart.md` | "Native builds require Rust 1.89 or later" |
| `docs/reference/qualification/speaker-profiles-2026-10-18.md` | The maintained sentence naming the current minimum; the dated receipt itself stays as recorded |

The Rust 1.89 line in an earlier release's section of
`docs/how-to/upgrading.md` is history and stays as written.

Raise `rust-version` before regenerating `Cargo.lock`. The crate uses edition
2024, so Cargo's resolver 3 picks dependency versions compatible with the
declared `rust-version`. A lockfile regenerated under 1.89 can hold back
releases that 1.94 allows.

### 3. Path: sessions first, then sqlx

tower-sessions-sqlx-store 0.15.1 (2026-11-08) moves to tower-sessions 0.15 and
stays on sqlx 0.8. Its source is identical to 0.15.0. That allows the work to
land in two steps, and this plan takes that path:

0. **On the current stack,** land the golden-bytes session test from section 7.
1. **Sessions:** tower-sessions 0.15.0, tower-sessions-sqlx-store 0.15.1 and
   axum-login 0.19.0, still on sqlx 0.8.6 and Rust 1.89. This step carries the
   axum-login API changes from section 4.
2. **Database driver:** sqlx 0.9.1, tower-sessions-sqlx-store 0.16.0 and the
   Rust 1.94.0 minimum, with the `time` update that the store requires. This
   step carries the sqlx changes from section 5, including deleting the
   `CheckedTimestamp` workaround, and replaces PR 507.

The reasons for two steps:

- **The auth change gets its own review.** Section 4 changes how every
  sign-in rotates and expires a session. The sqlx change touches the migration
  runner and every repository query. Neither should hide in the other's diff,
  and each gets the second review that auth and storage changes require.
- **Each step isolates one variable.** Step 1 changes the session libraries
  while keeping the store's code and encoding. Step 2 changes the driver under
  a store whose PostgreSQL code differs only by `AssertSqlSafe` wrapping, plus
  the `time` update that store requires. A failure in either step points at
  one cause.
- **The toolchain break lands alone.** Step 1 keeps source builds working on
  Rust 1.89, so the minimum rises only with the change that needs it.

The cost is two lockfile updates and one extra CI round. None of the crates in
step 1 declares a `rust-version`, so the MSRV CI job is what proves that step 1
builds on 1.89. If it does not, the two steps merge into one change on 1.94.

### 4. axum-login 0.19 API changes

The fields of `AuthSession` are now private, and the `session` field has no
accessor:

- `auth.user` becomes `auth.user().await`, and `auth.backend` becomes
  `auth.backend()`.
- `login` and `logout` take `&self`.
- `establish_session` in `src/auth/mod.rs` calls `auth.session.cycle_id()` and
  `auth.session.set_expiry(..)`. It takes the `tower_sessions::Session`
  extractor instead. That handle shares the same inner state as the session
  that `AuthSession` holds, because `Session` keeps its state behind an `Arc`.
  The rotation on every sign-in and the cleanup expiry stay as ADR 035 defines
  them. Both callers, the password sign-in in `src/api/handlers/accounts.rs`
  and the directory callback in `src/auth/oidc.rs`, pass the extractor.
- Other call sites: `src/api/auth.rs`; `src/api/handlers/accounts.rs`;
  `finish` in `src/auth/oidc.rs`, which signs in a directory user; and the
  released-session helper in `tests/integration_oidc/sessions.rs`.
- Bindings that no longer need `mut` drop it, or `-D warnings` rejects them:
  `auth_session` in `login` and `logout` in `src/api/handlers/accounts.rs`,
  `auth` in `finish` in `src/auth/oidc.rs`, and `auth` in the released-session
  helper.
- `src/ws/handler.rs` reads the user three times. It takes one
  `user().await` snapshot and uses it for the check, the username and the
  deadline, so all three come from the same state.

These do not change: the session data key (`axum-login.data` by default), the
`Data { user_id, auth_hash }` struct, the constant-time auth hash check, and the
session flush on a hash mismatch. The tower-sessions source is identical
between 0.14.0 and 0.15.0. tower-sessions-core 0.15.0 changes only the session
ID generator (rand 0.9) and a memory-ordering fix in `insert` and `remove`.

### 5. sqlx 0.8 → 0.9 changes that affect prefixd

**Queries must be `SqlSafeStr` (sqlx #3723).** `query`, `query_as`,
`query_scalar` and `raw_sql` now accept only `&'static str`, `AssertSqlSafe(..)`
or `SqlStr`. A `&String` or a non-static `&str` no longer compiles.

- `src/db/migrate.rs`, `apply_once`: the formatted
  `SET LOCAL lock_timeout = '{}ms'` becomes a static statement with a bound
  value:

  ```rust
  sqlx::query("SELECT set_config('lock_timeout', $1, true)")
      .bind(format!("{}ms", LOCK_TIMEOUT.as_millis()))
  ```

  The third argument, `is_local = true`, gives `set_config` the semantics of
  `SET LOCAL`: the setting lasts until the current transaction ends, by commit
  or rollback. `apply_once` runs it inside the transaction it opens for the
  migration, so each attempt's bound still covers only that migration's own
  table locks. It never reaches later statements on the connection, and the
  bootstrap connection closes on drop anyway. The query string is static, so
  no `AssertSqlSafe` is needed, and the value travels as a parameter instead of
  being spliced into SQL.
- `src/db/migrate.rs`, `apply` and `apply_once`: the `sql: &str` parameter
  becomes `&'static str`. Every caller passes an entry of the static
  `MIGRATIONS` table, so `raw_sql(sql)` compiles unchanged.
- `src/db/repository.rs`: production code uses no `AssertSqlSafe`. The
  `API_TOKEN_COLUMNS` constant becomes an `api_token_columns!()` macro that
  expands to the column list. The four API token queries build their text
  with `concat!`, as the quota queries already do with `diversion_rules!()`,
  so each stays a `&'static str`.
- Test-only sites may use `AssertSqlSafe`: the timestamp tests in
  `src/db/repository.rs` and the formatted or runtime-built queries in
  `integration_postgres`, `integration_speaker_target`,
  `integration_migrations`, `integration_admission` and the `integration_oidc`
  modules. `SqlSafeStr` is implemented for `AssertSqlSafe<String>` and
  `AssertSqlSafe<&str>`, not for `&String`. A call that passes `&query` becomes
  `AssertSqlSafe(query)` or `AssertSqlSafe(query.as_str())`. The compiler
  lists the exact set.

**`RawSql` gains a database type parameter (sqlx #3613).** `raw_sql(..)`
call sites are expected to infer it. The migration runner's `raw_sql` call is
the one that matters, and the replay tests below cover it.

**Out-of-range timestamps decode to an error (sqlx #4528).** In sqlx 0.8.6,
the binary chrono decode adds the stored microseconds to the PostgreSQL epoch
unchecked. `infinity`, `-infinity` and years past chrono's range panic there.
`CheckedTimestamp` in `src/db/timestamp.rs` works around that, through 33
`#[sqlx(try_from = ...)]` attributes on row types: 30 name
`crate::db::CheckedTimestamp`, and three in `src/bin/prefixdctl.rs` name
`prefixd::db::CheckedTimestamp`. In 0.9.1, `NaiveDateTime` decoding uses
`checked_add_signed` and returns an error. `DateTime<FixedOffset>` and
`DateTime<Utc>` decode through it, and the text format already parsed with an
error. Step 2 therefore deletes the workaround: `CheckedTimestamp`, its
`try_from` attributes, and its uses in `src/domain/*`, `src/db/repository.rs`
and `src/bin/prefixdctl.rs` all go, and the fields decode as plain
`DateTime<Utc>` and `Option<DateTime<Utc>>`.

The regression bar is the existing database test in `src/db/repository.rs`.
The `check_row!` cases assert `Error::ColumnDecode` for `infinity`,
`-infinity` and `280000-01-01` on every timestamp field of every row type. The
tuple and `raw_sql` cases cover the binary and text formats. These tests stay,
with `CheckedTimestamp` replaced by the plain types. They also keep the valid
edge values: a pre-1970 fractional time, year -4000 and chrono's maximum at
microsecond precision. A `NULL` in a required field must still fail as
`ColumnDecode`. If plain decoding fails any of these, step 2 keeps
`CheckedTimestamp`, and the ADR records which case required it.

**Unaffected, checked against the 0.9.1 source:**

- prefixd uses no query macros and no `sqlx::migrate!`, and the repository has
  no `.sqlx/` offline data. The macro nullability change (#3541), the new
  `sqlx.toml` support and the `Migrate` trait rework do not apply.
  `sqlx::migrate::MigrateError` still exists. prefixd names it only in the
  `PrefixdError::Migration` variant, which nothing constructs.
- The runner's own mechanics are plain SQL issued by prefixd:
  `pg_try_advisory_lock`, `pg_advisory_unlock`, the per-migration transaction
  and SQLSTATE `55P03` detection through `DatabaseError::code()`. These still
  exist, as do `PoolConnection::close_on_drop`, `Error::PoolTimedOut` and
  `Error::ColumnDecode`. The advisory lock cancel-safety fix (#4199) applies
  only to sqlx's `PgAdvisoryLock`, which prefixd does not use.
- The `PgPoolOptions` defaults are identical between 0.8.6 and 0.9.1, and
  prefixd sets only `max_connections(10)`.
- Notices are logged under the same target, `sqlx::postgres::notice`, with the
  same severity mapping, so the default filter in `src/observability/mod.rs`
  keeps working.
- The `chrono`, `uuid` and `runtime-tokio` features still exist. The default
  features are still `any`, `macros`, `migrate` and `json`. The `Decode`
  trait signature is unchanged, so `CheckedTimestamp` still compiles until
  step 2 removes it.
- The automatic `PgHasArrayType` derive for newtypes (#4008) does not apply.
  prefixd's one `sqlx::Type` derive is on an enum, and it has no manual
  `PgHasArrayType` impl.

**Behavior changes for the upgrade note:**

- `.pgpass` passwords now have backslash escapes processed (#3993).
- `hostaddr` and `PGHOSTADDR` are no longer aliases for `host`; they follow
  libpq semantics (#4514, 0.9.1). sqlx 0.8.6 used `PGHOSTADDR` as the host.
  sqlx 0.9.1 parses it as an IP address and silently drops a value that does
  not parse (`parse().ok()`). A deployment that puts a hostname in
  `PGHOSTADDR` then connects to `PGHOST`, or to localhost if that is unset,
  with no error. The upgrade note says so. The same change fixes IPv6 literal
  hosts in connection URLs, such as `postgres://user:password@[::1]:5432/db`.
- `PgConnectOptions::options()` escapes values itself (#3800). prefixd uses it
  in one test, with a value that needs no escaping.
- The sqlx tracing field `aquired_after_secs` is now spelled correctly (#3486).
  prefixd does not read it.

**Secrets in SQLx log events.** When sqlx reads a `.pgpass` file, it logs
each malformed line in full at `warn` under the target
`sqlx_postgres::options::pgpass`, and a line can hold a password. It also logs
the value of an unrecognized connection URL parameter, such as `?passwd=...`,
under `sqlx_postgres::options::parse`. sqlx 0.8.6 does both, so the upgrade
does not create the risk. PR 540 already handles it with the event filter in
`src/observability/mod.rs`. A layer beside the level filter drops events on
`sqlx_postgres::options::pgpass` that have a `line` field and events on
`sqlx_postgres::options::parse` that have a `value` field. Neither
`log_level` nor `RUST_LOG` can turn them back on. The filter matches SQLx's
target and field names, so step 2 has to show that sqlx 0.9.1 still uses them
(section 7).

**Audit exceptions.** sqlx 0.9.1 allows `libsqlite3-sys` 0.39 (#4502), which
fixes RUSTSEC-2026-0459. Step 2 removes that ignore from the `cargo audit`
steps in `.github/workflows/ci.yml` and the `audit` recipe in `justfile`,
including the `fuzz/Cargo.lock` audit. It also removes the related
explanatory comments in `ci.yml` and `deny.toml`. The `deny.toml` license
exceptions are pinned to the exact releases `webpki-root-certs@1.0.10` and
`webpki-roots@1.0.10`. If either version changes in the lockfile, the
exception is reassessed for the new release, as the comment there requires.

### 6. Existing session rows load unchanged

The premise that 0.16 introduces `rmp-serde` is wrong.
tower-sessions-sqlx-store 0.15.0, which prefixd runs today, already encodes
records with `rmp_serde::to_vec`. Version 0.16.0 does the same.

- **Store:** the only change in the PostgreSQL store from 0.15.0 to 0.16.0 is
  wrapping each formatted query in `AssertSqlSafe`. These do not change: the
  schema and table name (`tower_sessions.session`), the `id text`,
  `data bytea` and `expiry_date timestamptz` columns, the encoding, and the
  load filter `expiry_date > now`. prefixd creates the table in migration 002,
  and nothing about it changes.
- **Record:** `Record { id: Id(i128), data, expiry_date }` and its serde
  derives are the same in tower-sessions-core 0.14.0 and 0.15.0.
- **Encoder:** 0.16.0 requires `rmp-serde ^1.3.1`, and the lockfile already
  has 1.3.1. The binary `Serialize` for `OffsetDateTime` (time 0.3.47 and
  0.3.55) writes the same tuple, and rmp-serde's default configuration is not
  human-readable.
- **Session data:** the axum-login data key and struct are unchanged, and so is
  prefixd's untagged `SessionId`, which stores a bare UUID for a local session
  and the account and grant UUIDs for a directory session.

prefixd therefore **loads existing sessions**. It does not invalidate them,
and it does not run a migration: neither would protect anything, and both cost
operators a forced sign-in.

If a row ever failed to decode, the store would return
`session_store::Error::Decode`. tower-sessions would propagate it, and
axum-login would answer `500` for each request carrying that cookie. That fails
closed: no panic, and no session loaded as another user. A user stuck that way
would have to clear the cookie, which is why the golden-bytes test below must
pass before either step merges.

The fixed expiry cannot be lost. A directory session's deadline is
`oidc_grants.expires_at`, which `get_user` enforces on every request
([ADR 035](035-directory-group-mapping.md), "Deadline"). The expiry in the
session row and blob is for cleanup only.

### 7. Verification

Each step meets these bars before it merges. A check counts only if a focused
filter actually ran tests.

1. **Golden session bytes, written on the current stack (step 0).** A
   real-database test saves fixed records through `PostgresStore::save`: one
   local session and one directory session, with a fixed `Id`, operator and
   grant UUIDs, auth hash and a far-future expiry. It asserts that the stored
   `data` bytes equal a committed hex fixture. Byte equality holds because each
   record's `data` map has one key (`axum-login.data`) and serde_json is built
   without `preserve_order`. A second key, or that feature, would make the
   order of map entries part of the fixture, and the test must then compare
   decoded records instead of bytes.
2. **Read after the upgrade (steps 1 and 2).** The same test is left unchanged
   and runs on the new stack. It still asserts the encoding. It also inserts
   the fixture rows with raw SQL, seeds the matching operator and grant, and
   sends the fixture's session cookie through the production router. It
   checks:
   - the right user and role load;
   - the grant deadline still ends the directory session;
   - a changed password still ends the local session.
3. **Negative controls.** Nothing panics in any case, and each answer is
   asserted exactly:
   - **Corrupt `data` blob:** the response is `500`. The session layer rejects
     the request before routing, and the cookie stays set.
   - **Local fixture with another operator's user ID:** the fixture keeps the
     first operator's auth hash, so no one loads. The response is `401`, and
     axum-login flushes the session because the hash does not match.
   - **Mismatched auth hash for the right operator:** no one loads, the
     response is `401`, and the session is flushed.
   - **Directory fixture with another account UUID and the same grant:** the
     grant lookup matches nothing, so no one loads, and the response is
     `401`.
4. **Migrations 001 to 027 replay unchanged.** `migrations/` has no diff. The
   existing replay tests in `tests/integration_migrations.rs` run with only the
   `SqlSafeStr` adjustments, including the lock-timeout retry and rollback
   tests. Seeded defect: dropping the `set_config` call must fail
   `blocked_migration_rolls_back_and_releases_the_bootstrap_lock` at its
   bounded wait. A scope check runs the runner's statement on one connection.
   Inside the transaction, `SHOW lock_timeout` reads the runner's bound. After
   commit, it reads the server default again. With `is_local = false`, the
   check must fail.
5. **Upgrade from schema 26.** `tests/integration_oidc/upgrade.rs` (the
   released v0.28.0 schema) still upgrades to schema 27. It keeps accounts,
   preferences and the stored session, and a session written under schema 26
   still works.
6. **Auth matrix.** The existing suites pass in each auth mode (`none`,
   `bearer`, `credentials`, `mtls`), with unauthenticated, wrong-role and
   cross-POP requests. These include the session rotation, WebSocket deadline
   and released-session tests.
7. **Toolchain.** The MSRV CI job (`just msrv`, which checks the root crate)
   passes on 1.89.0 after step 1 and on 1.94.0 after step 2. `fuzz/Cargo.lock`
   is regenerated in each step and builds on its pinned nightly toolchain.
   `cargo deny` and `cargo audit` show no new findings outside the documented
   exceptions. After step 2, they pass without the RUSTSEC-2026-0459 ignore.
8. **Secret events stay dropped (step 2).** Both tests pass on sqlx 0.9.1:
   `sqlx_connect_option_secrets_stay_out_of_the_log_under_any_filter` in
   `tests/integration_config_check.rs`, and
   `observability::tests::sqlx_secret_events_carry_the_secret_and_the_stack_drops_them`.
   The unit test also proves that each secret-bearing SQLx event still exists
   under the same target and field names. If sqlx renames one, the test fails
   instead of the leak silently reopening.

## Consequences

- Source builds need Rust 1.94.0 or later after step 2. The upgrade guide and
  the CHANGELOG Upgrade notes say so, together with the `.pgpass` escaping and
  `PGHOSTADDR` changes, and the note is a release-readiness item for anyone
  who builds from source.
- `CheckedTimestamp` and its 33 `try_from` attributes are deleted, unless the
  regression bar in section 5 shows plain decoding falls short.
- Existing dashboard sessions survive both steps. Operators do not need to
  sign in again.
- The schema does not change and no migration is added, so this change does
  not by itself rule out a rolling deploy.
- The chrono to jiff move can start after step 2.

## Not verified

- axum-login's upstream changelog was not read. Its API changes come from
  diffing the 0.18.0 and 0.19.0 sources.
- At acceptance, nothing was compiled, and these were unconfirmed. The
  implementation notes resolve each one:
  - the exact set of `SqlSafeStr` errors;
  - `RawSql` inference at each call site;
  - any further type errors from axum-login 0.19;
  - whether plain chrono decoding meets every case of the timestamp
    regression bar.

  Two independent reviews of this plan, which do not replace CI, found that
  step 1 builds on Rust 1.89.
- Whether any deployment depends on the old `.pgpass` escaping or `hostaddr`
  behavior.

## Implementation notes (2026-12-11)

Step 2 built and met the section 7 bars. The decision above stands as
written; these notes correct what the plan expected of sqlx 0.9.1.

- **`RawSql` has no type parameter.** sqlx 0.9.1 defines
  `pub struct RawSql(SqlStr)`. Its methods are generic over the database, so
  no `raw_sql(..)` call site changed for it. The `SqlSafeStr` change was the
  only one that touched `raw_sql`: test sites that passed a `&&'static str`
  from the migration table now pass `*sql`.
- **`CheckedTimestamp` is deleted.** Plain chrono decoding met every case of
  the section 5 regression bar. The row test now covers all 13 library row
  types that carried the attribute. The three `prefixdctl` fields stay covered
  by the CLI test in `integration_postgres`. The row test also checks `NULL` in
  each required field; the
  plan assumed the earlier test did, but it did not.
- **`PGHOSTADDR` changes the dialed address.** Section 5 describes a
  non-IP `PGHOSTADDR` being dropped. An IP-valued one also matters: it now
  survives URL parsing and is dialed in place of the URL host, while the TLS
  handshake and `.pgpass` lookup keep using the host name. sqlx 0.8.6 used
  `PGHOSTADDR` only as the host when the URL had none. `.pgpass` unescaping
  applies whenever the connection has no password, whatever the URL.
- **The IPv6 literal-host fix is sqlx #4529**, not #4514.
- **sqlx 0.9.1 no longer locks rsa through its MySQL driver**, so the
  remaining rsa audit exception covers only openidconnect.
- **The migration runner's statement** is `migrate::set_local_lock_timeout`.
  It takes the migration's `PgTransaction`, so it cannot run outside one.
