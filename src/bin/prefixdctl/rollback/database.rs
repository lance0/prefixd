use std::{collections::BTreeSet, time::Duration};

use prefixd::{db::migrate, domain::controller_owner, fence::fence_lock_key};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use tokio::time::timeout;
use uuid::Uuid;

use super::{Error, Report, Result, schema};

const CONNECT: Error = Error("cannot connect to rollback database");
const PERMISSIONS: Error =
    Error("rollback requires complete database visibility and target sequence ownership");

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        let code = error.as_database_error().and_then(|db| db.code());
        match code.as_deref() {
            Some("42501") => PERMISSIONS,
            Some("55P03") => Error("rollback table lock timed out"),
            Some("57014") => Error("rollback timed out before commit"),
            Some("42P01" | "42703" | "42809" | "3F000") => Error("rollback schema layout differs"),
            _ => Error("rollback database operation failed"),
        }
    }
}

fn options(name: &str) -> Result<PgConnectOptions> {
    let url = std::env::var(name)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or(Error("both rollback database URLs are required"))?;
    let invalid = Error("invalid rollback database URL");
    if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
        return Err(invalid);
    }
    Ok(url
        .parse::<PgConnectOptions>()
        .map_err(|_| invalid)?
        .disable_statement_logging())
}

async fn connect(options: PgConnectOptions) -> Result<PgConnection> {
    timeout(Duration::from_secs(5), options.connect())
        .await
        .map_err(|_| CONNECT)?
        .map_err(|_| CONNECT)
}

async fn try_lock(db: &mut PgConnection, key: i64, busy: Error) -> Result<()> {
    if !sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(db)
        .await?
    {
        return Err(busy);
    }
    Ok(())
}

async fn lock(db: &mut PgConnection) -> Result<()> {
    // SHARE excludes writers but PostgreSQL does not allow it in READ ONLY.
    // No bind values from either database may appear in the server log.
    sqlx::raw_sql(
        "SET LOCAL search_path = pg_catalog; SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s'; SET LOCAL row_security = off;
        SET LOCAL intervalstyle = 'postgres'; SET LOCAL TIME ZONE 'UTC'",
    )
    .execute(&mut *db)
    .await?;
    if sqlx::query_scalar::<_, bool>(
        "SELECT pg_is_in_recovery() OR current_setting('transaction_read_only') = 'on'",
    )
    .fetch_one(&mut *db)
    .await?
    {
        return Err(Error("database is not an authoritative primary"));
    }
    if !sqlx::query_scalar::<_, bool>(
        "SELECT current_setting('log_parameter_max_length') = '0'
            AND current_setting('log_parameter_max_length_on_error') = '0'",
    )
    .fetch_one(&mut *db)
    .await?
    {
        sqlx::raw_sql(
            "SET LOCAL log_parameter_max_length = 0;
                        SET LOCAL log_parameter_max_length_on_error = 0",
        )
        .execute(&mut *db)
        .await?;
    }
    try_lock(
        db,
        migrate::LOCK_KEY,
        Error("migration or rollback lock busy"),
    )
    .await?;
    sqlx::query(
        "LOCK TABLE ONLY public.speaker_pop_bindings, ONLY public.speaker_targets IN SHARE MODE",
    )
    .execute(&mut *db)
    .await?;
    // Before projecting owner keys, exclude replacement views, inherited rows,
    // custom types and filtered inventories. Full checks follow under all locks.
    let (visible, ordinary): (bool, bool) = sqlx::query_as(
        "SELECT NOT c.relrowsecurity AND NOT c.relforcerowsecurity
                AND NOT EXISTS (SELECT FROM pg_policy WHERE polrelid=c.oid),
                c.relkind='r' AND NOT c.relhassubclass AND
                (SELECT count(*)=2 FROM pg_attribute a WHERE a.attrelid=c.oid
                 AND NOT a.attisdropped AND (a.attname,a.atttypid) IN
                 (('pop','text'::regtype::oid),('target_id','uuid'::regtype::oid)))
         FROM pg_class c WHERE c.oid='public.speaker_pop_bindings'::regclass",
    )
    .fetch_one(&mut *db)
    .await?;
    if !visible {
        return Err(PERMISSIONS);
    }
    if !ordinary {
        return Err(Error("rollback schema layout differs"));
    }
    let owners = sqlx::query_as::<_, (String, Uuid)>(
        "SELECT pop,target_id FROM ONLY public.speaker_pop_bindings",
    )
    .fetch_all(&mut *db)
    .await?;
    let keys: BTreeSet<_> = owners
        .into_iter()
        .map(|(pop, id)| fence_lock_key(&controller_owner(&pop, id)))
        .collect();
    for key in keys {
        try_lock(db, key, Error("controller fence held")).await?;
    }
    Ok(())
}

async fn freeze(db: &mut PgConnection) -> Result<()> {
    sqlx::query("LOCK TABLE ONLY public.api_tokens, ONLY public.audit_log, ONLY public.config_snapshots,
        ONLY public.corroborating_signals, ONLY public.events, ONLY public.flowspec_announcements,
        ONLY public.mitigations, ONLY public.notification_preferences, ONLY public.oidc_grants,
        ONLY public.oidc_identities, ONLY public.oidc_logins, ONLY public.operators, ONLY public.safelist,
        ONLY public.schema_migrations, ONLY public.scrubber_diversions, ONLY public.signal_group_events,
        ONLY public.signal_groups, ONLY public.withdrawal_requests, ONLY tower_sessions.session
        IN SHARE MODE").execute(db).await?;
    Ok(())
}

pub(super) async fn preview(out: &mut Report) -> Result<()> {
    let source = options("PREFIXD_ROLLBACK_SOURCE_URL")?;
    let target = options("DATABASE_URL")?;
    let mut source = connect(source).await?;
    let mut target = connect(target).await?;
    let mut s = source
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let mut t = target
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let result = async {
        lock(&mut s).await?;
        lock(&mut t).await?;
        freeze(&mut s).await?;
        freeze(&mut t).await?;
        schema::validate(&mut s, &mut t).await?;
        super::compare(&mut s, &mut t, out).await
    }
    .await;
    // No pooled sessions. Cancellation also closes both sockets, rolling back
    // and releasing all session locks. A lost connection cannot report success.
    let (sr, tr) = tokio::join!(s.rollback(), t.rollback());
    result?;
    sr?;
    tr?;
    Ok(())
}
