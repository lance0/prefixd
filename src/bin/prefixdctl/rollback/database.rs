use std::{collections::BTreeSet, time::Duration};

use prefixd::{db::migrate, domain::controller_owner, fence::fence_lock_key};
use sqlx::{ConnectOptions, PgConnection, postgres::PgConnectOptions};
use tokio::time::timeout;
use uuid::Uuid;

use super::{Error, Mode, Report, Result, UNKNOWN, schema};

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

async fn prepare(db: &mut PgConnection, verify: bool) -> Result<()> {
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
        "SELECT pg_is_in_recovery() OR (current_setting('transaction_read_only') = 'on') <> $1",
    )
    .bind(verify)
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
    if verify {
        return Ok(());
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

async fn freeze(db: &mut PgConnection, write: bool) -> Result<()> {
    let mut lock = sqlx::QueryBuilder::new("LOCK TABLE ONLY public.api_tokens, ONLY public.audit_log, ONLY public.config_snapshots,
        ONLY public.corroborating_signals, ONLY public.events, ONLY public.flowspec_announcements,
        ONLY public.mitigations, ONLY public.notification_preferences, ONLY public.oidc_grants,
        ONLY public.oidc_identities, ONLY public.oidc_logins, ONLY public.operators, ONLY public.safelist,
        ONLY public.schema_migrations, ONLY public.scrubber_diversions, ONLY public.signal_group_events,
        ONLY public.signal_groups, ONLY public.withdrawal_requests, ONLY tower_sessions.session
        IN ");
    lock.push(if write {
        "SHARE ROW EXCLUSIVE MODE"
    } else {
        "SHARE MODE"
    });
    lock.build().execute(db).await?;
    Ok(())
}

// A pristine post-commit database with no work to drain can look converged
// before any controller starts. Observe the bigint fence keys, never acquire
// them in verify. pg_locks is cluster-wide and not part of the MVCC snapshot.
async fn held(db: &mut PgConnection) -> Result<BTreeSet<i64>> {
    let keys: Vec<i64> = sqlx::query_scalar(
        "SELECT (classid::bigint << 32) | objid::bigint FROM pg_locks
         WHERE locktype='advisory' AND objsubid=1 AND granted AND mode='ExclusiveLock'
         AND database=(SELECT oid FROM pg_database WHERE datname=current_database())",
    )
    .fetch_all(db)
    .await?;
    Ok(keys.into_iter().collect())
}

pub(super) async fn controllers_active(
    s: &mut PgConnection,
    t: &mut PgConnection,
    bindings: &std::collections::BTreeMap<String, Uuid>,
    required: &BTreeSet<&str>,
    out: &mut Report,
) -> Result<()> {
    let source = held(s).await?;
    let target = held(t).await?;
    let mut active = false;
    let mut missing = Vec::new();
    for (pop, id) in bindings {
        let key = fence_lock_key(&controller_owner(pop, *id));
        if source.contains(&key) {
            return Err(Error("controller fence held"));
        }
        if target.contains(&key) {
            active = true;
        } else if required.contains(pop.as_str()) {
            missing.push(pop.as_str());
        } else {
            out.warnings.push(super::ControllerWarning {
                pop: pop.clone(),
                message: "no active controller",
            });
        }
    }
    if !missing.is_empty() {
        out.fence_advice = Some(format!(
            "Keep ingress closed. Check the controllers for these POPs: {}. Repeat prefixdctl rollback verify after they hold their fences.",
            missing.join(", ")
        ));
    } else if bindings.is_empty() {
        out.fence_advice = Some(
            "Keep ingress closed. No POP is registered. Check the restored bindings and controller configuration before repeating prefixdctl rollback verify.".to_owned(),
        );
    } else if !active {
        out.fence_advice = Some(format!(
            "Keep ingress closed. At least one registered POP must hold its fence. Check the controllers for these POPs: {}. Repeat prefixdctl rollback verify.",
            bindings
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    } else {
        return Ok(());
    }
    Err(super::PENDING)
}

async fn precommit(out: &mut Report) -> Result<Option<(PgConnection, PgConnection, Uuid)>> {
    let source = options("PREFIXD_ROLLBACK_SOURCE_URL")?;
    let target = options("DATABASE_URL")?;
    let mut s = connect(source).await?;
    let mut t = connect(target).await?;
    let verify = out.mode == Mode::Verify;
    let begin = if verify {
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"
    } else {
        "BEGIN ISOLATION LEVEL READ COMMITTED"
    };
    // These sockets never enter a pool. A precommit error or cancellation
    // drops both sessions, aborting any writes and releasing all locks.
    sqlx::raw_sql(begin).execute(&mut s).await?;
    sqlx::raw_sql(begin).execute(&mut t).await?;
    prepare(&mut s, verify).await?;
    prepare(&mut t, verify).await?;
    if !verify {
        freeze(&mut s, false).await?;
        freeze(&mut t, out.mode == Mode::Commit).await?;
    }
    schema::validate(&mut s, &mut t).await?;
    let id = super::compare(&mut s, &mut t, out).await?;
    if let Some(id) = id {
        if out.mode != Mode::Commit || !out.blockers.is_empty() {
            return Err(super::DIFFER);
        }
        // Last possible source liveness check. There is no distributed
        // transaction: operators must keep the source offline throughout.
        sqlx::query("SELECT 1").execute(&mut s).await?;
        return Ok(Some((s, t, id)));
    }
    sqlx::raw_sql("ROLLBACK").execute(&mut t).await?;
    sqlx::raw_sql("ROLLBACK").execute(&mut s).await?;
    Ok(None)
}

pub(super) async fn run(out: &mut Report) -> Result<()> {
    let Some((source, mut target, id)) =
        timeout(Duration::from_secs(120), precommit(out))
            .await
            .map_err(|_| Error("rollback timed out before commit"))??
    else {
        return Ok(());
    };
    // From here on a transport failure or timeout cannot tell us whether
    // postgres persisted COMMIT. Do not conflate it with precommit failure.
    let result = timeout(
        Duration::from_secs(30),
        sqlx::raw_sql("COMMIT").execute(&mut target),
    )
    .await;
    drop(source);
    match result {
        Ok(Ok(_)) => {
            out.receipt_id = Some(id);
            Ok(())
        }
        _ => Err(UNKNOWN),
    }
}
