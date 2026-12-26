//! A lost reply is not a rollback. Only consult the catalog after the old
//! backend has gone, and never resume the handoff without its fence.
use super::{DB, Result, emit, lease};
use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};
use std::time::Duration;
use tokio::{sync::mpsc, time::timeout};

const UNKNOWN: &str = "copy outcome unknown; do not start a controller; rerun the upgrade";
pub(super) const RECOVERING: &str =
    "the database is recovering; do not start a controller; rerun the upgrade";
const DISK: &str = "disk full; do not start a controller; rerun the upgrade";
pub(super) const LOST: &str = "database connection lost";
const MAX_COPY: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Rejected,
    Unknown,
    ReadBack,
}

fn classify(code: Option<&str>) -> (&'static str, Outcome) {
    match code {
        Some("57P01" | "57P02") | None => (LOST, Outcome::ReadBack),
        Some(code) if code.starts_with("08") => (LOST, Outcome::ReadBack),
        Some("57014") => ("database copy timed out or canceled", Outcome::Rejected),
        Some("53100") => (DISK, Outcome::Rejected),
        Some("57P03") => (RECOVERING, Outcome::Unknown),
        Some("55006") => ("database busy", Outcome::Rejected),
        Some("42P04") => ("database copy already exists", Outcome::Unknown),
        _ => ("database copy failed", Outcome::Rejected),
    }
}

pub(super) fn bounded(duration: Duration, left: Duration) -> Result<Duration> {
    let ms = duration
        .min(left)
        .min(MAX_COPY)
        .as_millis()
        .min(i32::MAX as u128);
    if ms == 0 {
        return Err("database copy timed out");
    }
    Ok(Duration::from_millis(ms as u64))
}

fn space_advice(free: u64, needed: u64) -> String {
    if free >= needed {
        format!("{free} bytes free, {needed} bytes needed; check free space before retrying")
    } else {
        format!(
            "{free} bytes free, {needed} bytes needed; free at least {} more bytes before retrying",
            needed - free
        )
    }
}

pub(super) fn name(version: &str) -> Result<String> {
    let name = format!(
        "prefixd_before_{}",
        version.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
    );
    // PostgreSQL silently truncates identifiers longer than NAMEDATALEN - 1.
    if name.len() > 63 {
        return Err("version too long for database copy name");
    }
    Ok(name)
}

pub(super) fn connection_error(error: sqlx::Error) -> &'static str {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("57P03") => RECOVERING,
        Some("53100") => DISK,
        _ => LOST,
    }
}

pub(super) struct Attempt {
    options: PgConnectOptions,
    cluster: String,
    pid: i32,
    target: String,
    free: u64,
    needed: u64,
    outcome: Outcome,
}

impl Attempt {
    pub async fn prepare(
        session: &mut PgConnection,
        options: PgConnectOptions,
        duration: Duration,
        free: u64,
        needed: u64,
    ) -> Result<Self> {
        let (cluster, pid, _): (String, i32, String) = sqlx::query_as(
            "SELECT system_identifier::text, pg_backend_pid(), set_config('statement_timeout', $1, false) FROM pg_control_system()"
        ).bind(format!("{}ms", duration.as_millis())).fetch_one(session).await.map_err(connection_error)?;
        Ok(Self {
            options,
            cluster,
            pid,
            target: name(super::super::plan::target_version())?,
            free,
            needed,
            outcome: Outcome::ReadBack,
        })
    }

    pub async fn execute(&mut self, session: &mut PgConnection, duration: Duration) -> Result<()> {
        #[cfg(all(debug_assertions, feature = "test-utils"))]
        let fault = std::env::var("PREFIXD_UPDATE_COPY_FAULT").ok();
        let sql = super::copy_sql(&self.target, "prefixd");
        #[cfg(all(debug_assertions, feature = "test-utils"))]
        let sql = if fault.as_deref() == Some("57P03") {
            "DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '57P03'; END $$".to_owned()
        } else {
            sql
        };
        timeout(
            duration,
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(session),
        )
        .await
        .map_err(|_| "database copy timed out")?
        .map_err(|error| {
            let code = error.as_database_error().and_then(|e| e.code());
            let (reason, outcome) = classify(code.as_deref());
            self.outcome = outcome;
            reason
        })?;
        #[cfg(all(debug_assertions, feature = "test-utils"))]
        if fault.as_deref() == Some("lost-reply") {
            return Err(LOST);
        }
        Ok(())
    }

    async fn read_back(&self) -> Result<bool> {
        let options = self.options.clone().database("postgres");
        let mut db = PgConnection::connect_with(&options)
            .await
            .map_err(connection_error)?;
        sqlx::raw_sql("SET default_transaction_read_only = on; SET search_path = pg_catalog")
            .execute(&mut db)
            .await
            .map_err(connection_error)?;
        let (cluster, recovering): (String, bool) = sqlx::query_as(
            "SELECT system_identifier::text, pg_is_in_recovery() FROM pg_control_system()",
        )
        .fetch_one(&mut db)
        .await
        .map_err(connection_error)?;
        if cluster != self.cluster {
            return Err(UNKNOWN);
        }
        if recovering {
            return Err(RECOVERING);
        }
        // Separate transactions: a snapshot taken before the backend exits can
        // miss a commit, even if the activity view already shows no backend.
        while sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid = $1)",
        )
        .bind(self.pid)
        .fetch_one(&mut db)
        .await
        .map_err(connection_error)?
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let owned: Option<bool> = sqlx::query_scalar("SELECT pg_get_userbyid(datdba) = current_user AND datallowconn AND datconnlimit = -1 FROM pg_database WHERE datname = $1")
            .bind(&self.target).fetch_optional(&mut db).await.map_err(connection_error)?;
        match owned {
            None => Ok(false),
            Some(true) => Ok(true),
            Some(false) => Err(UNKNOWN),
        }
    }

    pub async fn resolve(
        &self,
        reason: &'static str,
        lines: &mut mpsc::Receiver<String>,
    ) -> Result<()> {
        let result = match self.outcome {
            Outcome::Rejected => Ok(false),
            // Neither a name collision nor a recovering server proves absence.
            Outcome::Unknown => Err(UNKNOWN),
            Outcome::ReadBack => timeout(lease::READ, self.read_back())
                .await
                .unwrap_or(Err(UNKNOWN)),
        };
        let reason = match result {
            Err(RECOVERING) => RECOVERING,
            Err(DISK) => DISK,
            _ => reason,
        };
        if matches!(reason, DISK | RECOVERING) {
            match super::space(lines, self.needed, tokio::time::Instant::now()).await {
                Ok(free) => eprintln!("{}", space_advice(free, self.needed)),
                Err(_) => eprintln!(
                    "before copy: {} bytes free, {} bytes needed; check free space before retrying",
                    self.free, self.needed
                ),
            }
        }
        match result {
            Ok(true) => {
                emit("copied without fence")?;
            }
            Ok(false) => emit("not copied")?,
            Err(_) => {
                emit("unknown")?;
                eprintln!("{reason}");
                return Err(UNKNOWN);
            }
        }
        Err(reason)
    }
}

pub(super) fn needed(bytes: u64) -> Result<u64> {
    bytes
        .checked_mul(2)
        .and_then(|n| n.checked_add(2 * 1024 * 1024 * 1024))
        .ok_or(DB)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_names_preserve_version_components_without_sql_punctuation() {
        assert_eq!(name("0.32.0-rc.1").unwrap(), "prefixd_before_0_32_0_rc_1");
        assert_eq!(
            name("0.32.0+build.8").unwrap(),
            "prefixd_before_0_32_0_build_8"
        );
        assert!(name(&format!("0.32.0+{}", "a".repeat(50))).is_err());
    }

    #[test]
    fn existing_copy_is_unknown_not_rejected() {
        assert_eq!(
            classify(Some("42P04")),
            ("database copy already exists", Outcome::Unknown)
        );
        assert_eq!(
            classify(Some("55006")),
            ("database busy", Outcome::Rejected)
        );
        assert_eq!(classify(Some("53100")), (DISK, Outcome::Rejected));
        assert_eq!(classify(Some("57P03")), (RECOVERING, Outcome::Unknown));
        assert_eq!(
            classify(Some("57014")),
            ("database copy timed out or canceled", Outcome::Rejected)
        );
        assert_eq!(classify(Some("08006")), (LOST, Outcome::ReadBack));
        assert_eq!(classify(None), (LOST, Outcome::ReadBack));
    }

    #[test]
    fn statement_timeout_is_bounded_by_deadline_cap_and_i32() {
        assert_eq!(
            bounded(Duration::from_secs(50), Duration::from_secs(28)),
            Ok(Duration::from_secs(28))
        );
        assert_eq!(
            bounded(Duration::from_secs(50_000), Duration::from_secs(60_000)),
            Ok(Duration::from_secs(600))
        );
        let huge = Duration::from_millis(u64::MAX);
        assert_eq!(bounded(huge, huge), Ok(Duration::from_secs(600)));
        assert_eq!(
            bounded(Duration::from_secs(10), Duration::ZERO),
            Err("database copy timed out")
        );
        assert_eq!(
            bounded(Duration::from_millis(1), Duration::from_secs(1)),
            Ok(Duration::from_millis(1))
        );
        assert!(
            bounded(Duration::from_secs(600), Duration::from_secs(600))
                .unwrap()
                .as_millis()
                <= i32::MAX as u128
        );
    }

    #[test]
    fn space_advice_never_asks_for_zero_more_bytes() {
        assert_eq!(
            space_advice(2048, 1024),
            "2048 bytes free, 1024 bytes needed; check free space before retrying"
        );
        assert_eq!(
            space_advice(1024, 1024),
            "1024 bytes free, 1024 bytes needed; check free space before retrying"
        );
        let below = space_advice(500, 1024);
        assert_eq!(
            below,
            "500 bytes free, 1024 bytes needed; free at least 524 more bytes before retrying"
        );
        assert!(!below.contains("free at least 0"));
    }
}
