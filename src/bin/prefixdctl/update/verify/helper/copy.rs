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
    pub needed: u64,
    rejected: bool,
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
            target: name(env!("CARGO_PKG_VERSION"))?,
            free,
            needed,
            rejected: false,
        })
    }

    pub async fn execute(&mut self, session: &mut PgConnection, duration: Duration) -> Result<()> {
        let sql = super::copy_sql(&self.target, "prefixd");
        timeout(
            duration,
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(session),
        )
        .await
        .map_err(|_| "database copy timed out")?
        .map_err(|error| {
            let code = error.as_database_error().and_then(|e| e.code());
            let reason = match code.as_deref() {
                Some("57P01" | "57P02") | None => return LOST,
                Some(code) if code.starts_with("08") => return LOST,
                Some("57014") => return "database copy timed out or canceled",
                Some("53100") => return DISK,
                Some("57P03") => return RECOVERING,
                Some("55006") => "database busy",
                Some("42P04") => "database copy already exists",
                _ => "database copy failed",
            };
            self.rejected = true;
            reason
        })?;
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
        let result = if self.rejected {
            Ok(false)
        } else {
            timeout(lease::READ, self.read_back())
                .await
                .unwrap_or(Err(UNKNOWN))
        };
        let reason = match result {
            Err(RECOVERING) => RECOVERING,
            Err(DISK) => DISK,
            _ => reason,
        };
        if matches!(reason, DISK | RECOVERING) {
            match super::space(lines, self.needed).await {
                Ok(free) => eprintln!(
                    "{free} bytes free, {} bytes needed; free at least {} more bytes before retrying",
                    self.needed,
                    self.needed.saturating_sub(free)
                ),
                Err(_) => eprintln!(
                    "before copy: {} bytes free, {} bytes needed; check free space before retrying",
                    self.free, self.needed
                ),
            }
        }
        match result {
            Ok(true) => {
                emit("copied")?;
                eprintln!("fence lost; do not start a controller; rerun the upgrade");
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
}
