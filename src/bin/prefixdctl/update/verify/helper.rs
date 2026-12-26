//! Internal ADR 051 operations. The host owns Docker and the persisted deadline.
//! `prepare` and `hold` read one Request line; only the host can measure free
//! space in the PostgreSQL container. No Docker socket in the controller image.
#[path = "helper/copy.rs"]
mod copy;
#[path = "helper/lease.rs"]
mod lease;
#[path = "helper/rehearse.rs"]
mod rehearse;

use lease::Keeper;
use prefixd::config::{BgpMode, OperationMode, Settings};
use serde::Deserialize;
use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};
use std::{
    io::{BufRead, Write},
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, timeout},
};
use uuid::Uuid;

// A controller can renew just after a repair lands, before its reply.
pub(super) const MIN_LEASE: u32 = 20;
type Result<T, E = &'static str> = std::result::Result<T, E>;
const INPUT: &str = "invalid upgrade helper input";
const DB: &str = "database not eligible for upgrade";
const CONFIG: &str = "upgrade configuration mismatch";
const SPEAKER: &str = "lease unavailable: speaker did not answer or is unsupported";

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    Rehearse {
        postgres: String,
        parent: PathBuf,
        controller: String,
    },
    Migrate {
        database: String,
    },
    Prepare,
    Hold,
    CopyName,
}

impl Command {
    pub(crate) async fn run(self) -> ExitCode {
        let result = match self {
            Self::Rehearse {
                postgres,
                parent,
                controller,
            } => rehearse::run(&postgres, &parent, &controller)
                .await
                .map(|_| ()),
            Self::Migrate { database } => rehearse::migrate(&database).await,
            Self::CopyName => copy::name(env!("CARGO_PKG_VERSION")).and_then(emit),
            Self::Prepare | Self::Hold => run(matches!(self, Self::Prepare)).await,
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::FAILURE
            }
        }
    }
}

fn emit(line: impl std::fmt::Display) -> Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|_| "caller closed")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    owner: String,
    lease: Option<lease::Lease>,
    copy_ms: u64,
    migration_ms: u64,
}

// A separate reader lets EOF release the fence even while SQL or an RPC waits.
// Tokio's blocking stdin adapter would keep runtime shutdown waiting on a pipe.
fn input() -> (mpsc::Receiver<String>, watch::Receiver<bool>) {
    let (tx, rx) = mpsc::channel(3);
    let (stop, stopped) = watch::channel(false);
    std::thread::spawn(move || {
        for line in std::io::stdin()
            .lock()
            .lines()
            .map_while(std::result::Result::ok)
        {
            if line == "ready" || tx.blocking_send(line).is_err() {
                break;
            }
        }
        stop.send_replace(true);
    });
    (rx, stopped)
}

async fn run(prepare: bool) -> Result<()> {
    let (mut lines, mut stopped) = input();
    let request: Request =
        serde_json::from_str(&lines.recv().await.ok_or(INPUT)?).map_err(|_| INPUT)?;
    let seconds = request.lease.as_ref().map(|l| l.seconds);
    let copy_time =
        lease::budget(request.copy_ms, request.migration_ms, seconds).inspect_err(|_| {
            eprintln!(
                "copy {} ms, migration {} ms",
                request.copy_ms, request.migration_ms
            );
        })?;
    let dir = std::env::var_os("PREFIXD_CONFIG_DIR")
        .map_or_else(|| PathBuf::from("/etc/prefixd"), PathBuf::from);
    let yaml = std::fs::read_to_string(dir.join("prefixd.yaml")).map_err(|_| CONFIG)?;
    let (settings, _) = Settings::from_yaml(&yaml).map_err(|_| CONFIG)?;
    if settings.bgp.mode != BgpMode::Rustbgpd
        || request.owner.is_empty()
        || (seconds.is_some()
            && (settings.mode != OperationMode::Enforced
                || settings.injection_lease_seconds() != seconds))
    {
        return Err(CONFIG);
    }
    let speaker = timeout(
        lease::READ,
        prefixd::bgp::speaker_factory(&settings.bgp, seconds),
    )
    .await
    .map_err(|_| SPEAKER)?
    .map_err(|_| SPEAKER)?;
    let leases = speaker.injection_leases().ok_or(SPEAKER)?;
    let keeper = request.lease.as_ref().map(|lease| Keeper {
        speaker: leases,
        owner: &request.owner,
        lease,
    });
    if prepare {
        if let Some(keeper) = keeper {
            keeper.prepare().await?;
        } else {
            check_unleased(leases, &request.owner).await?;
        }
        return emit("prepared");
    }
    let now = Instant::now();
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| INPUT)?
        .as_millis() as u64;
    let hold = keeper
        .as_ref()
        .map(|k| k.lease.limit(epoch_ms, now).map(|limit| (k, limit)))
        .transpose()?;
    let stop = stopped.clone();
    let mut plan = CopyPlan {
        owner: &request.owner,
        pop: &settings.pop,
        leased: hold.is_some(),
        copy_time,
        pending: None,
    };
    let result = tokio::select! {
        biased;
        _ = stopped.changed() => Ok(()),
        result = hold_and_copy(&mut plan, leases, hold, &mut lines, &stop) => result,
    };
    // Dropping the copy future on EOF or a failed lease watch closes the
    // socket too. Resolve a dispatched statement even on those paths.
    if let Some(attempt) = plan.pending {
        return attempt
            .resolve(result.err().unwrap_or("copy interrupted"), &mut lines)
            .await;
    }
    result
}

async fn check_unleased(leases: &dyn prefixd::bgp::InjectionLeases, owner: &str) -> Result<()> {
    if timeout(lease::READ, leases.observe_lease(owner))
        .await
        .map_err(|_| SPEAKER)?
        .map_err(|_| SPEAKER)?
        .is_some()
    {
        return Err("unexpected lease for unleased intent");
    }
    Ok(())
}

struct CopyPlan<'a> {
    owner: &'a str,
    pop: &'a str,
    leased: bool,
    copy_time: Duration,
    pending: Option<copy::Attempt>,
}

async fn hold_and_copy(
    plan: &mut CopyPlan<'_>,
    leases: &dyn prefixd::bgp::InjectionLeases,
    hold: Option<(&Keeper<'_>, Instant)>,
    lines: &mut mpsc::Receiver<String>,
    stop: &watch::Receiver<bool>,
) -> Result<()> {
    let options: PgConnectOptions = std::env::var("DATABASE_URL")
        .map_err(|_| DB)?
        .parse()
        .map_err(|_| DB)?;
    if options.get_database() != Some("prefixd") || options.get_username() != "prefixd" {
        return Err(DB);
    }
    let mut session = PgConnection::connect_with(&options)
        .await
        .map_err(copy::connection_error)?;
    emit("waiting")?;
    let key = prefixd::fence::fence_lock_key(plan.owner);
    timeout(
        Duration::from_secs(65),
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(key)
            .execute(&mut session),
    )
    .await
    .map_err(|_| "controller fence still held")?
    .map_err(copy::connection_error)?;
    emit("fenced")?;
    // The initial read, any renewal and the database guard share the handover budget.
    let required = timeout(lease::READ, async {
        let bytes = inspect(&mut session, plan).await?;
        if let Some((keeper, limit)) = hold {
            keeper.first(limit, stop).await?;
        } else {
            check_unleased(leases, plan.owner).await?;
        }
        copy::needed(bytes)
    })
    .await
    .map_err(|_| "lease unavailable: handover timed out")??;
    if hold.is_some() {
        emit("held")?;
    }
    let copy = copy_and_release(session, options, plan, required, lines);
    let watch = async {
        if let Some((keeper, limit)) = hold {
            keeper.watch(limit, stop).await?;
        }
        Ok(())
    };
    tokio::try_join!(copy, watch)?;
    Ok(())
}

#[derive(Deserialize)]
struct Snapshot {
    bindings: Vec<(String, Uuid)>,
    extras: Vec<String>,
    routes: Routes,
    database_bytes: u64,
    major: u32,
}
#[derive(Deserialize)]
struct Routes {
    pending_withdrawal: bool,
    enforced_diversion: bool,
    leased: u64,
    first_owner: Option<String>,
    last_owner: Option<String>,
}

async fn inspect(session: &mut PgConnection, plan: &CopyPlan<'_>) -> Result<u64> {
    let (owner, pop, leased) = (plan.owner, plan.pop, plan.leased);
    sqlx::raw_sql("SET search_path = pg_catalog; SET lock_timeout = '2s'")
        .execute(&mut *session)
        .await
        .map_err(|_| DB)?;
    let json: String = sqlx::query_scalar(super::database::READ)
        .fetch_one(session)
        .await
        .map_err(|_| DB)?;
    let snapshot: Snapshot = serde_json::from_str(&json).map_err(|_| DB)?;
    if !snapshot.extras.is_empty() || !matches!(snapshot.major, 16 | 18) {
        return Err(DB);
    }
    let [(bound_pop, target)] = snapshot.bindings.as_slice() else {
        return Err(DB);
    };
    let routes = snapshot.routes;
    if bound_pop != pop
        || prefixd::domain::controller_owner(pop, *target) != owner
        || leased != (routes.leased != 0)
        || (leased
            && (routes.first_owner.as_deref() != Some(owner)
                || routes.last_owner.as_deref() != Some(owner)))
    {
        return Err("owner mismatch or changed leased intent");
    }
    if routes.pending_withdrawal {
        return Err("pending withdrawal");
    }
    if routes.enforced_diversion {
        return Err("enforced diversion");
    }
    Ok(snapshot.database_bytes)
}

// Both identifiers are generated internally, never SQL supplied on stdin.
fn copy_sql(target: &str, source: &str) -> String {
    format!(
        "CREATE DATABASE \"{}\" TEMPLATE \"{}\" STRATEGY FILE_COPY",
        target.replace('"', "\"\""),
        source.replace('"', "\"\"")
    )
}

async fn space(lines: &mut mpsc::Receiver<String>, required: u64) -> Result<u64> {
    emit(format_args!("space {required}"))?;
    let line = timeout(lease::READ, lines.recv())
        .await
        .map_err(|_| INPUT)?
        .ok_or(INPUT)?;
    line.strip_prefix("space ")
        .ok_or(INPUT)?
        .parse()
        .map_err(|_| INPUT)
}

async fn copy_and_release(
    mut session: PgConnection,
    options: PgConnectOptions,
    plan: &mut CopyPlan<'_>,
    required: u64,
    lines: &mut mpsc::Receiver<String>,
) -> Result<()> {
    let free = space(lines, required).await?;
    let attempt = timeout(lease::READ, async {
        let mut attempt =
            copy::Attempt::prepare(&mut session, options, plan.copy_time, free, required).await?;
        // A writer outside the controller fence could have disconnected
        // while the host was checking the volume.
        attempt.needed = copy::needed(inspect(&mut session, plan).await?)?;
        if free < attempt.needed {
            eprintln!("{free} bytes free, {} bytes needed", attempt.needed);
            return Err("insufficient space for the database copy");
        }
        Ok(attempt)
    })
    .await
    .map_err(|_| "database recheck timed out")??;
    plan.pending
        .insert(attempt)
        .execute(&mut session, plan.copy_time)
        .await?;
    plan.pending = None;
    emit("copied")?;
    loop {
        tokio::select! {
            line = lines.recv() => {
                if line.as_deref() != Some("release") { return Err(INPUT); }
                session.close().await.map_err(copy::connection_error)?;
                return emit("released");
            }
            _ = tokio::time::sleep(lease::SAMPLE) => timeout(lease::READ, session.ping()).await.map_err(|_| copy::LOST)?.map_err(copy::connection_error)?,
        }
    }
}
