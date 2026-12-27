//! Internal ADR 051 operations. The host owns Docker and the persisted deadline.
//! `prepare`, `hold` and `watch` read one Request line; only the host can measure free
//! space in the PostgreSQL container. No Docker socket in the controller image.
#[path = "helper/clock.rs"]
mod clock;
#[path = "helper/copy.rs"]
mod copy;
#[path = "helper/lease.rs"]
mod lease;
#[path = "helper/rehearse.rs"]
mod rehearse;

use super::bridge::{HelperRequest, LeaseSpec, ObservedLease, ReportRequest, SpeakerReport};
use clock::Deadline;
use lease::Keeper;
use prefixd::config::{BgpMode, OperationMode, Settings};
use serde::Deserialize;
use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};
use std::{
    io::{BufRead, Write},
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{
    sync::{Mutex, mpsc},
    time::{Instant, timeout},
};

// A controller can renew just after a repair lands, before its reply.
pub(super) const MIN_LEASE: u32 = 20;
pub(super) const MAX_LEASE: u32 = 3600 - 240;
// ADR 051: 170 s of fixed work, including both session waits, plus one lease.
pub(super) const MEASURED_BUDGET_MS: u64 = (240 - 170) * 1000;
const LOST_FENCE: &str = "controller fence lost; do not start a controller";
const EARLY: &str = "caller closed or sent input before the copy completed";
pub(super) const DIAGNOSTIC: &str = "prefixd upgrade helper: ";
type Result<T, E = &'static str> = std::result::Result<T, E>;
const INPUT: &str = "invalid upgrade helper input";
const DB: &str = "database not eligible for upgrade";
const CONFIG: &str = "upgrade configuration mismatch";
const SPEAKER: &str = "lease unavailable: speaker did not answer or is unsupported";

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    Migrate { database: String },
    Prepare,
    Hold,
    Watch,
    Report,
}

impl Command {
    pub(crate) async fn run(self) -> ExitCode {
        let result = match self {
            Self::Migrate { database } => rehearse::migrate(&database).await,
            Self::Report => report().await,
            Self::Prepare | Self::Hold | Self::Watch => run(self).await,
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                eprintln!("{DIAGNOSTIC}{reason}");
                ExitCode::FAILURE
            }
        }
    }
}

pub(crate) fn copy_name() -> Result<String> {
    copy::name(super::plan::target_version())
}

pub(crate) fn boot_ms() -> Result<u64> {
    clock::now_ms()
}

pub(crate) async fn execute_rehearsal(
    postgres: &str,
    parent: &std::path::Path,
    controller: &str,
) -> Result<(String, u64, u64), &'static str> {
    rehearse::execute(postgres, parent, controller)
        .await
        .map(|rehearsal| (rehearsal.backup, rehearsal.copy_ms, rehearsal.migrate_ms))
}

pub(crate) async fn cleanup_rehearsal(
    postgres: &str,
    parent: &std::path::Path,
) -> Result<(), &'static str> {
    rehearse::cleanup(postgres, parent).await
}

pub(crate) fn has_rehearsal(parent: &std::path::Path) -> Result<bool, &'static str> {
    rehearse::has_rehearsal(parent)
}

fn emit(line: impl std::fmt::Display) -> Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|_| "caller closed")
}

fn lease_for(spec: &LeaseSpec) -> Result<lease::Lease> {
    Ok(lease::Lease {
        seconds: spec.seconds,
        incarnation: spec.incarnation.ok_or(INPUT)?,
        sequence: spec.sequence.ok_or(INPUT)?,
        boot_id: spec.boot_id,
        latest_boot_ms: spec.latest_boot_ms,
    })
}

async fn report() -> Result<()> {
    let mut lines = input();
    let line = timeout(lease::READ, lines.recv())
        .await
        .map_err(|_| INPUT)?
        .ok_or(INPUT)?;
    let request: ReportRequest = serde_json::from_str(&line).map_err(|_| INPUT)?;
    if request.owner.is_empty() {
        return Err(INPUT);
    }
    let dir = std::env::var_os("PREFIXD_CONFIG_DIR")
        .map_or_else(|| PathBuf::from("/etc/prefixd"), PathBuf::from);
    let yaml = std::fs::read_to_string(dir.join("prefixd.yaml")).map_err(|_| CONFIG)?;
    let (settings, _) = Settings::from_yaml(&yaml).map_err(|_| CONFIG)?;
    if settings.bgp.mode != BgpMode::Rustbgpd {
        return Err(CONFIG);
    }
    let seconds = settings.injection_lease_seconds();
    let speaker = timeout(
        lease::READ,
        prefixd::bgp::speaker_factory(&settings.bgp, seconds),
    )
    .await
    .map_err(|_| SPEAKER)?
    .map_err(|_| SPEAKER)?;
    let leases = speaker.injection_leases().ok_or(SPEAKER)?;
    let (leased_rules, unleased_rules, expired_rules) = inventory(
        speaker.as_ref(),
        &request.owner,
        request.check_intent.then_some(settings.pop.as_str()),
    )
    .await?;
    let boot_ms = clock::now_ms()?;
    let lease = timeout(lease::READ, leases.observe_lease(&request.owner))
        .await
        .map_err(|_| SPEAKER)?
        .map_err(|_| SPEAKER)?
        .map(|observation| ObservedLease {
            incarnation: observation.generation.incarnation,
            sequence: observation.generation.sequence,
            remaining_ms: observation.remaining_ms,
        });
    let report = SpeakerReport {
        lease,
        boot_ms,
        leased_rules,
        unleased_rules,
        expired_rules,
    };
    let encoded = serde_json::to_string(&report).map_err(|_| INPUT)?;
    emit(format_args!("report {encoded}"))
}

// A separate reader lets EOF release the fence even while SQL or an RPC waits.
// Tokio's blocking stdin adapter would keep runtime shutdown waiting on a pipe.
type Lines = mpsc::Receiver<String>;

fn input() -> Lines {
    let (tx, rx) = mpsc::channel(3);
    std::thread::spawn(move || {
        for line in std::io::stdin()
            .lock()
            .lines()
            .map_while(std::result::Result::ok)
        {
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    rx
}

// A single ordered queue: a later ready or EOF cannot cancel an unlock.
async fn before_input<T>(lines: &mut Lines, task: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::select! {
        biased;
        _ = lines.recv() => Err(EARLY),
        result = task => result,
    }
}

async fn run(command: Command) -> Result<()> {
    let mut lines = input();
    let line = timeout(lease::READ, lines.recv())
        .await
        .map_err(|_| INPUT)?
        .ok_or(INPUT)?;
    let request: HelperRequest = serde_json::from_str(&line).map_err(|_| INPUT)?;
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
    if matches!(command, Command::Prepare) {
        match &request.lease {
            Some(spec) => {
                let observed = lease::discover(leases, &request.owner, spec.seconds).await?;
                emit("prepared")?;
                return emit(format_args!(
                    "generation {} {} {}",
                    observed.generation.incarnation,
                    observed.generation.sequence,
                    observed.remaining_ms
                ));
            }
            None => {
                check_unleased(speaker.as_ref(), &request.owner).await?;
                return emit("prepared");
            }
        }
    }
    let lease = request.lease.as_ref().map(lease_for).transpose()?;
    let keeper = lease.as_ref().map(|lease| Keeper {
        speaker: leases,
        owner: &request.owner,
        lease,
    });
    let options: PgConnectOptions = std::env::var("DATABASE_URL")
        .map_err(|_| DB)?
        .parse()
        .map_err(|_| DB)?;
    if options.get_database() != Some("prefixd") || options.get_username() != "prefixd" {
        return Err(DB);
    }
    let limit = match &keeper {
        Some(k) => k.lease.limit()?,
        None => Deadline::Local(Instant::now() + Duration::from_secs(600)),
    };
    if matches!(command, Command::Watch) {
        let keeper = keeper.as_ref().ok_or(INPUT)?;
        return resume(keeper, &settings.pop, limit, &options, &mut lines).await;
    }
    let mut plan = CopyPlan {
        owner: &request.owner,
        pop: &settings.pop,
        leased: keeper.is_some(),
        copy_time,
        pending: None,
        dispatched: false,
    };
    let result = tokio::select! {
        biased;
        expired = limit.expired() => expired,
        result = hold_and_copy(&mut plan, speaker.as_ref(), keeper.as_ref(), limit, options, &mut lines) => result,
    };
    // Dropping the copy future on EOF or a failed lease watch closes the
    // socket too. Resolve a dispatched statement even on those paths.
    if let Some(attempt) = plan.pending.take() {
        return attempt
            .resolve(result.err().unwrap_or("copy interrupted"))
            .await;
    }
    if result.is_err()
        && let Some(line) = plan.undispatched_error()
    {
        let _ = emit(line);
    }
    result
}

async fn inventory(
    speaker: &dyn prefixd::bgp::FlowSpecAnnouncer,
    owner: &str,
    check_pop: Option<&str>,
) -> Result<(u64, u64, u64)> {
    let reader = speaker.reader().ok_or(SPEAKER)?;
    let blackhole = speaker.blackhole().ok_or(SPEAKER)?;
    let (flows, routes) = timeout(lease::READ, async {
        tokio::try_join!(reader.list_active(), blackhole.list_blackholes())
    })
    .await
    .map_err(|_| SPEAKER)?
    .map_err(|_| SPEAKER)?;
    if let Some(pop) = check_pop {
        // Read after the speaker: equal counts can hide an unknown route
        // paired with a missing one. Reports during recovery need no database.
        let keys = timeout(lease::READ, leased_keys(pop, owner))
            .await
            .map_err(|_| DB)??;
        if flows
            .iter()
            .any(|r| r.owner == owner && !keys.contains(&r.nlri_hash()))
            || routes
                .routes
                .iter()
                .any(|r| r.owner() == owner && !keys.contains(&r.prefix().to_string()))
        {
            return Err(
                "The speaker has leased rules not in the database. Reconcile them before upgrading.",
            );
        }
    }
    let leased = flows.iter().filter(|r| r.owner == owner).count()
        + routes.routes.iter().filter(|r| r.owner() == owner).count();
    let unleased = flows.iter().filter(|r| r.owner.is_empty()).count()
        + routes
            .routes
            .iter()
            .filter(|r| r.owner().is_empty())
            .count();
    let expired = routes.expired.iter().filter(|r| r.owner() == owner).count();
    Ok((leased as u64, unleased as u64, expired as u64))
}

async fn leased_keys(pop: &str, owner: &str) -> Result<std::collections::HashSet<String>> {
    use prefixd::domain::{FlowSpecNlri, MatchCriteria};

    // The source schema predates the current Repository row projection.
    let url = std::env::var("DATABASE_URL").map_err(|_| DB)?;
    let mut session = PgConnection::connect(&url).await.map_err(|_| DB)?;
    let rows: Vec<(bool, String)> = sqlx::query_as(
        "SELECT action_type = 'blackhole', match_json FROM public.mitigations
         WHERE pop = $1 AND status IN ('active','escalated') AND origin_mode IS DISTINCT FROM 'dry-run'
         AND CASE WHEN action_type = 'blackhole' THEN action_params_json::jsonb -> 'blackhole' ->> 'owner'
                  ELSE action_params_json::jsonb ->> 'injection_owner' END = $2"
    ).bind(pop).bind(owner).fetch_all(&mut session).await.map_err(|_| DB)?;
    rows.into_iter()
        .map(|(blackhole, text)| {
            let criteria: MatchCriteria = serde_json::from_str(&text).map_err(|_| DB)?;
            Ok(if blackhole {
                criteria.dst_prefix
            } else {
                FlowSpecNlri::from(&criteria).compute_hash()
            })
        })
        .collect()
}

async fn check_unleased(speaker: &dyn prefixd::bgp::FlowSpecAnnouncer, owner: &str) -> Result<()> {
    // After the last withdrawal a live generation can outlast all its rules.
    if inventory(speaker, owner, None).await?.0 != 0 {
        return Err("speaker has leased rules not in the database");
    }
    Ok(())
}

struct CopyPlan<'a> {
    owner: &'a str,
    pop: &'a str,
    leased: bool,
    copy_time: Duration,
    pending: Option<copy::Attempt>,
    dispatched: bool,
}

impl CopyPlan<'_> {
    fn undispatched_error(&self) -> Option<&'static str> {
        (!self.dispatched && self.pending.is_none()).then_some("not copied")
    }
}

async fn resume(
    keeper: &Keeper<'_>,
    pop: &str,
    limit: Deadline,
    options: &PgConnectOptions,
    lines: &mut Lines,
) -> Result<()> {
    before_input(lines, async {
        timeout(lease::READ, async {
            keeper
                .first(limit, async {
                    let mut db = PgConnection::connect_with(options)
                        .await
                        .map_err(copy::connection_error)?;
                    inspect(&mut db, keeper.owner, pop, true, false).await?;
                    Ok(())
                })
                .await
        })
        .await
        .map_err(|_| "lease unavailable: resume timed out")?
    })
    .await?;
    emit("watching")?;
    watch_until_ready(lines, keeper.watch(limit, None)).await
}

async fn watch_until_ready(
    lines: &mut Lines,
    watch: impl Future<Output = Result<()>>,
) -> Result<()> {
    tokio::select! {
        biased;
        line = lines.recv() => match line.as_deref() {
            None | Some("ready") => Ok(()),
            _ => Err(INPUT),
        },
        result = watch => result,
    }
}

fn same_backend(held: bool, backend_start: Option<i64>, expected: i64) -> bool {
    held && backend_start == Some(expected)
}

struct Fence {
    key: i64,
    pid: i32,
    backend_start: i64,
    options: PgConnectOptions,
    released: AtomicBool,
    probe: Mutex<PgConnection>,
}

impl Fence {
    // During FILE_COPY the owning session cannot answer a second query.
    // Observe its exact granted bigint lock from postgres, not the template.
    // A persistent probe avoids a new handshake on every renewal check.
    async fn confirm(&self) -> Result<()> {
        if self.released.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut db = self.probe.lock().await;
        let (held, backend_start): (bool, Option<i64>) = sqlx::query_as(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
             WHERE pid = $1 AND locktype = 'advisory' AND granted AND mode = 'ExclusiveLock'
             AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = 'prefixd')
             AND objsubid = 1 AND classid::bigint = $2 AND objid::bigint = $3),
             (SELECT (extract(epoch FROM backend_start) * 1000000)::bigint
              FROM pg_catalog.pg_stat_activity WHERE pid = $1)",
        )
        .bind(self.pid)
        .bind((self.key >> 32) & 0xffff_ffff)
        .bind(self.key & 0xffff_ffff)
        .fetch_one(&mut *db)
        .await
        .map_err(|_| LOST_FENCE)?;
        if same_backend(held, backend_start, self.backend_start)
            || self.released.load(Ordering::Relaxed)
        {
            Ok(())
        } else {
            Err(LOST_FENCE)
        }
    }

    async fn release(&self, mut session: PgConnection) -> Result<()> {
        // Spend at most one second of the three seconds of handoff slack.
        let unlocked: bool = timeout(
            Duration::from_secs(1),
            sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
                .bind(self.key)
                .fetch_one(&mut session),
        )
        .await
        .map_err(|_| LOST_FENCE)?
        .map_err(|_| LOST_FENCE)?;
        if !unlocked {
            return Err(LOST_FENCE);
        }
        drop(session);
        self.released.store(true, Ordering::Relaxed);
        emit("released")
    }
}

async fn ping(session: &mut PgConnection) -> Result<()> {
    timeout(lease::READ, session.ping())
        .await
        .map_err(|_| LOST_FENCE)?
        .map_err(|_| LOST_FENCE)
}

async fn hold_and_copy(
    plan: &mut CopyPlan<'_>,
    speaker: &dyn prefixd::bgp::FlowSpecAnnouncer,
    keeper: Option<&Keeper<'_>>,
    limit: Deadline,
    options: PgConnectOptions,
    lines: &mut Lines,
) -> Result<()> {
    let key = prefixd::fence::fence_lock_key(plan.owner);
    let (mut session, required, pid, backend_start, probe, stop_until) =
        before_input(lines, async {
            // A killed client cannot cancel pg_advisory_lock. Without server-side
            // disconnect checks the waiter survives until the old controller stops,
            // blocking admission of the next upgrade while that controller runs.
            let fence = options.clone().options([
                ("client_connection_check_interval", "250ms"),
                ("statement_timeout", "80s"),
            ]);
            let mut session = timeout(lease::READ, PgConnection::connect_with(&fence))
                .await
                .map_err(|_| DB)?
                .map_err(copy::connection_error)?;
            // Authenticate before the host stops the old controller, not between
            // the first renewal and the first watch sample.
            let probe = timeout(
                lease::READ,
                PgConnection::connect_with(&options.clone().database("postgres")),
            )
            .await
            .map_err(|_| LOST_FENCE)?
            .map_err(|_| LOST_FENCE)?;
            let stop_until = Instant::now() + super::runtime::STOP_LIMIT;
            emit("waiting")?;
            timeout(
                Duration::from_secs(80),
                sqlx::query("SELECT pg_advisory_lock($1)")
                    .bind(key)
                    .execute(&mut session),
            )
            .await
            .map_err(|_| "controller fence still held")?
            .map_err(copy::connection_error)?;
            emit("fenced")?;
            timeout(lease::READ, async {
                let required = copy::needed(
                    inspect(&mut session, plan.owner, plan.pop, plan.leased, true).await?,
                )?;
                if let Some(k) = keeper {
                    k.first(limit, ping(&mut session)).await?;
                } else {
                    check_unleased(speaker, plan.owner).await?;
                }
                let (pid, backend_start): (i32, i64) = sqlx::query_as(
                    "SELECT pid, (extract(epoch FROM backend_start) * 1000000)::bigint
                 FROM pg_catalog.pg_stat_activity WHERE pid = pg_backend_pid()",
                )
                .fetch_one(&mut session)
                .await
                .map_err(|_| LOST_FENCE)?;
                Ok((session, required, pid, backend_start, probe, stop_until))
            })
            .await
            .map_err(|_| "lease unavailable: handover timed out")?
        })
        .await?;
    let fence = Fence {
        key,
        pid,
        backend_start,
        options,
        released: AtomicBool::new(false),
        probe: Mutex::new(probe),
    };
    if keeper.is_some() {
        emit("held")?;
    }
    let watch = async {
        if let Some(k) = keeper {
            k.watch(limit, Some(&fence)).await?;
        }
        Ok(())
    };
    tokio::pin!(watch);
    // Suspend dispatch during unlock. Keep in-flight read/repair history
    // across the handoff, rather than starting a second independent watcher.
    let (release, watching) = {
        let exchange = copy_and_wait(
            &mut session,
            &fence.options,
            plan,
            required,
            limit,
            lines,
            stop_until,
        );
        tokio::pin!(exchange);
        tokio::select! {
            biased;
            result = &mut exchange => (result?, true),
            result = &mut watch => {
                result?;
                (exchange.await?, false)
            }
        }
    };
    if release {
        fence.release(session).await?;
        if watching {
            return watch_until_ready(lines, watch).await;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Snapshot {
    bindings: Vec<super::database::Binding>,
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

async fn inspect(
    session: &mut PgConnection,
    owner: &str,
    pop: &str,
    leased: bool,
    copying: bool,
) -> Result<u64> {
    sqlx::raw_sql("SET search_path = pg_catalog; SET lock_timeout = '2s'")
        .execute(&mut *session)
        .await
        .map_err(|_| DB)?;
    let read_sql = super::database::read();
    let json: String = sqlx::query_scalar(read_sql)
        .fetch_one(session)
        .await
        .map_err(|_| DB)?;
    let snapshot: Snapshot = serde_json::from_str(&json).map_err(|_| DB)?;
    if (copying && !snapshot.extras.is_empty()) || !matches!(snapshot.major, 16 | 18) {
        return Err(DB);
    }
    let [(bound_pop, target, _)] = snapshot.bindings.as_slice() else {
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

async fn space(lines: &mut Lines, required: u64, not_before: Instant) -> Result<u64> {
    emit(format_args!("space {required}"))?;
    let until = not_before.max(Instant::now()) + lease::READ;
    let line = tokio::time::timeout_at(until, lines.recv())
        .await
        .map_err(|_| "database space reply timed out")?
        .ok_or(INPUT)?;
    line.strip_prefix("space ")
        .ok_or(INPUT)?
        .parse()
        .map_err(|_| INPUT)
}

async fn wait_with_ping<T>(session: &mut PgConnection, task: impl Future<Output = T>) -> Result<T> {
    tokio::pin!(task);
    loop {
        tokio::select! {
            biased;
            result = &mut task => return Ok(result),
            _ = tokio::time::sleep(lease::SAMPLE) => ping(session).await?,
        }
    }
}

async fn release_input<T>(wait: impl Future<Output = Result<T>>) -> Result<T> {
    timeout(Duration::from_secs(10), wait)
        .await
        .map_err(|_| "release timed out")?
}

async fn copy_permission(lines: &mut Lines) -> Result<()> {
    let until = Instant::now() + lease::READ;
    match tokio::time::timeout_at(until, lines.recv()).await {
        Ok(Some(line)) if line == "copy" => Ok(()),
        Ok(None) => Err(EARLY),
        Ok(Some(_)) => Err(EARLY),
        Err(_) => Err("copy permission timed out"),
    }
}

async fn copy_and_wait(
    session: &mut PgConnection,
    options: &PgConnectOptions,
    plan: &mut CopyPlan<'_>,
    required: u64,
    limit: Deadline,
    lines: &mut Lines,
    stop_until: Instant,
) -> Result<bool> {
    // The fence can pass before `compose stop` returns to the host.
    let free = wait_with_ping(session, space(lines, required, stop_until)).await??;
    let needed = before_input(lines, async {
        timeout(lease::READ, async {
            // A writer outside the controller fence could have disconnected
            // while the host was checking the volume.
            let needed =
                copy::needed(inspect(session, plan.owner, plan.pop, plan.leased, true).await?)?;
            if free < needed {
                eprintln!("{free} bytes free, {needed} bytes needed");
                return Err("insufficient space for the database copy");
            }
            Ok(needed)
        })
        .await
        .map_err(|_| "database recheck timed out")?
    })
    .await?;
    emit("copy ready")?;
    wait_with_ping(session, copy_permission(lines)).await??;
    #[cfg(all(debug_assertions, feature = "test-utils"))]
    if std::env::var("PREFIXD_UPDATE_COPY_FAULT").as_deref() == Ok("before-create") {
        return Err("database copy failed before dispatch");
    }
    let copy_time = copy::bounded(plan.copy_time, limit.left()?)?;
    let attempt = timeout(
        lease::READ,
        copy::Attempt::prepare(session, options.clone(), copy_time, free, needed),
    )
    .await
    .map_err(|_| "database copy preparation timed out")??;
    plan.dispatched = true;
    plan.pending = Some(attempt);
    let outcome = before_input(lines, async {
        let attempt = plan.pending.as_mut().ok_or(INPUT)?;
        attempt.execute(session, copy_time).await
    })
    .await;
    outcome?;
    plan.pending = None;
    emit("copied")?;
    let wait = wait_with_ping(session, lines.recv());
    let line = release_input(wait).await?;
    match line.as_deref() {
        Some("release") => Ok(true),
        None | Some("ready") => Ok(false),
        _ => Err(INPUT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test(start_paused = true)]
    async fn space_reply_accounts_for_the_outstanding_stop_only_once() {
        let (tx, mut lines) = mpsc::channel(1);
        let stop_until = Instant::now() + Duration::from_secs(8);
        let reply = async {
            tokio::time::sleep_until(stop_until).await;
            tx.send("space 4200".into()).await.unwrap();
        };
        let (free, ()) = tokio::join!(space(&mut lines, 1000, stop_until), reply);
        assert_eq!(free, Ok(4200));
        assert_eq!(
            space(&mut lines, 1000, stop_until).await,
            Err("database space reply timed out")
        );
        assert_eq!(stop_until.elapsed(), lease::READ);
        drop(tx);
        assert_eq!(space(&mut lines, 1000, stop_until).await, Err(INPUT));
        assert_eq!(stop_until.elapsed(), lease::READ);
    }

    #[tokio::test(start_paused = true)]
    async fn copied_release_is_bounded_with_leases_too() {
        let started = Instant::now();
        let wait = std::future::pending::<Result<Option<String>>>();
        let result = release_input(wait).await;
        assert_eq!(result, Err("release timed out"));
        assert_eq!(started.elapsed(), Duration::from_secs(10));
    }

    #[test]
    fn fenced_snapshot_reads_the_registered_speaker_binding() {
        let target = Uuid::nil();
        let snapshot: Snapshot = serde_json::from_value(serde_json::json!({
            "bindings": [["east", target, ["rustbgpd", "unix:///run/grpc.sock", "default"]]],
            "extras": [], "major": 16, "database_bytes": 1024,
            "routes": {"pending_withdrawal": false, "enforced_diversion": false, "leased": 0}
        }))
        .unwrap();
        let [(pop, id, _)] = snapshot.bindings.as_slice() else {
            panic!("expected one binding");
        };
        assert_eq!((pop.as_str(), *id), ("east", target));
    }

    #[test]
    fn fence_probe_compares_backend_start() {
        assert!(same_backend(true, Some(42), 42));
        assert!(!same_backend(true, Some(41), 42));
        assert!(!same_backend(true, None, 42));
        assert!(!same_backend(false, Some(42), 42));
    }

    #[test]
    fn undispatched_copy_failure_reports_not_copied() {
        let mut plan = CopyPlan {
            owner: "owner",
            pop: "pop",
            leased: false,
            copy_time: Duration::ZERO,
            pending: None,
            dispatched: false,
        };
        // A failure before dispatch is a known negative result; after dispatch
        // the outcome belongs to resolve and must never become "not copied".
        assert_eq!(plan.undispatched_error(), Some("not copied"));
        plan.dispatched = true;
        assert_eq!(plan.undispatched_error(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn copy_permission_requires_explicit_copy() {
        let (tx, mut lines) = mpsc::channel(1);
        tx.send("release".into()).await.unwrap();
        assert_eq!(copy_permission(&mut lines).await, Err(EARLY));

        let (tx, mut lines) = mpsc::channel(1);
        drop(tx);
        assert_eq!(copy_permission(&mut lines).await, Err(EARLY));

        let (tx, mut lines) = mpsc::channel(1);
        tx.send("copy".into()).await.unwrap();
        assert_eq!(copy_permission(&mut lines).await, Ok(()));

        let (_tx, mut lines) = mpsc::channel(1);
        let started = Instant::now();
        assert_eq!(
            copy_permission(&mut lines).await,
            Err("copy permission timed out")
        );
        assert_eq!(started.elapsed(), lease::READ);
    }
}
