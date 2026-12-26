#![forbid(unsafe_code)]
#![deny(clippy::allow_attributes_without_reason)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;

use prefixd::AppState;
use prefixd::api::create_router;
use prefixd::auth::create_auth_layer;
use prefixd::bgp::speaker_factory;
use prefixd::config::{AppConfig, AuthMode};
use prefixd::db;
use prefixd::fence;
use prefixd::observability::init_tracing;
use prefixd::scheduler::ReconciliationLoop;
use sqlx::Connection;
use sqlx::postgres::PgConnectOptions;
use std::str::FromStr;

#[derive(Parser)]
#[command(
    name = "prefixd",
    version,
    about = "BGP FlowSpec routing policy daemon"
)]
struct Cli {
    /// Path to config directory
    #[arg(short, long, default_value = "/etc/prefixd")]
    config: PathBuf,

    /// Override listen address
    #[arg(long)]
    listen: Option<String>,

    /// Adopt legacy state on its original speaker target, audit and exit without connecting
    #[arg(long)]
    adopt_legacy_speaker: bool,

    /// Retire unexpired dry-run mitigations locally, audit and exit without connecting
    #[arg(long, conflicts_with = "adopt_legacy_speaker")]
    retire_dry_run_intent: bool,

    /// Validate configuration and exit without connecting to PostgreSQL or the speaker
    #[arg(
        long,
        conflicts_with_all = ["adopt_legacy_speaker", "retire_dry_run_intent"]
    )]
    check: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();

    if cli.check {
        let check = prefixd::config::AppConfig::check(&cli.config);
        for key in &check.unknown_keys {
            eprintln!("{key}");
        }
        for warning in &check.warnings {
            eprintln!("{warning}");
        }
        if std::env::var_os(prefixd::config::REMOVED_TOKEN_ENV).is_some() {
            eprintln!(
                "{} is set but no longer read: the shared bearer token was removed; remove it from the controller's environment and use API tokens",
                prefixd::config::REMOVED_TOKEN_ENV
            );
        }
        if check.is_ok() {
            println!("{}", check.summary());
            for source in &check.open_attacks {
                println!("{source}");
            }
            for skipped in prefixd::config::CHECK_SKIPPED {
                println!("skipped: {skipped}");
            }
            return Ok(());
        }
        // One error per line, already naming its file, in startup's redacted text.
        for error in &check.errors {
            eprintln!("{error}");
        }
        std::process::exit(1);
    }

    // Load config
    let mut config = AppConfig::load(&cli.config)?;

    // Init logging
    init_tracing(
        config.settings.observability.log_format,
        &config.settings.observability.log_level,
    );
    tracing::info!(
        pop = %config.settings.pop,
        mode = ?config.settings.mode,
        "starting prefixd"
    );
    tracing::info!(alerting_source = config.alerting_source, "loaded alerting");

    for unknown in &config.unknown_keys {
        tracing::warn!(
            file = %unknown.file,
            key = %unknown.key,
            "unknown configuration key ignored"
        );
    }
    for warning in &config.warnings {
        tracing::warn!("{warning}");
    }
    prefixd::config::warn_removed_token_env();
    prefixd::observability::init_metrics(&config.settings.pop);
    // Refuse what `--check` refuses before opening the database, so a bad edit
    // fails fast instead of after a speaker connection. Maintenance commands
    // neither serve nor connect to the speaker, so they skip it.
    if !cli.adopt_legacy_speaker && !cli.retire_dry_run_intent {
        let errors = config.preflight_errors(&cli.config);
        anyhow::ensure!(errors.is_empty(), "{}", errors.join("\n"));
    }

    // Init database
    // DATABASE_URL env var takes precedence over config file
    let connection_string = config.settings.storage.database_url()?;
    tracing::info!("initializing PostgreSQL database");

    let pool = db::init_postgres_pool(&connection_string).await?;
    let repo: Arc<dyn db::RepositoryTrait> = Arc::new(db::Repository::new(pool.clone()));

    let fence_options = PgConnectOptions::from_str(&connection_string)?;
    // Bind before even connecting: configuration changes must not redirect old intent.
    let target = prefixd::domain::SpeakerTarget::from_config(&config.settings.bgp)?;
    // Adoption writes during registration, so it takes the fence first. A target
    // that was never registered has no owner a controller could be holding.
    let mut maintenance_fence = None;
    if cli.adopt_legacy_speaker
        && let Some(target_id) = repo.registered_speaker_target_id(&target).await?
    {
        let owner = prefixd::domain::controller_owner(&config.settings.pop, target_id);
        maintenance_fence = Some(fence::acquire_for_maintenance(&fence_options, &owner).await?);
    }
    let binding = repo
        .register_speaker_target(&config.settings.pop, &target, cli.adopt_legacy_speaker)
        .await?;
    if cli.adopt_legacy_speaker {
        if let Some(session) = maintenance_fence {
            let _ = session.close().await;
        }
        tracing::info!("speaker ownership adoption complete; no speaker connection attempted");
        return Ok(());
    }
    if cli.retire_dry_run_intent {
        maintenance_fence =
            Some(fence::acquire_for_maintenance(&fence_options, &binding.owner()).await?);
    }
    // Rows from before origin tracking take this startup's mode; upgrade without changing mode.
    let tagged = repo
        .tag_unknown_origin(&config.settings.pop, config.settings.mode)
        .await?;
    if tagged > 0 {
        tracing::warn!(
            tagged,
            origin_mode = config.settings.mode.as_str(),
            "tagged live mitigations of unknown origin with the startup mode"
        );
    }
    if cli.retire_dry_run_intent {
        let retired = prefixd::domain::retire_dry_run_intent(
            repo.as_ref(),
            &config.settings.pop,
            Some(&binding),
        )
        .await?;
        if let Some(session) = maintenance_fence {
            let _ = session.close().await;
        }
        tracing::info!(
            retired,
            "dry-run intent retired locally; no speaker connection attempted"
        );
        return Ok(());
    }
    if config.settings.mode == prefixd::config::OperationMode::Enforced {
        prefixd::domain::check_enforced_startup(repo.as_ref(), &config.settings.pop).await?;
    }
    // Fence before any speaker connection: without the lock, run in standby (ADR 042).
    let owner = binding.owner();
    let startup_config_sources = config.take_startup_sources();
    let inventory = Arc::new(config.inventory);
    let (controller_fence, starting) = fence::start_controller(
        fence_options,
        &owner,
        &config.settings.safelist.prefixes,
        repo.clone(),
        inventory.clone(),
        fence::POLL_INTERVAL,
        fence::CHECK_INTERVAL,
    )
    .await?;
    if !controller_fence.is_active() {
        tracing::warn!(owner = %owner, "another controller holds this POP's fence; starting in standby");
    } else {
        tracing::info!(owner = %owner, "controller fence acquired");
    }
    let blackhole = &config.settings.blackhole;
    let leased_flowspec = config
        .settings
        .bgp
        .rustbgpd
        .as_ref()
        .is_some_and(|rustbgpd| rustbgpd.leased_flowspec);
    let lease_seconds = ((blackhole.enabled && blackhole.leased) || leased_flowspec)
        .then_some(blackhole.lease_seconds);
    let announcer: Arc<dyn prefixd::bgp::FlowSpecAnnouncer> =
        Arc::new(fence::FencedAnnouncer::new(
            speaker_factory(&config.settings.bgp, lease_seconds).await?,
            controller_fence.clone(),
        ));

    prefixd::bgp::check_vpn_startup(
        &config.settings.bgp,
        &config.settings.pop,
        announcer.as_ref(),
        repo.as_ref(),
    )
    .await?;

    // Rules the guardrails or the selected speaker would refuse fail startup,
    // in dry-run and enforced modes alike (ADR 028), as do blackhole steps the
    // settings or the lease gate refuse (ADR 027).
    let playbook_errors = config
        .playbooks
        .check_limits(&config.settings, announcer.capabilities())
        .refused;
    if !playbook_errors.is_empty() {
        anyhow::bail!("playbooks.yaml: {}", playbook_errors.join("; "));
    }
    config.playbooks.log_warnings(&config.settings, &inventory);
    // Recover a live generation before admitting leased writes (ADR 027).
    let lease = if let Some(seconds) = lease_seconds {
        let keeper = prefixd::domain::LeaseKeeper::new(owner.clone(), seconds)
            .with_reconcile_interval(config.settings.timers.reconciliation_interval_seconds)
            .with_fence(controller_fence.clone());
        // RenewLease is a speaker mutation, so dry-run never renews: leased
        // routes left by an enforced run lapse within one lease.
        let keeper = Arc::new(
            if config.settings.mode == prefixd::config::OperationMode::Enforced {
                keeper
            } else {
                keeper.without_renewal()
            },
        );
        let leases = announcer.injection_leases().ok_or_else(|| {
            anyhow::anyhow!(
                "configured injection leases (blackhole.leased or bgp.rustbgpd.leased_flowspec) \
                 require a speaker that provides them; {} does not",
                announcer.backend()
            )
        })?;
        keeper.recover(leases).await.map_err(|error| {
            anyhow::anyhow!("injection lease recovery failed for owner {owner}: {error}")
        })?;
        tracing::info!(owner = %owner, generation = ?keeper.generation(),
            "injection lease recovered");
        Some(keeper)
    } else {
        None
    };
    prefixd::guardrails::check_blackhole_startup(
        &config.settings,
        announcer.as_ref(),
        repo.as_ref(),
    )
    .await?;
    let lease_rows = prefixd::guardrails::check_lease_startup_snapshot(
        &config.settings,
        announcer.as_ref(),
        repo.as_ref(),
        &owner,
    )
    .await?;
    // Renewal starts before the port opens and the ready record: it writes
    // nothing to the database, and it keeps leased rules alive through starts
    // that fail later, for example on a busy port.
    let lease_task = lease.as_ref().and_then(|keeper| {
        prefixd::domain::start_lease_renewals_from_rows(
            keeper.clone(),
            announcer.clone(),
            &lease_rows,
        )
    });
    // The snapshot only seeds renewal; do not hold every active row for the
    // life of the process.
    drop(lease_rows);
    if lease_task.is_some()
        && let Some(keeper) = &lease
    {
        keeper.first_renewal(Duration::from_secs(2)).await;
    }
    let blackhole_lease = announcer.capabilities().blackhole_lease;
    prefixd::observability::metrics::update_speaker_metrics(announcer.as_ref());
    let detector_unleased =
        prefixd::guardrails::detector_unleased(&config.settings, blackhole_lease);
    prefixd::observability::metrics::BLACKHOLE_DETECTOR_UNLEASED
        .set(f64::from(u8::from(detector_unleased)));
    if detector_unleased {
        tracing::warn!(
            detector_sources = ?config.settings.blackhole.detector_sources,
            "enforced detector blackholes run without the rustbgpd injection lease; \
             if prefixd stops while the speaker runs, they stay announced until prefixd returns or an operator withdraws them"
        );
    }

    // Build app state from the exact bytes startup loaded; the constructor
    // drops those bytes once their revisions are made.
    let state = AppState::with_loaded_config(
        config.settings.clone(),
        Arc::unwrap_or_clone(inventory),
        config.playbooks,
        repo.clone(),
        announcer.clone(),
        cli.config.clone(),
        Some(pool.clone()),
        startup_config_sources,
    )?
    .with_speaker_binding(binding)?
    .with_fence(controller_fence)?
    .with_observation_repo(Arc::new(db::Repository::new(db::observation_pool(
        &connection_string,
    )?)))?;
    let state = match lease {
        Some(lease) => state.with_lease(lease)?,
        None => state,
    };

    // Recover durable diversion obligations before accepting manual mutations.
    prefixd::scrubber::ScrubberController::check_startup(&state).await?;

    // Every check has passed. Open the port, load the certificate and record
    // that this controller is ready, in this order: a start that could never
    // answer leaves no record. Everything that writes to the database or changes
    // routes starts after it. Connections wait in the listener's queue until the
    // server accepts them. A standby goes on without a record: until its takeover
    // it only answers reads and sign-ins and removes expired sign-ins.
    let listen = cli
        .listen
        .unwrap_or_else(|| config.settings.http.listen.clone());
    let (listener, acceptor) = open_listener(
        &listen,
        config.settings.http.tls.as_ref(),
        config.settings.http.auth.mode == AuthMode::Mtls,
    )
    .await
    .with_context(|| format!("cannot open the HTTP listener on {listen}"))?;
    let fence_task = starting.ready().await?;

    let scrubber = state
        .settings
        .scrubber
        .enabled
        .then(|| tokio::spawn(prefixd::scrubber::ScrubberController::run(state.clone())));

    // Create auth layer for session-based auth
    let secure_cookies = config.settings.http.secure_cookies();
    tracing::info!(secure_cookies, "session cookies");
    let auth_layer = create_auth_layer(
        pool,
        repo.clone(),
        config.settings.http.auth.clone(),
        secure_cookies,
    )
    .await;

    tokio::spawn(prefixd::scheduler::run_withdrawal_observer(state.clone()));
    tokio::spawn(prefixd::api::handlers::run_observer(state.clone()));
    tokio::spawn(prefixd::scheduler::run_incident_evaluator(state.clone()));
    let attacks = tokio::spawn(prefixd::scheduler::run_open_attacks(state.clone()));
    let renewals = tokio::spawn(prefixd::scheduler::run_attack_renewals(state.clone()));

    // Start reconciliation loop
    let reconciler = ReconciliationLoop::new(
        repo,
        announcer,
        config.settings.timers.reconciliation_interval_seconds,
        state.is_dry_run(),
        state.fence.clone(),
    )
    .with_ws_broadcast(state.ws_broadcast.clone())
    .with_alerting(state.alerting.clone())
    .with_app_state(state.clone());

    let shutdown_rx = state.subscribe_shutdown();
    let reconciler_task = tokio::spawn(async move {
        reconciler.run(shutdown_rx).await;
    });

    let tasks = supervised_tasks(
        attacks,
        renewals,
        reconciler_task,
        fence_task,
        lease_task,
        scrubber,
    );

    let router = create_router(state.clone(), auth_layer);
    let server = serve(listener, acceptor, router, state.clone());
    serve_with_supervision(server, tasks, || state.is_shutting_down()).await?;
    tracing::info!("graceful shutdown complete");

    Ok(())
}

fn supervised_tasks(
    attacks: tokio::task::JoinHandle<()>,
    renewals: tokio::task::JoinHandle<()>,
    reconciler: tokio::task::JoinHandle<()>,
    fence: tokio::task::JoinHandle<()>,
    lease: Option<tokio::task::JoinHandle<()>>,
    scrubber: Option<tokio::task::JoinHandle<()>>,
) -> Vec<(tokio::task::JoinHandle<()>, &'static str)> {
    let mut tasks = vec![
        (attacks, "open attack pass"),
        (renewals, "open attack renewal"),
        (reconciler, "reconciliation loop"),
        (fence, "controller fence"),
    ];
    if let Some(lease) = lease {
        tasks.push((lease, "lease renewal"));
    }
    if let Some(scrubber) = scrubber {
        tasks.push((scrubber, "scrubber controller"));
    }
    tasks
}

async fn supervise_attack_tasks(
    tasks: Vec<(tokio::task::JoinHandle<()>, &'static str)>,
    shutting_down: impl Fn() -> bool,
) -> anyhow::Result<()> {
    use futures_util::stream::{FuturesUnordered, StreamExt};

    let mut running: FuturesUnordered<_> = tasks
        .into_iter()
        .map(|(task, name)| async move { (name, task.await) })
        .collect();
    while let Some((name, outcome)) = running.next().await {
        outcome.map_err(|error| anyhow::Error::new(error).context(format!("{name} failed")))?;
        anyhow::ensure!(shutting_down(), "{name} stopped unexpectedly");
    }
    Ok(())
}

/// Runs the HTTP server beside the supervised background tasks.
///
/// An unexpected return or panic in any watched task cancels the server, logs
/// one structured error naming the task and returns the error. During normal
/// shutdown, clean task exits do not cut the server's drain short, and tasks
/// that stay alive until process exit (notably the fence task holding the
/// PostgreSQL advisory lock and the lease renewal task keeping leased routes
/// alive through drain) are not awaited once the server exits.
async fn serve_with_supervision(
    server: impl std::future::Future<Output = anyhow::Result<()>>,
    tasks: Vec<(tokio::task::JoinHandle<()>, &'static str)>,
    shutting_down: impl Fn() -> bool,
) -> anyhow::Result<()> {
    let supervise = async {
        supervise_attack_tasks(tasks, shutting_down).await?;
        std::future::pending::<anyhow::Result<()>>().await
    };
    let result = tokio::select! {
        biased;
        result = server => result,
        result = supervise => result,
    };
    if let Err(error) = result {
        tracing::error!(error = %format!("{error:#}"), "controller stopped with error");
        return Err(error);
    }
    Ok(())
}

/// Loads the certificate and binds the port without accepting a connection.
async fn open_listener(
    listen: &str,
    tls: Option<&prefixd::config::TlsConfig>,
    require_client_cert: bool,
) -> anyhow::Result<(tokio::net::TcpListener, Option<prefixd::api::HttpsAcceptor>)> {
    use tokio::net::TcpListener;

    let Some(tls) = tls else {
        let listener = TcpListener::bind(listen).await?;
        tracing::info!(listen = %listen, tls = false, "HTTP server starting");
        return Ok((listener, None));
    };
    let acceptor = prefixd::api::HttpsAcceptor::new(tls, require_client_cert)?;
    tracing::info!(
        listen = %listen,
        tls = true,
        mtls = require_client_cert,
        "HTTPS server starting"
    );
    let addr: std::net::SocketAddr = listen.parse()?;
    Ok((TcpListener::bind(addr).await?, Some(acceptor)))
}

async fn serve(
    listener: tokio::net::TcpListener,
    acceptor: Option<prefixd::api::HttpsAcceptor>,
    router: axum::Router,
    state: Arc<AppState>,
) -> anyhow::Result<()> {
    let server = prefixd::api::bounded_server(listener).handle(shutdown_handle(state));
    let service = router.into_make_service_with_connect_info::<std::net::SocketAddr>();
    match acceptor {
        Some(acceptor) => server.acceptor(acceptor).serve(service).await?,
        None => server.serve(service).await?,
    }
    Ok(())
}

/// Starts the listener's graceful shutdown once the shutdown signal and drain
/// finish, giving open connections [`GRACEFUL_SHUTDOWN_TIMEOUT`].
///
/// [`GRACEFUL_SHUTDOWN_TIMEOUT`]: prefixd::api::GRACEFUL_SHUTDOWN_TIMEOUT
fn shutdown_handle(state: Arc<AppState>) -> axum_server::Handle<std::net::SocketAddr> {
    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();

    tokio::spawn(async move {
        shutdown_signal().await;
        prefixd::api::drain_and_close(&state, &shutdown_handle).await;
    });

    handle
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    const ALL_TASK_NAMES: [&str; 6] = [
        "open attack pass",
        "open attack renewal",
        "reconciliation loop",
        "controller fence",
        "lease renewal",
        "scrubber controller",
    ];

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl LogBuffer {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn spawn_pending() -> tokio::task::JoinHandle<()> {
        tokio::spawn(std::future::pending::<()>())
    }

    #[tokio::test]
    async fn every_supervised_task_failure_or_early_return_stops_server_and_names_task() {
        // Without lease renewal or scrubber, four tasks are watched; each optional task appends one.
        let four = supervised_tasks(
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
            None,
            None,
        );
        assert_eq!(
            four.iter().map(|(_, name)| *name).collect::<Vec<_>>(),
            &ALL_TASK_NAMES[..4]
        );
        for (handle, _) in four {
            handle.abort();
        }
        let five_with_lease = supervised_tasks(
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
            Some(spawn_pending()),
            None,
        );
        assert_eq!(
            five_with_lease
                .iter()
                .map(|(_, name)| *name)
                .collect::<Vec<_>>(),
            &ALL_TASK_NAMES[..5]
        );
        for (handle, _) in five_with_lease {
            handle.abort();
        }

        for (slot, expected_name) in ALL_TASK_NAMES.iter().enumerate() {
            for panic in [false, true] {
                let mut handles: Vec<_> = (0..6)
                    .map(|index| {
                        if index == slot {
                            tokio::spawn(async move {
                                assert!(!panic, "injected task panic");
                            })
                        } else {
                            spawn_pending()
                        }
                    })
                    .collect();
                let aborts: Vec<_> = handles
                    .iter()
                    .map(tokio::task::JoinHandle::abort_handle)
                    .collect();
                let tasks = supervised_tasks(
                    handles.remove(0),
                    handles.remove(0),
                    handles.remove(0),
                    handles.remove(0),
                    Some(handles.remove(0)),
                    Some(handles.remove(0)),
                );
                let logs = LogBuffer::default();
                let subscriber = tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(logs.clone())
                    .finish();
                let _guard = tracing::subscriber::set_default(subscriber);
                let server = std::future::pending::<anyhow::Result<()>>();
                let result = tokio::time::timeout(
                    Duration::from_secs(1),
                    serve_with_supervision(server, tasks, || false),
                )
                .await
                .unwrap_or_else(|_| panic!("{expected_name} (panic={panic}) did not stop server"))
                .unwrap_err();
                drop(_guard);
                for abort in aborts {
                    abort.abort();
                }
                assert!(
                    result.to_string().contains(expected_name),
                    "error for {expected_name} (panic={panic}) did not name the task: {result:#}"
                );
                assert_eq!(
                    result.is::<tokio::task::JoinError>(),
                    panic,
                    "JoinError check mismatch for {expected_name} (panic={panic}): {result:#}"
                );
                let logged = logs.text();
                assert!(
                    logged.contains("ERROR")
                        && logged.contains("controller stopped with error")
                        && logged.contains(expected_name),
                    "expected tracing::error! naming {expected_name}, got: {logged}"
                );
                if panic {
                    assert!(
                        logged.contains("injected task panic"),
                        "expected full panic cause in tracing::error!, got: {logged}"
                    );
                } else {
                    assert!(
                        logged.contains("stopped unexpectedly"),
                        "expected early-return cause in tracing::error!, got: {logged}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn normal_shutdown_drains_without_waiting_on_fence_and_failed_start_returns_server_error()
    {
        // 1. Clean exits of every task during drain do not cancel the draining server.
        let shutting_down = Arc::new(AtomicBool::new(true));
        let drain_done = Arc::new(tokio::sync::Notify::new());
        let server_wait = drain_done.clone();
        let tasks = supervised_tasks(
            tokio::spawn(async {}),
            tokio::spawn(async {}),
            tokio::spawn(async {}),
            tokio::spawn(async {}),
            Some(tokio::spawn(async {})),
            Some(tokio::spawn(async {})),
        );
        let flag = shutting_down.clone();
        let mut run = Box::pin(serve_with_supervision(
            async move {
                server_wait.notified().await;
                Ok(())
            },
            tasks,
            move || flag.load(Ordering::SeqCst),
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut run)
                .await
                .is_err(),
            "clean task exits during shutdown must not cut server drain short"
        );
        drain_done.notify_one();
        tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .expect("server drain should complete")
            .expect("normal shutdown must succeed");

        // 2. Tasks that stay alive until process exit (fence, lease renewal) or are mid-pass do not delay shutdown.
        let fence = spawn_pending();
        let lease = spawn_pending();
        let slow_reconciler = spawn_pending();
        let fence_abort = fence.abort_handle();
        let lease_abort = lease.abort_handle();
        let reconciler_abort = slow_reconciler.abort_handle();
        let tasks = supervised_tasks(
            tokio::spawn(async {}),
            tokio::spawn(async {}),
            slow_reconciler,
            fence,
            Some(lease),
            Some(tokio::spawn(async {})),
        );
        let logs = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        tokio::time::timeout(
            Duration::from_secs(1),
            serve_with_supervision(async { Ok(()) }, tasks, || true),
        )
        .await
        .expect("shutdown must not wait on never-exiting fence, lease renewal or slow tasks")
        .expect("normal shutdown with pending fence and lease renewal must succeed");
        drop(_guard);
        assert!(
            !logs.text().contains("ERROR"),
            "normal shutdown must not log an error: {}",
            logs.text()
        );
        fence_abort.abort();
        lease_abort.abort();
        reconciler_abort.abort();

        // 3. A failed server start returns the bind error immediately without waiting on tasks.
        let pending_tasks = [
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
            spawn_pending(),
        ];
        let aborts: Vec<_> = pending_tasks
            .iter()
            .map(tokio::task::JoinHandle::abort_handle)
            .collect();
        let [a, b, c, d, e, f] = pending_tasks;
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            serve_with_supervision(
                async { anyhow::bail!("bind failed") },
                supervised_tasks(a, b, c, d, Some(e), Some(f)),
                || false,
            ),
        )
        .await
        .expect("failed start must exit immediately")
        .unwrap_err();
        for abort in aborts {
            abort.abort();
        }
        assert!(err.to_string().contains("bind failed"), "{err:#}");
    }

    #[tokio::test]
    async fn real_tasks_survive_standby_active_dry_run_and_shut_down_cleanly() {
        for initially_active in [false, true] {
            let (mut settings, _) =
                prefixd::config::Settings::from_yaml(include_str!("../configs/prefixd.yaml"))
                    .unwrap();
            settings.mode = prefixd::config::OperationMode::DryRun;
            settings.timers.reconciliation_interval_seconds = 1;
            settings.scrubber.enabled = true;
            settings.scrubber.profiles = vec![serde_saphyr::from_str(
                "id: lab\nrevision: v1\nipv4_target: 192.0.2.99\ndestinations: ['203.0.113.0/24']\n\
                 router_peers: ['192.0.2.2']\npolicy_binding: p\nqualification_receipt: r\n\
                 readiness_url: 'https://127.0.0.1:1/ready'\nreadiness_token_env: PATH\n\
                 max_ttl_seconds: 300\nmax_active: 10\nmax_new_per_minute: 20\n",
            )
            .unwrap()];

            let repo: Arc<dyn db::RepositoryTrait> = Arc::new(db::MockRepository::new());
            let announcer: Arc<dyn prefixd::bgp::FlowSpecAnnouncer> =
                Arc::new(prefixd::bgp::MockAnnouncer::new());
            let controller_fence = Arc::new(fence::ControllerFence::new(initially_active));
            let state = AppState::new(
                settings,
                prefixd::config::Inventory::new(vec![]),
                prefixd::config::Playbooks { playbooks: vec![] },
                repo.clone(),
                announcer.clone(),
                PathBuf::from("."),
            )
            .unwrap()
            .with_fence(controller_fence)
            .unwrap();

            let attacks = tokio::spawn(prefixd::scheduler::run_open_attacks(state.clone()));
            let renewals = tokio::spawn(prefixd::scheduler::run_attack_renewals(state.clone()));
            let reconciler = ReconciliationLoop::new(
                repo,
                announcer,
                state.settings.timers.reconciliation_interval_seconds,
                state.is_dry_run(),
                state.fence.clone(),
            )
            .with_app_state(state.clone());
            let shutdown_rx = state.subscribe_shutdown();
            let reconciler_task = tokio::spawn(async move {
                reconciler.run(shutdown_rx).await;
            });
            let scrubber_task =
                tokio::spawn(prefixd::scrubber::ScrubberController::run(state.clone()));
            // Simulates fence::maintain: runs until process exit, never subscribes to shutdown.
            let fence_task = spawn_pending();
            let fence_abort = fence_task.abort_handle();

            let tasks = supervised_tasks(
                attacks,
                renewals,
                reconciler_task,
                fence_task,
                None,
                Some(scrubber_task),
            );
            let server_done = Arc::new(tokio::sync::Notify::new());
            let wait = server_done.clone();
            let state_for_flag = state.clone();
            let mut run = Box::pin(serve_with_supervision(
                async move {
                    wait.notified().await;
                    Ok(())
                },
                tasks,
                move || state_for_flag.is_shutting_down(),
            ));

            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut run)
                    .await
                    .is_err(),
                "dry-run (active={initially_active}) must not fail supervision"
            );

            // Normal shutdown: trigger_shutdown lets shutdown-aware tasks exit,
            // and server completion finishes cleanly without waiting on fence_task.
            state.trigger_shutdown();
            server_done.notify_one();
            tokio::time::timeout(Duration::from_secs(1), run)
                .await
                .expect("normal shutdown should finish promptly")
                .expect("normal shutdown should succeed");
            fence_abort.abort();
        }
    }
}
