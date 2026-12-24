#![forbid(unsafe_code)]
#![deny(clippy::allow_attributes_without_reason)]

use std::path::PathBuf;
use std::sync::Arc;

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
    let fence_key = fence::fence_lock_key(&owner);
    let startup_config_sources = config.take_startup_sources();
    let inventory = Arc::new(config.inventory);
    let (controller_fence, _fence_task) = fence::start_controller(
        fence_options,
        fence_key,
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
    if let Some(keeper) = &lease {
        prefixd::domain::start_lease_renewals_from_rows(
            keeper.clone(),
            announcer.clone(),
            &lease_rows,
        );
    }
    // The snapshot only seeds renewal; do not hold every active row for the
    // life of the process.
    drop(lease_rows);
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
    if state.settings.scrubber.enabled {
        tokio::spawn(prefixd::scrubber::ScrubberController::run(state.clone()));
    }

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
    tokio::spawn(async move {
        reconciler.run(shutdown_rx).await;
    });

    // Start HTTP server
    let listen = cli
        .listen
        .unwrap_or_else(|| config.settings.http.listen.clone());

    let router = create_router(state.clone(), auth_layer);

    let server = async {
        if let Some(tls_config) = &config.settings.http.tls {
            start_tls_server(
                &listen,
                router,
                tls_config,
                config.settings.http.auth.mode == AuthMode::Mtls,
                state.clone(),
            )
            .await
        } else {
            start_plain_server(&listen, router, state.clone()).await
        }
    };
    tokio::try_join!(
        server,
        supervise_attack_tasks(attacks, renewals, || state.is_shutting_down())
    )?;
    tracing::info!("graceful shutdown complete");

    Ok(())
}

async fn supervise_attack_tasks(
    attacks: tokio::task::JoinHandle<()>,
    renewals: tokio::task::JoinHandle<()>,
    shutting_down: impl Fn() -> bool,
) -> anyhow::Result<()> {
    let shutting_down = &shutting_down;
    let watch = |task: tokio::task::JoinHandle<()>, name: &'static str| async move {
        task.await?;
        anyhow::ensure!(shutting_down(), "{name} stopped unexpectedly");
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(
        watch(attacks, "open attack pass"),
        watch(renewals, "open attack renewal")
    )?;
    Ok(())
}

async fn start_plain_server(
    listen: &str,
    router: axum::Router,
    state: Arc<AppState>,
) -> anyhow::Result<()> {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(listen).await?;
    tracing::info!(listen = %listen, tls = false, "HTTP server starting");

    prefixd::api::bounded_server(listener)
        .handle(shutdown_handle(state))
        .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await?;

    Ok(())
}

async fn start_tls_server(
    listen: &str,
    router: axum::Router,
    tls_config: &prefixd::config::TlsConfig,
    require_client_cert: bool,
    state: Arc<AppState>,
) -> anyhow::Result<()> {
    let acceptor = prefixd::api::HttpsAcceptor::new(tls_config, require_client_cert)?;

    tracing::info!(
        listen = %listen,
        tls = true,
        mtls = require_client_cert,
        "HTTPS server starting"
    );

    let addr: std::net::SocketAddr = listen.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    prefixd::api::bounded_server(listener)
        .acceptor(acceptor)
        .handle(shutdown_handle(state))
        .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await?;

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

#[tokio::test]
async fn either_attack_task_failure_stops_a_running_server_but_shutdown_drains() {
    for (pass, panic) in [(true, false), (false, false), (true, true), (false, true)] {
        let task = tokio::spawn(async move {
            assert!(!panic, "injected task panic");
        });
        let other = tokio::spawn(std::future::pending::<()>());
        let abort = other.abort_handle();
        let (attacks, renewals) = if pass { (task, other) } else { (other, task) };
        let server = std::future::pending::<anyhow::Result<()>>();
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tokio::try_join!(server, supervise_attack_tasks(attacks, renewals, || false))
        })
        .await
        .unwrap()
        .unwrap_err();
        abort.abort();
        assert_eq!(result.is::<tokio::task::JoinError>(), panic);
    }
    supervise_attack_tasks(tokio::spawn(async {}), tokio::spawn(async {}), || true)
        .await
        .unwrap();
}
