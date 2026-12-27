#![allow(
    dead_code,
    reason = "Shared fixture helpers are used by different integration test crates"
)]

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use testcontainers::ContainerAsync;
pub mod authority;
pub mod controller;
pub mod gobgp;
pub mod log_capture;
pub mod postgres_server;
pub mod reload;
use testcontainers_modules::postgres::Postgres;

use postgres_server::SharedDatabase;

use prefixd::AppState;
use prefixd::auth::create_auth_layer;
use prefixd::bgp::{GoBgpAnnouncer, MockAnnouncer};
use prefixd::config::{
    AllowedPorts, Asset, AuthConfig, AuthMode, BgpConfig, BgpMode, Customer, GuardrailsConfig,
    HttpConfig, Inventory, ObservabilityConfig, OperationMode, Playbook, PlaybookAction,
    PlaybookMatch, PlaybookStep, Playbooks, QuotasConfig, RateLimitConfig, SafelistConfig, Service,
    Settings, ShutdownConfig, StorageConfig, TimersConfig,
};
use prefixd::correlation::{CorrelationConfig, SourceConfig};
use prefixd::db::{Repository, RepositoryTrait, init_postgres_pool};
use prefixd::domain::AttackVector;
use sqlx::PgPool;
use std::collections::HashMap;

/// Text that PostgreSQL cannot compress, the same for each name.
pub fn noise(name: &str, bytes: usize) -> String {
    let mut state = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |state, byte| {
        (state ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    });
    let next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        char::from(b'!' + (state >> 32) as u8 % 94)
    };
    std::iter::repeat_with(next).take(bytes).collect()
}

/// Mint an API token through the shared creation path and return its secret.
pub async fn mint_token(
    repo: &dyn RepositoryTrait,
    name: &str,
    scope: prefixd::domain::TokenScope,
    source: Option<&str>,
) -> String {
    let request = prefixd::auth::token::NewToken {
        name: name.into(),
        scope,
        source: source.map(Into::into),
        pop: None,
        expires_at: None,
    };
    prefixd::auth::token::create(
        repo,
        request,
        "fixture",
        &prefixd::domain::AccessWriter::LocalCli,
        jiff::Timestamp::now(),
    )
    .await
    .expect("mint a fixture token")
    .1
}

pub enum TestDatabaseOwner {
    Shared(SharedDatabase),
    Own(Box<ContainerAsync<Postgres>>),
}

pub struct TestContext {
    pub state: Arc<AppState>,
    pub repo: Arc<dyn RepositoryTrait>,
    pub pool: PgPool,
    /// `None` when something else owns the database.
    _container: Option<TestDatabaseOwner>,
}

/// Image tag for disposable PostgreSQL fixtures. An empty value counts as unset.
pub fn postgres_tag() -> String {
    postgres_server::postgres_tag()
}

fn migrate_template(url: &str) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let url = url.to_string();
    Box::pin(async move {
        init_postgres_pool(&url)
            .await
            .expect("Failed to migrate template database")
            .close()
            .await;
    })
}

/// Create a fresh database on the test program's shared PostgreSQL server.
pub async fn start_postgres() -> (SharedDatabase, String) {
    let database = postgres_server::database(migrate_template).await;
    let url = database.connection_string().to_string();
    (database, url)
}

/// Start a container that one test owns and drops. Use it for tests that
/// change or observe the whole server.
pub async fn start_postgres_own() -> (ContainerAsync<Postgres>, String) {
    postgres_server::own_container().await
}

impl TestContext {
    pub async fn new() -> Self {
        let (database, connection_string) = start_postgres().await;
        Self {
            _container: Some(TestDatabaseOwner::Shared(database)),
            ..Self::connect(connection_string).await
        }
    }

    /// Create a test context whose test changes or observes the whole server.
    pub async fn new_own_server() -> Self {
        let (container, connection_string) = start_postgres_own().await;
        Self {
            _container: Some(TestDatabaseOwner::Own(Box::new(container))),
            ..Self::connect(connection_string).await
        }
    }

    /// Use a database whose container something else owns.
    pub async fn connect(connection_string: String) -> Self {
        let pool = init_postgres_pool(&connection_string)
            .await
            .expect("Failed to init pool");

        let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));
        let announcer = Arc::new(MockAnnouncer::new());

        let mut settings = test_settings();
        settings.storage.connection_string = connection_string;

        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            announcer,
            std::path::PathBuf::from("."),
        )
        .expect("failed to create app state");

        Self {
            state,
            repo,
            pool,
            _container: None,
        }
    }

    pub async fn router(&self) -> axum::Router {
        let auth_layer = create_auth_layer(
            self.pool.clone(),
            self.repo.clone(),
            self.state.settings.http.auth.clone(),
            false,
        )
        .await;
        prefixd::api::create_router(self.state.clone(), auth_layer)
    }

    /// Create a test context with a custom config directory for hot-reload testing
    pub async fn with_config_dir(config_dir: &Path) -> Self {
        let (database, connection_string) = start_postgres().await;

        let pool = init_postgres_pool(&connection_string)
            .await
            .expect("Failed to init pool");

        let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));
        let announcer = Arc::new(MockAnnouncer::new());

        let mut settings = test_settings();
        settings.storage.connection_string = connection_string;

        // Load inventory/playbooks from config_dir if they exist
        let inventory = config_dir
            .join("inventory.yaml")
            .exists()
            .then(|| Inventory::load(config_dir.join("inventory.yaml")).ok())
            .flatten()
            .unwrap_or_else(test_inventory);

        let playbooks = config_dir
            .join("playbooks.yaml")
            .exists()
            .then(|| Playbooks::load(config_dir.join("playbooks.yaml")).ok())
            .flatten()
            .unwrap_or_else(test_playbooks);

        let state = AppState::new(
            settings,
            inventory,
            playbooks,
            repo.clone(),
            announcer,
            config_dir.to_path_buf(),
        )
        .expect("failed to create app state");

        Self {
            state,
            repo,
            pool,
            _container: Some(TestDatabaseOwner::Shared(database)),
        }
    }
}

/// Write a YAML string to a file in the given directory
pub fn write_yaml(dir: &Path, filename: &str, content: &str) {
    std::fs::write(dir.join(filename), content).expect("Failed to write YAML file");
}

pub fn test_settings() -> Settings {
    Settings {
        pop: "test-pop".to_string(),
        mode: prefixd::config::OperationMode::DryRun,
        http: HttpConfig {
            listen: "127.0.0.1:0".to_string(),
            auth: AuthConfig {
                oidc: None,
                mode: AuthMode::None,
            },
            rate_limit: RateLimitConfig::default(),
            tls: None,
            cors_origin: None,
            secure_cookies: None,
        },
        bgp: BgpConfig {
            vpn_scopes: Default::default(),
            default_scope: "global".into(),
            rustbgpd: None,
            mode: BgpMode::Mock,
            gobgp_grpc: "127.0.0.1:50051".to_string(),
            local_asn: 65000,
            router_id: "10.0.0.1".to_string(),
            neighbors: vec![],
        },
        guardrails: GuardrailsConfig {
            require_ttl: true,
            max_lifetime_seconds: None,
            dst_prefix_minlen: 32,
            dst_prefix_maxlen: 32,
            dst_prefix_minlen_v6: None,
            dst_prefix_maxlen_v6: None,
            max_ports: 8,
            allow_src_prefix_match: false,
            allow_tcp_flags_match: false,
            allow_icmp_type_code_match: false,
            allow_fragment_match: false,
            allow_packet_length_match: false,
            allow_detector_prefix: false,
            detector_prefix_sources: Vec::new(),
        },
        quotas: QuotasConfig {
            source_only_limit: None,
            max_active_per_customer: 100,
            max_active_per_pop: 500,
            max_active_global: 1000,
            max_new_per_minute: 60,
            max_announcements_per_peer: 200,
            max_active_prefix_per_customer: 5,
        },
        timers: TimersConfig {
            default_ttl_seconds: 120,
            min_ttl_seconds: 30,
            max_ttl_seconds: 1800,
            reconciliation_interval_seconds: 30,
            unban_hold_seconds: 0,
            open_attack_max_age_seconds: Default::default(),
        },
        storage: StorageConfig {
            connection_string: String::new(), // Will be set by TestContext
        },
        observability: ObservabilityConfig {
            log_format: prefixd::config::LogFormat::Pretty,
            log_level: "info".to_string(),
        },
        safelist: SafelistConfig { prefixes: vec![] },
        shutdown: ShutdownConfig::default(),
        alerting: Default::default(),
        correlation: Default::default(),
        blackhole: Default::default(),
        amplification: Default::default(),
        scrubber: Default::default(),
    }
}

pub fn test_inventory() -> Inventory {
    Inventory::new(vec![Customer {
        customer_id: "cust_integration".to_string(),
        name: "Integration Test Customer".to_string(),
        prefixes: vec!["203.0.113.0/24".to_string()],
        services: vec![Service {
            service_id: "svc_web".to_string(),
            name: "Web Server".to_string(),
            assets: vec![
                Asset {
                    ip: "203.0.113.10".to_string(),
                    role: Some("web".to_string()),
                    interface: None,
                },
                Asset {
                    ip: "203.0.113.11".to_string(),
                    role: Some("web".to_string()),
                    interface: None,
                },
            ],
            allowed_ports: AllowedPorts {
                udp: vec![],
                tcp: vec![80, 443],
            },
        }],
    }])
}

pub fn test_playbooks() -> Playbooks {
    Playbooks {
        playbooks: vec![
            Playbook {
                name: "udp_flood".to_string(),
                match_criteria: PlaybookMatch {
                    vector: AttackVector::UdpFlood,
                    require_top_ports: false,
                    scope: Default::default(),
                    ..PlaybookMatch::new(AttackVector::UdpFlood)
                },
                correlation: None,
                mode: None,
                unban_hold_seconds: None,
                steps: vec![PlaybookStep {
                    action: Some(PlaybookAction::Police),
                    rate_bps: Some(10_000_000),
                    ttl_seconds: 120,
                    require_confidence_at_least: None,
                    require_persistence_seconds: None,
                    rules: Vec::new(),
                }],
            },
            Playbook {
                name: "syn_flood".to_string(),
                match_criteria: PlaybookMatch {
                    vector: AttackVector::SynFlood,
                    require_top_ports: false,
                    scope: Default::default(),
                    ..PlaybookMatch::new(AttackVector::SynFlood)
                },
                correlation: None,
                mode: None,
                unban_hold_seconds: None,
                steps: vec![PlaybookStep {
                    action: Some(PlaybookAction::Discard),
                    rate_bps: None,
                    ttl_seconds: 60,
                    require_confidence_at_least: None,
                    require_persistence_seconds: None,
                    rules: Vec::new(),
                }],
            },
        ],
    }
}

// =============================================================================
// E2E Test Context - Uses REAL GoBGP (not mock)
// =============================================================================

/// End-to-end test context with real Postgres AND real GoBGP containers.
/// This tests the full flow: HTTP API → prefixd → GoBGP gRPC → FlowSpec RIB
pub struct E2ETestContext {
    pub state: Arc<AppState>,
    pub repo: Arc<dyn RepositoryTrait>,
    pub announcer: Arc<GoBgpAnnouncer>,
    pub pool: PgPool,
    pub gobgp_endpoint: String,
    _postgres: SharedDatabase,
    _gobgp: gobgp::Speaker,
}

impl E2ETestContext {
    /// Create a new E2E test context with real Postgres and GoBGP containers.
    pub async fn new() -> Self {
        let (postgres, connection_string) = start_postgres().await;
        let gobgp = gobgp::Speaker::start().await;
        let gobgp_endpoint = gobgp.endpoint.clone();

        // Initialize Postgres
        let pool = init_postgres_pool(&connection_string)
            .await
            .expect("Failed to init pool");

        let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));

        // Create REAL GoBGP announcer
        let mut announcer = GoBgpAnnouncer::new(gobgp_endpoint.clone());
        announcer
            .connect()
            .await
            .expect("Failed to connect to GoBGP");
        let announcer = Arc::new(announcer);

        // Settings configured for ENFORCED mode (not dry-run)
        let mut settings = test_settings();
        settings.storage.connection_string = connection_string;
        settings.mode = OperationMode::Enforced; // Actually announce!
        settings.bgp.mode = BgpMode::Sidecar;
        settings.bgp.gobgp_grpc = gobgp_endpoint.clone();

        let binding = repo
            .register_speaker_target(
                &settings.pop,
                &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
                false,
            )
            .await
            .unwrap();
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            announcer.clone(),
            std::path::PathBuf::from("."),
        )
        .expect("Failed to create app state")
        .with_speaker_binding(binding)
        .expect("verified fixture target");

        Self {
            state,
            repo,
            announcer,
            pool,
            gobgp_endpoint,
            _postgres: postgres,
            _gobgp: gobgp,
        }
    }

    /// Create an E2E test context with correlation enabled.
    /// This enables the correlation engine with configurable min_sources and
    /// confidence_threshold, plus pre-configured source weights for fastnetmon
    /// and alertmanager adapters.
    pub async fn with_correlation(min_sources: u32, confidence_threshold: f32) -> Self {
        let (postgres, connection_string) = start_postgres().await;
        let gobgp = gobgp::Speaker::start().await;
        let gobgp_endpoint = gobgp.endpoint.clone();

        let pool = init_postgres_pool(&connection_string)
            .await
            .expect("Failed to init pool");

        let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));

        let mut announcer = GoBgpAnnouncer::new(gobgp_endpoint.clone());
        announcer
            .connect()
            .await
            .expect("Failed to connect to GoBGP");
        let announcer = Arc::new(announcer);

        // Settings with correlation enabled
        let mut settings = test_settings();
        settings.storage.connection_string = connection_string;
        settings.mode = OperationMode::Enforced;
        settings.bgp.mode = BgpMode::Sidecar;
        settings.bgp.gobgp_grpc = gobgp_endpoint.clone();

        // Enable correlation engine
        let mut sources = HashMap::new();
        sources.insert(
            "fastnetmon".to_string(),
            SourceConfig {
                weight: 1.0,
                r#type: "detector".to_string(),
                confidence_mapping: HashMap::new(),
                ..Default::default()
            },
        );
        sources.insert(
            "alertmanager".to_string(),
            SourceConfig {
                weight: 0.8,
                r#type: "telemetry".to_string(),
                confidence_mapping: HashMap::new(),
                ..Default::default()
            },
        );
        settings.correlation = CorrelationConfig {
            enabled: true,
            window_seconds: 300,
            min_sources,
            confidence_threshold,
            sources,
            default_weight: 1.0,
            ..Default::default()
        };

        let binding = repo
            .register_speaker_target(
                &settings.pop,
                &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
                false,
            )
            .await
            .unwrap();
        let state = AppState::new(
            settings,
            test_inventory(),
            test_playbooks(),
            repo.clone(),
            announcer.clone(),
            std::path::PathBuf::from("."),
        )
        .expect("Failed to create app state")
        .with_speaker_binding(binding)
        .expect("verified fixture target");

        Self {
            state,
            repo,
            announcer,
            pool,
            gobgp_endpoint,
            _postgres: postgres,
            _gobgp: gobgp,
        }
    }

    pub async fn router(&self) -> axum::Router {
        let auth_layer = create_auth_layer(
            self.pool.clone(),
            self.repo.clone(),
            self.state.settings.http.auth.clone(),
            false,
        )
        .await;
        prefixd::api::create_router(self.state.clone(), auth_layer)
    }
}
