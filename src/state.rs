mod protection;
use crate::config::protection::Impact;
pub use protection::ProtectionReview;
pub(crate) use protection::warn_protection;

use jiff::Timestamp;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::sync::{RwLock, broadcast};

use crate::alerting::AlertingService;
use crate::bgp::FlowSpecAnnouncer;
use crate::config::{
    ConfigReadFailure, ConfigRevisionKey, ConfigSourceKind, Inventory, Playbooks, Settings,
    StartupConfigSource, StartupConfigSources, read_config_bytes, read_optional_config_bytes,
};
use crate::correlation::CorrelationConfig;
use crate::db::RepositoryTrait;
use crate::domain::{SpeakerTarget, VerifiedSpeakerBinding, binding_mismatch};
use crate::error::{PrefixdError, Result};
use crate::ws::WsMessage;
use sqlx::PgPool;

/// A running config value with the opaque revision produced from its source
/// bytes. The revision and source are published under the same lock as the
/// value, so a reader cannot see one without the other.
pub struct ConfigVersion<T> {
    pub value: T,
    pub(crate) revision: String,
    pub(crate) source: Option<PathBuf>,
    /// Inline alerting differs from the running copy; restart or add
    /// `alerting.yaml` before a save can succeed.
    pub(crate) restart_required: bool,
}

impl<T> Deref for ConfigVersion<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T> DerefMut for ConfigVersion<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<T> ConfigVersion<T> {
    pub(crate) fn new(value: T, revision: String, source: Option<PathBuf>) -> Self {
        Self {
            value,
            revision,
            source,
            restart_required: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigConflictReason {
    VersionChanged,
    FileChanged,
    RestartRequired,
}

impl ConfigConflictReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::VersionChanged => "version_changed",
            Self::FileChanged => "file_changed",
            Self::RestartRequired => "restart_required",
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::VersionChanged => {
                "the running configuration is newer; fetch it and review your changes"
            }
            Self::FileChanged => {
                "the configuration file on disk changed; reload the configuration, then fetch it"
            }
            Self::RestartRequired => {
                "the alerting configuration in prefixd.yaml differs from the running copy; restart the controller, or put the alerting you want in alerting.yaml and reload"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigRevisionError {
    Conflict(ConfigConflictReason),
    Storage(ConfigReadFailure),
}

/// Shared application state
pub struct AppState {
    pub settings: Settings,
    pub inventory: RwLock<Inventory>,
    pub playbooks: RwLock<ConfigVersion<Playbooks>>,
    pub repo: Arc<dyn RepositoryTrait>,
    pub announcer: Arc<dyn FlowSpecAnnouncer>,
    pub shutdown_tx: broadcast::Sender<()>,
    pub(crate) event_preview_slots: tokio::sync::Semaphore,
    pub(crate) audit_search: Arc<dyn RepositoryTrait>,
    pub(crate) audit_slots: tokio::sync::Semaphore,
    /// Records what observing playbooks would have done (ADR 044).
    pub(crate) observer: crate::api::handlers::Observer,
    pub(crate) attack_rates: crate::api::handlers::RateCache,
    /// WebSocket broadcast channel for real-time updates
    pub ws_broadcast: broadcast::Sender<WsMessage>,
    /// Server start time for uptime calculation
    pub start_time: Instant,
    /// Timestamp when inventory was last loaded/reloaded
    pub inventory_loaded_at: RwLock<Timestamp>,
    /// Timestamp when playbooks were last loaded/reloaded
    pub playbooks_loaded_at: RwLock<Timestamp>,
    /// Alerting service for webhook notifications (RwLock for hot-swap on config update)
    pub alerting: Arc<RwLock<ConfigVersion<Arc<AlertingService>>>>,
    /// Timestamp when alerting config was last loaded
    pub alerting_loaded_at: RwLock<Timestamp>,
    /// Correlation engine configuration (RwLock for hot-reload)
    pub correlation_config: RwLock<ConfigVersion<CorrelationConfig>>,
    pub(crate) detector_watches: crate::domain::detector::Watches,
    /// Timestamp when correlation config was last loaded
    pub correlation_loaded_at: RwLock<Timestamp>,
    config_revision_key: ConfigRevisionKey,
    /// PostgreSQL pool for metrics (None in tests with MockRepository)
    pub db_pool: Option<PgPool>,
    /// Serializes lifecycle reads, speaker RPCs and commits within one controller.
    /// The interprocess guard is `fence`; this mutex does not cross processes.
    /// Shared, so a detached commit can own the guard past its request.
    pub mitigation_lock: Arc<tokio::sync::Mutex<()>>,
    /// Advisory-lock fence state (ADR 027). Standalone fixtures run unfenced (active).
    pub fence: Arc<crate::fence::ControllerFence>,
    /// The controller's injection lease when `blackhole.leased` is on (ADR 027).
    pub lease: Option<Arc<crate::domain::LeaseKeeper>>,
    /// The last reconciliation pass's blackhole export evidence (observation only).
    pub export_evidence: crate::domain::ExportEvidenceStore,
    /// FlowSpec uses the same epoch-fenced snapshot contract as blackholes.
    pub flowspec_export_evidence: crate::domain::ExportEvidenceStore,
    /// The latest reports of the router reader. Only the rule page looks at them.
    pub(crate) router_reports: std::sync::RwLock<crate::domain::router_report::RouterReports>,
    pub(crate) observations: crate::scheduler::operations::Observations,
    pub scrubber: crate::scrubber::ScrubberController,
    /// Set only when directory sign-in is configured.
    pub issuer: Option<crate::auth::oidc::IssuerAccess>,
    /// Bounded, per-category warnings for sign-in failures a client can
    /// repeat. Local to this controller; never keyed by client or input.
    pub sign_in_failures: Arc<crate::auth::SignInFailures>,
    /// Lifecycle clock (ADR 036). Production uses the system clock; tests
    /// install a manual one before sharing state.
    pub clock: Arc<dyn crate::clock::Clock>,
    /// Directory containing config files (for hot-reload)
    pub config_dir: PathBuf,
    shutting_down: AtomicBool,
    speaker_binding: Option<VerifiedSpeakerBinding>,
    /// Test handshake: safe-list delete reached the lifecycle lock.
    #[cfg(test)]
    pub safelist_delete_attempted: tokio::sync::Notify,
    /// Test handshake: safe-list delete acquired the lifecycle lock.
    #[cfg(test)]
    pub safelist_delete_acquired: tokio::sync::Notify,
}

fn initial_config_version<T>(
    key: &ConfigRevisionKey,
    value: T,
    config_dir: &Path,
    standalone: &str,
    inline_fallback: bool,
    section: &str,
) -> ConfigVersion<T> {
    let standalone_path = config_dir.join(standalone);
    let (bytes, source, kind) = match read_optional_config_bytes(&standalone_path) {
        Ok(Some(bytes)) => (
            Some(bytes),
            Some(standalone_path.clone()),
            ConfigSourceKind::Standalone,
        ),
        Ok(None) if inline_fallback => {
            let inline_path = config_dir.join("prefixd.yaml");
            match read_optional_config_bytes(&inline_path) {
                Ok(Some(bytes)) => (Some(bytes), Some(inline_path), ConfigSourceKind::Inline),
                Ok(None) => (None, None, ConfigSourceKind::None),
                Err(_) => (None, Some(inline_path), ConfigSourceKind::None),
            }
        }
        Ok(None) => (None, None, ConfigSourceKind::None),
        Err(_) => (None, Some(standalone_path), ConfigSourceKind::None),
    };
    let revision = match bytes {
        Some(bytes) => key.revision(section, kind, &bytes),
        None => key.revision(section, kind, &[]),
    };
    ConfigVersion::new(value, revision, source)
}

fn version_from_source<T>(
    key: &ConfigRevisionKey,
    section: &str,
    value: T,
    config_dir: &Path,
    source: StartupConfigSource,
) -> ConfigVersion<T> {
    let kind = source.kind();
    let revision = key.revision(section, kind, &source.bytes);
    let path = config_dir.join(source.file);
    ConfigVersion::new(value, revision, Some(path))
}

/// Sources that a reload would turn on, and the configuration they are off in. Any
/// change since can have opened attacks, also if it was undone.
struct TurnedOn {
    loaded_at: Timestamp,
    off_at: Timestamp,
    sources: std::collections::HashSet<String>,
}

impl AppState {
    /// Test fixture constructor: reads the current files from disk. Production
    /// uses [`AppState::with_loaded_config`] and supplies the exact startup
    /// bytes so values and revisions cannot pair with a later file.
    #[doc(hidden)]
    pub fn new(
        settings: Settings,
        inventory: Inventory,
        playbooks: Playbooks,
        repo: Arc<dyn RepositoryTrait>,
        announcer: Arc<dyn FlowSpecAnnouncer>,
        config_dir: PathBuf,
    ) -> Result<Arc<Self>> {
        Self::with_pool(
            settings, inventory, playbooks, repo, announcer, config_dir, None,
        )
    }

    /// Test fixture constructor: reads the current files from disk. Production
    /// uses [`AppState::with_loaded_config`] and supplies the exact startup
    /// bytes so values and revisions cannot pair with a later file.
    #[doc(hidden)]
    pub fn with_pool(
        settings: Settings,
        inventory: Inventory,
        playbooks: Playbooks,
        repo: Arc<dyn RepositoryTrait>,
        announcer: Arc<dyn FlowSpecAnnouncer>,
        config_dir: PathBuf,
        db_pool: Option<PgPool>,
    ) -> Result<Arc<Self>> {
        let config_revision_key = ConfigRevisionKey::random()
            .map_err(|error| PrefixdError::Internal(error.to_string()))?;
        let alerting = AlertingService::new(settings.alerting.clone());
        let correlation_config = settings.correlation.clone();
        let playbooks = initial_config_version(
            &config_revision_key,
            playbooks,
            &config_dir,
            "playbooks.yaml",
            false,
            "playbooks",
        );
        let alerting = initial_config_version(
            &config_revision_key,
            alerting,
            &config_dir,
            "alerting.yaml",
            true,
            "alerting",
        );
        let correlation_config = initial_config_version(
            &config_revision_key,
            correlation_config,
            &config_dir,
            "correlation.yaml",
            true,
            "correlation",
        );
        Self::from_versions(
            settings,
            inventory,
            playbooks,
            alerting,
            correlation_config,
            repo,
            announcer,
            config_dir,
            db_pool,
            config_revision_key,
        )
    }

    /// Build state from the exact bytes startup loaded, without rereading the
    /// files. The startup byte buffers are dropped here once their revisions
    /// are made.
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the existing constructor and takes startup sources once"
    )]
    pub fn with_loaded_config(
        settings: Settings,
        inventory: Inventory,
        playbooks: Playbooks,
        repo: Arc<dyn RepositoryTrait>,
        announcer: Arc<dyn FlowSpecAnnouncer>,
        config_dir: PathBuf,
        db_pool: Option<PgPool>,
        sources: StartupConfigSources,
    ) -> Result<Arc<Self>> {
        let config_revision_key = ConfigRevisionKey::random()
            .map_err(|error| PrefixdError::Internal(error.to_string()))?;
        let alerting = AlertingService::new(settings.alerting.clone());
        let correlation_config = settings.correlation.clone();
        let playbooks = version_from_source(
            &config_revision_key,
            "playbooks",
            playbooks,
            &config_dir,
            sources.playbooks,
        );
        let alerting = version_from_source(
            &config_revision_key,
            "alerting",
            alerting,
            &config_dir,
            sources.alerting,
        );
        let correlation_config = version_from_source(
            &config_revision_key,
            "correlation",
            correlation_config,
            &config_dir,
            sources.correlation,
        );
        Self::from_versions(
            settings,
            inventory,
            playbooks,
            alerting,
            correlation_config,
            repo,
            announcer,
            config_dir,
            db_pool,
            config_revision_key,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "assembles the same fields as the public constructors"
    )]
    fn from_versions(
        settings: Settings,
        inventory: Inventory,
        playbooks: ConfigVersion<Playbooks>,
        alerting: ConfigVersion<Arc<AlertingService>>,
        correlation_config: ConfigVersion<CorrelationConfig>,
        repo: Arc<dyn RepositoryTrait>,
        announcer: Arc<dyn FlowSpecAnnouncer>,
        config_dir: PathBuf,
        db_pool: Option<PgPool>,
        config_revision_key: ConfigRevisionKey,
    ) -> Result<Arc<Self>> {
        settings.http.validate_auth_transport()?;
        let (shutdown_tx, _) = broadcast::channel(1);
        let ws_broadcast = crate::ws::create_broadcast();
        let scrubber = crate::scrubber::ScrubberController::new(&settings)?;
        let issuer = settings
            .http
            .auth
            .oidc
            .as_ref()
            .map(|_| crate::auth::oidc::IssuerAccess::new());

        // Keep scans off both the admission pool and the observation worker's pool.
        const SEARCHES: u32 = 2;
        let audit_search: Arc<dyn RepositoryTrait> = match &db_pool {
            Some(pool) => Arc::new(crate::db::Repository::new(
                crate::db::pool_options()
                    .max_connections(SEARCHES)
                    .connect_lazy_with(
                        pool.connect_options()
                            .as_ref()
                            .clone()
                            .application_name("prefixd-audit"),
                    ),
            )),
            None => repo.clone(),
        };
        Ok(Arc::new(Self {
            audit_search,
            audit_slots: tokio::sync::Semaphore::new(SEARCHES as usize),
            observer: crate::api::handlers::Observer::new(repo.clone()),
            attack_rates: Default::default(),
            settings,
            inventory: RwLock::new(inventory),
            playbooks: RwLock::new(playbooks),
            repo,
            announcer,
            shutdown_tx,
            event_preview_slots: tokio::sync::Semaphore::new(2),
            ws_broadcast,
            alerting: Arc::new(RwLock::new(alerting)),
            alerting_loaded_at: RwLock::new(Timestamp::now()),
            detector_watches: crate::domain::detector::Watches::new(&correlation_config.value),
            correlation_config: RwLock::new(correlation_config),
            correlation_loaded_at: RwLock::new(Timestamp::now()),
            config_revision_key,
            start_time: Instant::now(),
            inventory_loaded_at: RwLock::new(Timestamp::now()),
            playbooks_loaded_at: RwLock::new(Timestamp::now()),
            mitigation_lock: Arc::new(tokio::sync::Mutex::new(())),
            fence: Arc::new(crate::fence::ControllerFence::new(true)),
            lease: None,
            export_evidence: Default::default(),
            flowspec_export_evidence: Default::default(),
            router_reports: Default::default(),
            observations: Default::default(),
            scrubber,
            issuer,
            sign_in_failures: Default::default(),
            db_pool,
            clock: Arc::new(crate::clock::SystemClock),
            config_dir,
            shutting_down: AtomicBool::new(false),
            speaker_binding: None,
            #[cfg(test)]
            safelist_delete_attempted: tokio::sync::Notify::new(),
            #[cfg(test)]
            safelist_delete_acquired: tokio::sync::Notify::new(),
        }))
    }

    /// Install the repository's startup proof before sharing state with any task.
    pub fn with_speaker_binding(
        mut self: Arc<Self>,
        binding: VerifiedSpeakerBinding,
    ) -> Result<Arc<Self>> {
        binding.validate(
            &self.settings.pop,
            &SpeakerTarget::from_config(&self.settings.bgp)?,
            self.announcer.backend(),
        )?;
        let state = Arc::get_mut(&mut self).ok_or_else(|| {
            PrefixdError::Internal(
                "speaker binding must be installed before sharing application state".into(),
            )
        })?;
        state.speaker_binding = Some(binding);
        Ok(self)
    }

    /// Install the lifecycle clock before sharing state.
    pub fn with_clock(
        mut self: Arc<Self>,
        clock: Arc<dyn crate::clock::Clock>,
    ) -> Result<Arc<Self>> {
        let state = Arc::get_mut(&mut self).ok_or_else(|| {
            PrefixdError::Internal("clock must be installed before sharing state".into())
        })?;
        state.clock = clock;
        Ok(self)
    }

    fn source_kind(&self, source: &Path) -> ConfigSourceKind {
        if source == self.config_dir.join("prefixd.yaml") {
            ConfigSourceKind::Inline
        } else {
            ConfigSourceKind::Standalone
        }
    }

    /// Check a write's revision against the running copy and the current
    /// source bytes on disk. Any disk read failure is an error, never
    /// "unchanged". The caller holds the section's write guard.
    pub(crate) fn check_config_revision<T>(
        &self,
        section: &'static str,
        expected: &str,
        running: &ConfigVersion<T>,
        target: &Path,
    ) -> std::result::Result<(), ConfigRevisionError> {
        if running.restart_required {
            return Err(ConfigRevisionError::Conflict(
                ConfigConflictReason::RestartRequired,
            ));
        }
        if running.revision != expected {
            return Err(ConfigRevisionError::Conflict(
                ConfigConflictReason::VersionChanged,
            ));
        }
        match &running.source {
            Some(source) => {
                let kind = self.source_kind(source);
                let bytes = read_config_bytes(source).map_err(ConfigRevisionError::Storage)?;
                if self.config_revision_key.revision(section, kind, &bytes) != expected {
                    return Err(ConfigRevisionError::Conflict(
                        ConfigConflictReason::FileChanged,
                    ));
                }
                if source != target
                    && read_optional_config_bytes(target)
                        .map_err(ConfigRevisionError::Storage)?
                        .is_some()
                {
                    return Err(ConfigRevisionError::Conflict(
                        ConfigConflictReason::FileChanged,
                    ));
                }
            }
            None => {
                if read_optional_config_bytes(target)
                    .map_err(ConfigRevisionError::Storage)?
                    .is_some()
                {
                    return Err(ConfigRevisionError::Conflict(
                        ConfigConflictReason::FileChanged,
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn record_config_write<T>(
        &self,
        section: &'static str,
        version: &mut ConfigVersion<T>,
        bytes: &[u8],
        path: &Path,
    ) {
        version.revision =
            self.config_revision_key
                .revision(section, self.source_kind(path), bytes);
        version.source = Some(path.to_path_buf());
        version.restart_required = false;
    }

    /// Install the process fence before sharing state; the announcer must be fenced by it too.
    pub fn with_fence(
        mut self: Arc<Self>,
        fence: Arc<crate::fence::ControllerFence>,
    ) -> Result<Arc<Self>> {
        let state = Arc::get_mut(&mut self).ok_or_else(|| {
            PrefixdError::Internal(
                "fence must be installed before sharing application state".into(),
            )
        })?;
        state.fence = fence;
        Ok(self)
    }

    /// Install the injection lease before sharing state.
    pub fn with_lease(
        mut self: Arc<Self>,
        lease: Arc<crate::domain::LeaseKeeper>,
    ) -> Result<Arc<Self>> {
        let state = Arc::get_mut(&mut self).ok_or_else(|| {
            PrefixdError::Internal(
                "lease must be installed before sharing application state".into(),
            )
        })?;
        state.lease = Some(lease);
        Ok(self)
    }

    /// Give observation work its own connections before sharing state. Without
    /// this it uses `repo`.
    pub fn with_observation_repo(
        mut self: Arc<Self>,
        repo: Arc<dyn RepositoryTrait>,
    ) -> Result<Arc<Self>> {
        let state = Arc::get_mut(&mut self).ok_or_else(|| {
            PrefixdError::Internal(
                "observation storage must be installed before sharing application state".into(),
            )
        })?;
        state.observer = crate::api::handlers::Observer::new(repo);
        Ok(self)
    }

    /// Cheap local assertion; startup registration does the persistent validation.
    /// Only an explicitly selected mock paired with a mock speaker may be unbound.
    pub fn verified_speaker_binding(&self) -> Result<Option<&VerifiedSpeakerBinding>> {
        match &self.speaker_binding {
            Some(binding) => {
                binding.validate(
                    &self.settings.pop,
                    &SpeakerTarget::from_config(&self.settings.bgp)?,
                    self.announcer.backend(),
                )?;
                Ok(Some(binding))
            }
            None if self.settings.bgp.mode == crate::config::BgpMode::Mock
                && self.announcer.backend() == "mock" =>
            {
                Ok(None)
            }
            None => Err(binding_mismatch()),
        }
    }

    pub fn subscribe_shutdown(&self) -> broadcast::Receiver<()> {
        self.shutdown_tx.subscribe()
    }

    pub fn trigger_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(());
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// What the loaded router reports say about a rule at these peers. Reads no file.
    pub(crate) fn router_evidence(
        &self,
        rule: &crate::domain::Mitigation,
        peers: &[crate::domain::ExportedPeer],
    ) -> Vec<crate::domain::router_report::RouterEvidence> {
        let (wall, mono) = (self.clock.now(), Instant::now());
        let reports = self.router_reports.read();
        let reports = reports.unwrap_or_else(std::sync::PoisonError::into_inner);
        (peers.iter())
            .map(|peer| reports.evidence(rule, peer, wall, mono))
            .collect()
    }

    pub fn is_dry_run(&self) -> bool {
        matches!(self.settings.mode, crate::config::OperationMode::DryRun)
    }

    /// The limits the next start will use, read from `prefixd.yaml`. A read or
    /// parse failure is a warning, never a refusal, and never quotes the file,
    /// which holds secrets.
    pub(crate) fn next_start_limits(&self) -> std::result::Result<Settings, String> {
        const WARNING: &str = "prefixd.yaml could not be read or parsed; next-start limits and ingest authorization were not checked";
        let content = crate::config::read_required(&self.config_dir.join("prefixd.yaml"))
            .map_err(|_| WARNING.to_string())?;
        let (settings, _) = Settings::from_yaml(&content).map_err(|_| WARNING.to_string())?;
        Ok(settings)
    }

    pub fn playbooks_path(&self) -> PathBuf {
        self.config_dir.join("playbooks.yaml")
    }

    pub fn alerting_path(&self) -> PathBuf {
        self.config_dir.join("alerting.yaml")
    }

    pub fn correlation_path(&self) -> PathBuf {
        self.config_dir.join("correlation.yaml")
    }

    /// Reload inventory, playbooks, correlation and alerting, all or nothing.
    ///
    /// Every present file is loaded and validated before any is published, so a
    /// failed reload leaves the running configuration unchanged. Lifecycle
    /// operations and config edits see the old set or the new set, never a mix:
    /// the lifecycle lock is taken first, then the editors' write guards, the
    /// same order the handlers use. Inventory has no editor, so it is parsed before the locks are taken.
    pub async fn reload_config(&self) -> std::result::Result<ReloadReport, ReloadError> {
        let turn = self.fence.begin_turn()?;
        self.reload_config_in(&turn, None).await
    }

    /// [`Self::reload_config`] for a request that began in `turn`. It publishes
    /// nothing if that turn ended while it waited for the locks.
    pub(crate) async fn reload_config_in(
        &self,
        turn: &crate::fence::Turn,
        confirmation: Option<&str>,
    ) -> std::result::Result<ReloadReport, ReloadError> {
        let mut ended = None;
        loop {
            // Every ban needs the locks that a reload holds, so the ends are
            // stored between two attempts. The next one reads the files again.
            let turned_on = match self.try_reload(turn, confirmation, ended.as_ref()).await? {
                Ok(report) => return Ok(report),
                Err(turned_on) => turned_on,
            };
            crate::scheduler::end_attacks_of_sources(
                self,
                turn,
                &turned_on.sources,
                turned_on.off_at,
            )
            .await?;
            ended = Some(turned_on);
        }
    }

    /// One attempt. It publishes nothing and returns the sources that it would turn
    /// on, unless `ended` says that their earlier attacks were ended (ADR 045).
    async fn try_reload(
        &self,
        turn: &crate::fence::Turn,
        confirmation: Option<&str>,
        ended: Option<&TurnedOn>,
    ) -> std::result::Result<std::result::Result<ReloadReport, TurnedOn>, ReloadError> {
        let [main_file, inventory_file, playbooks_file] = crate::config::REQUIRED_FILES;
        let required = |name: &'static str| {
            crate::config::read_required(&self.config_dir.join(name)).map_err(|e| invalid(name, e))
        };
        let optional = |name: &'static str| {
            crate::config::read_optional(&self.config_dir.join(name)).map_err(|e| invalid(name, e))
        };
        let inventory_content = required(inventory_file)?;
        let (inventory, mut inventory_keys) =
            Inventory::from_yaml(&inventory_content).map_err(|e| invalid(inventory_file, e))?;
        let profile_warning = inventory.profile_warning(&mut inventory_keys);
        let _mitigation_guard = self.mitigation_lock.lock().await;
        turn.ensure_request()?;
        // Local safelist writers share this lock. Keep the database wait
        // outside the configuration guards used by admission and alerting.
        let repo = self
            .repo
            .clone()
            .for_lifecycle(crate::db::DbBudget::new(None, std::time::Duration::ZERO))?;
        let mut snapshot = protection::Snapshot::read(repo.as_ref()).await?;
        let mut playbooks_guard = self.playbooks.write().await;
        let mut alerting_guard = self.alerting.write().await;
        let mut correlation_guard = self.correlation_config.write().await;

        let playbooks_content = required(playbooks_file)?;
        let playbooks_revision = self.config_revision_key.revision(
            "playbooks",
            ConfigSourceKind::Standalone,
            playbooks_content.as_bytes(),
        );
        let playbooks =
            Playbooks::from_yaml(&playbooks_content).map_err(|e| invalid(playbooks_file, e))?;
        // Match the startup warning for each ignored key.
        let warn_unknown = |name: &str, keys: Vec<String>| {
            for key in keys {
                tracing::warn!(file = %self.config_dir.join(name).display(), key = %key, "unknown configuration key ignored");
            }
        };
        let alerting_file = optional("alerting.yaml")?;
        let correlation_content = optional("correlation.yaml")?;
        let main_content = required(main_file)?;
        let (settings, keys) =
            Settings::from_yaml(&main_content).map_err(|e| invalid(main_file, e))?;
        let errors =
            settings.validate_for_load(alerting_file.is_none(), correlation_content.is_none());
        if !errors.is_empty() {
            return Err(invalid(main_file, errors.join("; ")));
        }
        // Timer, guardrail and blackhole edits take effect only on restart.
        // The candidate must also fit what the next start refuses, while a
        // FlowSpec TTL conflict only warns there, as it does at startup. An
        // issue the running limits already report is not repeated.
        let checks = playbooks.check_limits_for(
            &playbooks_guard,
            &self.settings,
            Some(&settings),
            self.announcer.capabilities(),
        );
        let mut next_warnings = checks.next_start_warnings;
        if !checks.errors.is_empty() {
            return Err(invalid(playbooks_file, checks.errors.join("; ")));
        }
        warn_unknown(main_file, keys);
        let correlation_file = correlation_content
            .as_ref()
            .map(|content| {
                let revision = self.config_revision_key.revision(
                    "correlation",
                    ConfigSourceKind::Standalone,
                    content.as_bytes(),
                );
                let (correlation, keys) = CorrelationConfig::from_yaml(content)
                    .map_err(|e| invalid("correlation.yaml", e))?;
                warn_unknown("correlation.yaml", keys);
                Ok::<_, ReloadError>((correlation, revision, self.correlation_path()))
            })
            .transpose()?;
        let alerting = alerting_file
            .as_ref()
            .map(|content| {
                let revision = self.config_revision_key.revision(
                    "alerting",
                    ConfigSourceKind::Standalone,
                    content.as_bytes(),
                );
                let (alerting, keys) = crate::alerting::AlertingConfig::from_yaml(content)
                    .map_err(|e| invalid("alerting.yaml", e))?;
                let errors = alerting.load_errors();
                if !errors.is_empty() {
                    return Err(invalid("alerting.yaml", errors.join("; ")));
                }
                warn_unknown("alerting.yaml", keys);
                let errors = alerting.validate();
                if errors.is_empty() {
                    Ok((alerting, revision, self.alerting_path()))
                } else {
                    Err(invalid("alerting.yaml", errors.join("; ")))
                }
            })
            .transpose()?;
        // Without `alerting.yaml`, the next startup uses inline alerting, so
        // refuse what startup would refuse. With it, the inline section is unused.
        if alerting.is_none() {
            let errors = settings.alerting.validate();
            if !errors.is_empty() {
                return Err(invalid(
                    "prefixd.yaml",
                    format!("alerting: {}", errors.join("; ")),
                ));
            }
        }
        let restart_required = self.restart_required(
            &settings,
            alerting.is_none().then(|| alerting_guard.config()),
        )?;
        let inline_alerting_differs = if alerting.is_none() {
            self.alerting_configuration_differs(alerting_guard.config(), &settings.alerting)?
        } else {
            false
        };
        // Validate against both the running authorization and the next startup.
        let file = if correlation_file.is_some() {
            "correlation.yaml"
        } else {
            main_file
        };
        let candidate = correlation_file
            .as_ref()
            .map(|(correlation, _, _)| correlation)
            .unwrap_or(&settings.correlation);
        let ages = playbooks.check_attack_ages(
            candidate,
            (&playbooks_guard, &correlation_guard),
            &self.settings,
            Some(&settings),
        );
        if !ages.errors.is_empty() {
            return Err(invalid(playbooks_file, ages.errors.join("; ")));
        }
        next_warnings.extend(ages.next_start_warnings);
        let mut errors = candidate.validate(&self.settings.ingest_authorization());
        for error in candidate.ingest_errors(&settings.ingest_authorization()) {
            if !errors.contains(&error) {
                errors.push(error);
            }
        }
        if !errors.is_empty() {
            return Err(invalid(
                file,
                format!("invalid correlation config: {}", errors.join("; ")),
            ));
        }
        let (correlation, correlation_revision, correlation_source) = match correlation_file {
            Some((correlation, revision, source)) => (correlation, revision, source),
            None => (
                settings.correlation.clone(),
                self.config_revision_key.revision(
                    "correlation",
                    ConfigSourceKind::Inline,
                    main_content.as_bytes(),
                ),
                self.config_dir.join(main_file),
            ),
        };

        // Digest and publish the same buffers, even if files changed on disk.
        let mut inventory_guard = self.inventory.write().await;
        let old = snapshot.coverage(&inventory_guard);
        let new = snapshot.coverage(&inventory);
        let protection = old.delta(&new);
        let emptied = !inventory_guard.customers.is_empty() && inventory.customers.is_empty();
        let risky = emptied || old.risky_reload(&new, &protection);
        if confirmation.is_some() || risky {
            let candidate = (
                "reload",
                &main_content,
                &inventory_content,
                &playbooks_content,
                &correlation_content,
                &alerting_file,
            );
            if let Some(review) = snapshot.review(
                self,
                &inventory_guard,
                candidate,
                confirmation,
                if !risky {
                    "change_no_longer_risky"
                } else if new.empty() {
                    "empty_inventory"
                } else {
                    "coverage_loss"
                },
                &protection,
            )? {
                turn.ensure_request()?;
                return Err(ReloadError::Unconfirmed(review));
            }
        }
        // A refused reload ends no attack, so this follows the review.
        let turned_on = TurnedOn {
            loaded_at: *self.correlation_loaded_at.read().await,
            off_at: self.clock.now(),
            sources: crate::scheduler::sources_turned_on(
                self,
                &correlation_guard.value,
                &correlation,
            ),
        };
        let ended = ended.is_some_and(|ended| {
            ended.loaded_at == turned_on.loaded_at && ended.sources == turned_on.sources
        });
        if !turned_on.sources.is_empty() && !ended {
            return Ok(Err(turned_on));
        }

        // Take the remaining guards, then publish without any further await.
        let mut inventory_loaded_at = self.inventory_loaded_at.write().await;
        let mut playbooks_loaded_at = self.playbooks_loaded_at.write().await;
        let mut correlation_loaded_at = self.correlation_loaded_at.write().await;
        let mut alerting_loaded_at = self.alerting_loaded_at.write().await;
        turn.ensure_request()?;
        if let Some(warning) = profile_warning {
            tracing::warn!("{warning}");
        }
        warn_unknown(inventory_file, inventory_keys);
        let now = Timestamp::now();
        *inventory_guard = inventory;
        *inventory_loaded_at = now;
        playbooks.log_warnings(&self.settings, &inventory_guard);
        for warning in &next_warnings {
            tracing::warn!(%warning, "playbook limit warning after the next restart");
        }
        let mode_changes = playbooks_guard.mode_changes(&playbooks);
        let observe_switches = playbooks_guard.observe_switches(&playbooks, &mode_changes);
        let observe_switches_incomplete = playbooks_guard.mixes_a_switch(&playbooks);
        if observe_switches_incomplete {
            tracing::warn!(
                "more than one playbook moved to observe or others changed in the same edit; the reload may not name every one that stopped enforcing or may take over"
            );
        }
        *playbooks_guard =
            ConfigVersion::new(playbooks, playbooks_revision, Some(self.playbooks_path()));
        *playbooks_loaded_at = now;
        self.detector_watches.configure(&self.fence, &correlation);
        *correlation_guard =
            ConfigVersion::new(correlation, correlation_revision, Some(correlation_source));
        *correlation_loaded_at = now;
        let mut reloaded = vec![
            "inventory".to_string(),
            "playbooks".to_string(),
            "correlation".to_string(),
        ];
        if let Some((alerting, revision, source)) = alerting {
            alerting_guard.value = alerting_guard.value.reconfigured(alerting);
            alerting_guard.revision = revision;
            alerting_guard.source = Some(source);
            alerting_guard.restart_required = false;
            *alerting_loaded_at = now;
            reloaded.push("alerting".to_string());
        } else if inline_alerting_differs {
            // The file's inline alerting differs from the running copy. Keep
            // the running service and make every save answer restart_required
            // without reading a file that may no longer exist.
            alerting_guard.restart_required = true;
            alerting_guard.source = Some(self.config_dir.join(main_file));
        } else {
            // No alerting.yaml and inline alerting matches the running copy:
            // adopt the prefixd.yaml revision and source so saves keep working.
            alerting_guard.revision = self.config_revision_key.revision(
                "alerting",
                ConfigSourceKind::Inline,
                main_content.as_bytes(),
            );
            alerting_guard.source = Some(self.config_dir.join(main_file));
            alerting_guard.restart_required = false;
        }
        tracing::info!(reloaded = ?reloaded, "reloaded configuration");
        if !restart_required.is_empty() {
            // Key names only; values may hold secrets.
            tracing::warn!(keys = ?restart_required, "prefixd.yaml changes need a restart");
        }
        Ok(Ok(ReloadReport {
            protection,
            reloaded,
            restart_required,
            mode_changes,
            observe_switches,
            observe_switches_incomplete,
            warnings: checks.warnings,
        }))
    }

    /// Compare file alerting with the running copy using the same serialized
    /// shape and `diff_keys` walk as `restart_required`.
    fn alerting_configuration_differs(
        &self,
        running: &crate::alerting::AlertingConfig,
        file: &crate::alerting::AlertingConfig,
    ) -> Result<bool> {
        let to_value = |alerting: &crate::alerting::AlertingConfig| {
            serde_json::to_value(alerting)
                .map_err(|e| PrefixdError::Internal(format!("alerting: {e}")))
        };
        let mut keys = Vec::new();
        diff_keys("", &to_value(running)?, &to_value(file)?, &mut keys);
        Ok(!keys.is_empty())
    }

    /// `prefixd.yaml` keys whose file value differs from the running settings.
    /// Correlation is hot-reloaded. Alerting is compared with `running_alerting`
    /// when given, and skipped when `alerting.yaml` hot-reloads it.
    fn restart_required(
        &self,
        file: &Settings,
        running_alerting: Option<&crate::alerting::AlertingConfig>,
    ) -> Result<Vec<String>> {
        use crate::alerting::AlertingConfig;
        let internal = |e: serde_json::Error| PrefixdError::Internal(format!("settings: {e}"));
        let to_value = |settings: &Settings, alerting: Option<&AlertingConfig>| {
            let mut value = serde_json::to_value(settings).map_err(internal)?;
            if let Some(object) = value.as_object_mut() {
                object.remove("correlation");
                object.remove("alerting");
                if let Some(alerting) = alerting {
                    let alerting = serde_json::to_value(alerting).map_err(internal)?;
                    object.insert("alerting".into(), alerting);
                }
            }
            Ok::<_, PrefixdError>(value)
        };
        let running = to_value(&self.settings, running_alerting)?;
        let new = to_value(file, running_alerting.map(|_| &file.alerting))?;
        let mut keys = Vec::new();
        diff_keys("", &running, &new, &mut keys);
        Ok(keys)
    }
}

/// What a successful reload published and what still needs a restart.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    pub protection: Impact,
    pub reloaded: Vec<String>,
    pub restart_required: Vec<String>,
    /// Playbooks whose mode this reload changed, with the new mode.
    pub mode_changes: Vec<(String, crate::config::PlaybookMode)>,
    /// Playbooks that enforced before and now only observe.
    pub observe_switches: Vec<crate::config::ObserveSwitch>,
    /// A `PUT` would refuse the same edit, so the list may lack something.
    pub observe_switches_incomplete: bool,
    /// Limit issues for the running limits and issues the next start would
    /// only warn about, each reported once.
    pub warnings: Vec<String>,
}

/// Why a reload failed. Nothing was published either way.
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    #[error("confirmation required for the reviewed protection change")]
    Unconfirmed(Box<ProtectionReview>),
    /// A required file is absent or a file failed to load or validate.
    #[error("{file}: {detail}")]
    Invalid { file: &'static str, detail: String },
    #[error(transparent)]
    Internal(#[from] PrefixdError),
}

impl ReloadError {
    /// Operator-facing message. Loader text is echoed only for files that hold
    /// no secrets: `prefixd.yaml` and `alerting.yaml` errors can quote values.
    pub fn public_message(&self) -> String {
        match self {
            Self::Unconfirmed(_) => "review protection loss and retry with confirm_protection_loss; running configuration unchanged".into(),
            Self::Invalid { file, detail }
                if matches!(*file, "inventory.yaml" | "playbooks.yaml") =>
            {
                format!(
                    "reload failed: {file} is invalid: {detail}; running configuration unchanged"
                )
            }
            Self::Invalid { file, .. } => format!(
                "reload failed: {file} is invalid; running configuration unchanged; see controller log"
            ),
            Self::Internal(_) => {
                "reload failed; running configuration unchanged; see controller log".to_string()
            }
        }
    }
}

fn invalid(file: &'static str, error: impl std::fmt::Display) -> ReloadError {
    ReloadError::Invalid {
        file,
        detail: error.to_string(),
    }
}

/// Dotted paths whose values differ. A key on one side only reports its
/// parent, because map keys can be operator data.
fn diff_keys(path: &str, a: &serde_json::Value, b: &serde_json::Value, out: &mut Vec<String>) {
    use serde_json::Value;
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            let same_keys = a.len() == b.len() && a.keys().all(|key| b.contains_key(key));
            if !same_keys && !path.is_empty() {
                out.push(path.to_string());
                return;
            }
            let keys: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for key in keys {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                match (a.get(key), b.get(key)) {
                    (Some(a), Some(b)) => diff_keys(&path, a, b, out),
                    _ => out.push(path),
                }
            }
        }
        _ if a != b => out.push(path.to_string()),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{AppState, diff_keys};
    use crate::alerting::{AlertingConfig, AlertingService};
    use crate::api::auth::{AuthPrincipal, Credential, Principal};
    use crate::config::{BgpMode, Inventory, Playbooks, Settings};
    use crate::domain::{Operator, OperatorRole};
    use serde_json::json;
    use std::sync::Arc;

    const ALERTING: &str = "destinations:\n  - type: pagerduty\n    routing_key: ordering-key\n";

    /// State over a complete, writable reload directory whose `alerting.yaml`
    /// names the destination already running.
    fn reload_state() -> (tempfile::TempDir, Arc<AppState>) {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        let (alerting, _) = AlertingConfig::from_yaml(ALERTING).unwrap();
        settings.alerting = alerting;
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in [
            ("prefixd.yaml", serde_saphyr::to_string(&settings).unwrap()),
            ("inventory.yaml", "customers: []\n".into()),
            (
                "playbooks.yaml",
                include_str!("../configs/playbooks.yaml").into(),
            ),
            ("alerting.yaml", ALERTING.into()),
        ] {
            std::fs::write(dir.path().join(name), content).unwrap();
        }
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(crate::db::MockRepository::new()),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            dir.path().to_path_buf(),
        )
        .unwrap();
        (dir, state)
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_reload_preserves_receipts_until_retirement() {
        let (_dir, state) = reload_state();
        let path = state.correlation_path();
        let write = |interval| {
            std::fs::write(
                &path,
                format!("sources: {{watchdog: {{heartbeat_interval_seconds: {interval}}}}}"),
            )
            .unwrap()
        };
        let watches = &state.detector_watches;
        let fence = &state.fence;
        let detail = || serde_json::to_value(watches.snapshot(fence).1).unwrap();
        write(90);
        state.reload_config().await.unwrap();
        let ticket = watches.begin(fence, &fence.begin_turn().unwrap()).unwrap();
        watches.accept(fence, ticket, "watchdog", None).unwrap();
        tokio::time::advance(std::time::Duration::from_secs(70)).await;
        state.reload_config().await.unwrap();
        assert_eq!(detail()[0]["last_heartbeat_age_seconds"], 70);
        write(59);
        assert!(state.reload_config().await.is_err());
        assert_eq!(detail()[0]["liveness"], "current");
        write(60);
        state.reload_config().await.unwrap();
        assert_eq!(detail()[0]["liveness"], "silent");
        std::fs::write(&path, "sources: {}").unwrap();
        state.reload_config().await.unwrap();
        assert_eq!(detail(), json!([]));
        write(60);
        state.reload_config().await.unwrap();
        assert!(watches.accept(fence, ticket, "watchdog", None).is_err());
        assert_eq!(detail()[0]["liveness"], "waiting");
        assert_eq!(detail()[0]["last_heartbeat_age_seconds"], json!(null));
    }

    async fn running_alerting(state: &AppState) -> Arc<AlertingService> {
        state.alerting.read().await.clone()
    }

    // Each published service must keep trigger/resolve ordering, so a resolve
    // after a reload still stops a trigger retry from before it.
    #[tokio::test]
    async fn reload_config_keeps_alerting_order_map() {
        let (_dir, state) = reload_state();
        let before = running_alerting(&state).await;
        let report = state.reload_config().await.unwrap();
        assert!(report.reloaded.contains(&"alerting".to_string()));
        let after = running_alerting(&state).await;
        assert!(!Arc::ptr_eq(&before, &after), "reload kept the old service");
        assert!(
            after.shares_orders_with(&before),
            "reload dropped pending alert ordering"
        );
    }

    #[tokio::test]
    async fn reload_refuses_names_that_an_index_cannot_hold() {
        let long = "n".repeat(256);
        for (file, field) in [("inventory.yaml", "customer_id"), ("prefixd.yaml", "pop")] {
            let (dir, state) = reload_state();
            let path = dir.path().join(file);
            let text = if field == "pop" {
                let mut settings = state.settings.clone();
                settings.pop = long.clone();
                serde_saphyr::to_string(&settings).unwrap()
            } else {
                format!("customers:\n  - {{customer_id: {long}, name: A, prefixes: []}}\n")
            };
            std::fs::write(path, text).unwrap();
            match state.reload_config().await.unwrap_err() {
                crate::ReloadError::Invalid {
                    file: named,
                    detail,
                } => {
                    assert_eq!(named, file);
                    let expected = format!("{field} exceeds maximum length of 255 bytes");
                    assert!(detail.contains(&expected), "{detail}");
                    assert!(!detail.contains("nnnn"), "{detail}");
                }
                other => panic!("expected invalid {file}, got {other}"),
            }
            assert!(state.inventory.read().await.customers.is_empty());
        }
    }

    #[tokio::test]
    async fn reload_refuses_duplicate_inventory_owners_and_keeps_running_inventory() {
        let (dir, state) = reload_state();
        std::fs::write(
            dir.path().join("inventory.yaml"),
            "customers:\n  - {customer_id: a, name: A, prefixes: [203.0.113.0/24]}\n  - {customer_id: b, name: B, prefixes: [203.0.113.0/24]}\n",
        )
        .unwrap();
        let error = state.reload_config().await.unwrap_err();
        match &error {
            crate::ReloadError::Invalid { file, detail } => {
                assert_eq!(*file, "inventory.yaml");
                assert!(detail.contains("203.0.113.0/24"), "{detail}");
                assert!(detail.contains('a') && detail.contains('b'), "{detail}");
            }
            other => panic!("expected invalid inventory, got {other}"),
        }
        assert!(state.inventory.read().await.customers.is_empty());
    }

    /// Removing the customer behind a provider prefix succeeds and warns, and
    /// the controller can start again with the same files.
    #[tokio::test]
    async fn reload_warns_about_a_provider_prefix_outside_the_inventory() {
        let (dir, mut state) = reload_state();
        Arc::get_mut(&mut state).unwrap().settings.blackhole = crate::config::parse_yaml(
            "{enabled: true, leased: true, next_hop_ipv4: 192.0.2.66, upstreams: [\
               {name: transit-a, marker: '64500:900:1', edge_routers: [198.51.100.9],\
                prefixes: [203.0.113.0/24]}]}",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("prefixd.yaml"),
            serde_saphyr::to_string(&state.settings).unwrap(),
        )
        .unwrap();
        let logs = crate::test_support::CapturedLogs::default();
        let _guard = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let expected =
            "provider transit-a: prefix 203.0.113.0/24 overlaps no inventory prefix or asset";
        for (inventory, count) in [
            (
                "customers:\n  - {customer_id: a, name: A, prefixes: [203.0.113.0/28, 198.51.100.0/24]}\n",
                0,
            ),
            (
                "customers:\n  - {customer_id: a, name: A, prefixes: [198.51.100.0/24]}\n",
                1,
            ),
        ] {
            std::fs::write(dir.path().join("inventory.yaml"), inventory).unwrap();
            state.reload_config().await.unwrap();
            assert_eq!(logs.text().matches(expected).count(), count, "{inventory}");
        }
        assert!(!logs.text().contains("64500:900:1"));
        crate::config::AppConfig::load(dir.path()).unwrap();

        // A backend without the lease is refused here, not only at the next start.
        let file = dir.path().join("prefixd.yaml");
        let mut settings = state.settings.clone();
        settings.bgp.mode = crate::config::BgpMode::Gobgp;
        settings.bgp.gobgp_grpc = "127.0.0.1:50051".into();
        std::fs::write(&file, serde_saphyr::to_string(&settings).unwrap()).unwrap();
        let lease = "blackhole.upstreams requires the rustbgpd injection lease";
        match state.reload_config().await.unwrap_err() {
            crate::ReloadError::Invalid { file, detail } => {
                assert_eq!(file, "prefixd.yaml");
                assert!(detail.contains(lease), "{detail}");
            }
            other => panic!("expected invalid settings, got {other}"),
        }
        let error = crate::config::Settings::load(&file).unwrap_err();
        assert!(error.to_string().contains(lease), "{error}");
    }

    #[tokio::test]
    async fn stale_running_revision_is_refused_even_when_the_file_matches() {
        let (_dir, state) = reload_state();
        let path = state.alerting_path();
        let mut guard = state.alerting.write().await;
        let expected = guard.revision.clone();
        assert_eq!(guard.source.as_deref(), Some(path.as_path()));
        guard.revision = "stale-running-revision".into();
        let result = state.check_config_revision("alerting", &expected, &guard, &path);
        assert_eq!(
            result,
            Err(super::ConfigRevisionError::Conflict(
                super::ConfigConflictReason::VersionChanged
            ))
        );
    }

    #[tokio::test]
    async fn alerting_put_keeps_alerting_order_map() {
        use crate::api::error::Json;
        use axum::extract::State;
        let (_dir, state) = reload_state();
        let before = running_alerting(&state).await;
        let admin = AuthPrincipal(Some(Principal::Operator(
            Operator {
                operator_id: uuid::Uuid::new_v4(),
                username: "admin".into(),
                password_hash: Default::default(),
                role: OperatorRole::Admin,
                created_at: jiff::Timestamp::now(),
                created_by: None,
                last_login_at: None,
            },
            Credential::Token,
        )));
        let revision = state.alerting.read().await.revision.clone();
        let update = crate::api::handlers::AlertingUpdate::Valid(
            serde_json::from_value(json!({
                "revision": revision,
                "destinations": [{ "type": "pagerduty", "routing_key": "ordering-key" }]
            }))
            .unwrap(),
        );
        let response = axum::response::IntoResponse::into_response(
            crate::api::handlers::update_alerting_config(
                State(Arc::clone(&state)),
                axum::Extension(state.fence.begin_turn().unwrap()),
                admin,
                Ok(Json(update)),
            )
            .await
            .unwrap(),
        );
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let after = running_alerting(&state).await;
        assert!(!Arc::ptr_eq(&before, &after), "PUT kept the old service");
        assert!(
            after.shares_orders_with(&before),
            "PUT dropped pending alert ordering"
        );
    }

    fn diff(a: serde_json::Value, b: serde_json::Value) -> Vec<String> {
        let mut out = Vec::new();
        diff_keys("", &a, &b, &mut out);
        out
    }

    #[test]
    fn diff_keys_reports_dotted_paths_and_never_values() {
        let running = json!({"timers": {"a": 1, "b": {"c": "x"}}, "pop": "p1", "list": [1]});
        assert!(diff(running.clone(), running.clone()).is_empty());
        assert_eq!(
            diff(
                running.clone(),
                json!({"timers": {"a": 1, "b": {"c": "y"}}, "pop": "p1", "list": [1]})
            ),
            ["timers.b.c"]
        );
        assert_eq!(
            diff(
                running.clone(),
                json!({"timers": {"a": 1, "b": {"c": "x"}}, "pop": "p1", "list": [2]})
            ),
            ["list"]
        );
        // Added and removed keys name the parent, not the (possibly data) key.
        assert_eq!(
            diff(
                running.clone(),
                json!({"timers": {"a": 1, "b": {"c": "x", "secret-name": 1}}, "pop": "p1", "list": [1]})
            ),
            ["timers.b"]
        );
        assert_eq!(
            diff(
                running.clone(),
                json!({"timers": {"b": {"c": "x"}}, "pop": "p1", "list": [1]})
            ),
            ["timers"]
        );
        // A top-level key is a schema field name.
        assert_eq!(
            diff(
                running,
                json!({"timers": {"a": 1, "b": {"c": "x"}}, "list": [1]})
            ),
            ["pop"]
        );
    }
}
