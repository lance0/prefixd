use super::*;
use crate::{
    AppState,
    bgp::*,
    config::OperationMode,
    db::{DbBudget, RepositoryTrait},
    domain::*,
    error::{ConflictCause, PrefixdError, Result, WithdrawalOutcome},
    fence::Turn,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::Instant};

/// Every window this controller issues expires within this interval of issue.
pub const WINDOW_SECONDS: u32 = 30;
/// rustbgpd's cap on any window's lifetime (ADR-0144 `H`). Draining intent that
/// another controller process admitted waits this long, because that process
/// may have issued longer windows than this one.
const SERVER_WINDOW_CAP: Duration = Duration::from_secs(120);
/// Lifecycle passes start this often. A pass still running after its budget is
/// cancelled and latches every profile, so consecutive renewals of one owner
/// are at most a period plus a budget apart. The budget also covers the COMMIT
/// of a row's save: a cancelled one may still land, so the next pass reads every
/// row again and drains whatever it finds.
const PASS_PERIOD_SECONDS: u64 = 5;
const PASS_BUDGET_SECONDS: u64 = 4;
/// A renewal caps the owner's deadline at its window's expiry. Reuse a cached
/// window only while it outlives the next renewal by a margin.
const WINDOW_REUSE: Duration = Duration::from_secs(PASS_PERIOD_SECONDS + PASS_BUDGET_SECONDS + 3);
/// Export reads stop this long after a pass starts, leaving the rest of the
/// budget to persist changes. Unread rows keep their earlier evidence.
const EXPORT_BUDGET: Duration = Duration::from_secs(3);
/// One export read never waits longer than this.
const EXPORT_READ: Duration = Duration::from_secs(2);

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessState {
    Ready,
    NotReady,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, utoipa::ToSchema)]
pub struct ProfileState {
    pub armed: bool,
    pub ready: bool,
    pub readiness: ReadinessState,
    pub observed_at: Option<Timestamp>,
    pub latch_reason: Option<String>,
    #[serde(skip)]
    #[schema(ignore)]
    valid_until: Option<Instant>,
}

impl ProfileState {
    fn eligible(&self) -> bool {
        self.armed && self.ready && self.valid_until.is_some_and(|until| Instant::now() < until)
    }
    fn latch(&mut self, reason: &str) {
        if self.armed || self.latch_reason.is_none() {
            self.latch_reason = Some(reason.into());
        }
        self.armed = false;
    }
}

#[derive(Default)]
struct Runtime {
    profiles: HashMap<String, ProfileState>,
    drains: HashMap<Uuid, Instant>,
    windows: HashMap<String, (GuardedStamp, Instant)>,
    initialized: bool,
    epoch: Option<u64>,
    /// Rotates export reads so a fixed budget cannot always skip the same rows.
    export_cursor: usize,
}

/// One guarded inventory read, parsed once so per-row checks stay linear.
struct Observed<'a> {
    /// Destination and key of every local rule, guarded or ordinary. A
    /// destination-less rule affects every victim of its family, except this
    /// controller's own return leg, which is classified by its source host.
    selectors: Vec<(ipnet::IpNet, String)>,
    /// Source component and key of every other local rule (ADR 030 R5).
    sources: Vec<(ipnet::IpNet, String)>,
    /// Key to guarded entry.
    guarded: HashMap<String, &'a GuardedObservation>,
}

impl<'a> Observed<'a> {
    /// A return leg counts as this controller's only when its owner, key,
    /// community and revision match a durable row's return leg.
    fn new(inventory: &'a GuardedInventory, durable: &[Diversion]) -> Result<Self> {
        let returns: HashMap<String, &GuardedRule> = durable
            .iter()
            .filter_map(|row| row.return_rule.as_ref())
            .map(|rule| (rule.nlri.compute_hash(), rule))
            .collect();
        let invalid = || PrefixdError::Internal("invalid local speaker inventory".into());
        let count = inventory.len() + inventory.other_matches.len();
        let mut selectors = Vec::with_capacity(count);
        let mut sources = vec![];
        let mut guarded = HashMap::with_capacity(inventory.len());
        for (nlri, entry) in inventory
            .iter()
            .map(|entry| (&entry.rule.nlri, Some(entry)))
            .chain(inventory.other_matches.iter().map(|nlri| (nlri, None)))
        {
            let key = nlri.compute_hash();
            let own_return = entry.is_some_and(|entry| {
                returns
                    .get(&key)
                    .is_some_and(|rule| rule.same_admission(&entry.rule))
            });
            let source = nlri
                .src_prefix
                .as_deref()
                .map(|source| source.parse::<ipnet::IpNet>().map_err(|_| invalid()))
                .transpose()?;
            let prefix = match (own_return, source) {
                (true, Some(source)) => source,
                _ if nlri.dst_prefix.is_empty() => match nlri.ip_version() {
                    IpVersion::V4 => "0.0.0.0/0",
                    IpVersion::V6 => "::/0",
                }
                .parse()
                .map_err(|_| invalid())?,
                _ => nlri.dst_prefix.parse().map_err(|_| invalid())?,
            };
            if let (false, Some(source)) = (own_return, source) {
                sources.push((source, key.clone()));
            }
            if let Some(entry) = entry {
                guarded.insert(key.clone(), entry);
            }
            // A global match with no prefix component names no family, so it
            // affects every victim of both.
            if nlri.dst_prefix.is_empty() && nlri.scope.is_none() && source.is_none() {
                selectors.push(("::/0".parse().map_err(|_| invalid())?, key.clone()));
            }
            selectors.push((prefix, key));
        }
        Ok(Self {
            selectors,
            sources,
            guarded,
        })
    }
    /// Another local rule, guarded or ordinary, affects this row's victim. A
    /// pair also refuses any other rule whose source contains the victim.
    fn foreign_victim_overlap(&self, row: &Diversion, keys: &[String]) -> Result<bool> {
        let victim = row
            .rule
            .victim()
            .ok_or_else(|| PrefixdError::Internal("invalid saved diversion".into()))?;
        let other = |(prefix, key): &(ipnet::IpNet, String)| {
            prefix.contains(&victim) && !keys.contains(key)
        };
        Ok(self.selectors.iter().any(other)
            || row.return_rule.is_some() && self.sources.iter().any(other))
    }
    fn has_key(&self, key: &str) -> bool {
        self.selectors.iter().any(|(_, other)| other == key)
    }
}

/// A database error whose row may be stored: a lost COMMIT reply, or the
/// first withdrawal save's lost COMMIT. Either one stops the turn.
fn commit_unknown(error: &PrefixdError) -> bool {
    matches!(
        error,
        PrefixdError::Database(_) | PrefixdError::WithdrawalCommitUnknown(_)
    )
}

/// The safelist read once per pass, with the repository's overlap semantics.
fn safelisted(entries: &[crate::db::SafelistEntry], victim: std::net::IpAddr) -> Result<bool> {
    for entry in entries {
        let prefix = entry
            .prefix
            .parse::<ipnet::IpNet>()
            .or_else(|_| {
                entry
                    .prefix
                    .parse::<std::net::IpAddr>()
                    .map(ipnet::IpNet::from)
            })
            .map_err(|_| PrefixdError::Internal("invalid safelist prefix".into()))?;
        if prefix.contains(&victim) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Replace one leg's export evidence, keeping unchanged evidence and its first
/// observation time so a steady pass writes nothing. A failed read keeps the
/// last successful peers as historical evidence beside the error.
fn observe_exports(
    evidence: &mut Option<DiversionExportObservation>,
    result: std::result::Result<Vec<PeerExport>, &str>,
) {
    let previous = evidence.take();
    let next = match result {
        Ok(peers) => DiversionExportObservation {
            observed_at: Timestamp::now(),
            peers,
            error: None,
        },
        Err(error) => DiversionExportObservation {
            error: Some(error.into()),
            ..previous.clone().unwrap_or(DiversionExportObservation {
                observed_at: Timestamp::now(),
                peers: vec![],
                error: None,
            })
        },
    };
    *evidence = Some(match previous {
        Some(previous) if previous.peers == next.peers && previous.error == next.error => previous,
        _ => next,
    });
}

/// The persisted lifecycle fields a pass may change.
type Lifecycle = (
    DiversionStatus,
    Option<GuardedStamp>,
    Option<String>,
    Option<String>,
    Option<DiversionExportObservation>,
    Option<DiversionExportObservation>,
);

fn lifecycle(row: &Diversion) -> Lifecycle {
    (
        row.status,
        row.generation,
        row.withdrawal_reason.clone(),
        row.last_error.clone(),
        row.export_observation.clone(),
        row.return_export_observation.clone(),
    )
}

pub struct ScrubberController {
    incarnation: Uuid,
    runtime: Mutex<Runtime>,
    client: Option<reqwest::Client>,
    tokens: HashMap<String, String>,
}

/// A diversion withdrawal failure with the outcome the controller knows.
#[derive(Debug)]
pub(crate) struct DiversionWithdrawalFailure {
    pub(crate) withdrawal: WithdrawalOutcome,
    pub(crate) error: PrefixdError,
}

impl From<PrefixdError> for DiversionWithdrawalFailure {
    fn from(error: PrefixdError) -> Self {
        Self::unknown(error)
    }
}

impl DiversionWithdrawalFailure {
    fn not_saved(error: PrefixdError) -> Self {
        Self {
            withdrawal: WithdrawalOutcome::NotSaved,
            error,
        }
    }

    fn unknown(error: PrefixdError) -> Self {
        Self {
            withdrawal: WithdrawalOutcome::Unknown,
            error,
        }
    }

    fn pending(error: PrefixdError) -> Self {
        Self {
            withdrawal: WithdrawalOutcome::Pending,
            error,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Readiness {
    profile: String,
    revision: String,
    policy_binding: String,
    observed_at: Timestamp,
    valid_until: Timestamp,
    process_ready: bool,
    filters_ready: bool,
    target_reachable: bool,
    capacity_available: bool,
    canary_passed: bool,
    export_isolated: bool,
    /// Required exactly when the profile has a return leg (ADR 030 R6).
    #[serde(default)]
    return_leg: Option<ReturnReadiness>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReturnReadiness {
    policy_binding: String,
    export_isolated: bool,
    canary_passed: bool,
}

impl Readiness {
    fn state(self, profile: &ScrubberProfile, now: Timestamp) -> Result<ProfileState> {
        let return_ready = match (&profile.return_leg, &self.return_leg) {
            (None, None) => true,
            (Some(leg), Some(report)) if leg.policy_binding == report.policy_binding => {
                report.export_isolated && report.canary_passed
            }
            _ => {
                return Err(PrefixdError::InvalidRequest(
                    "scrubber readiness return leg does not match its profile".into(),
                ));
            }
        };
        if self.profile != profile.id
            || self.revision != profile.revision
            || self.policy_binding != profile.policy_binding
            || self.observed_at > now + jiff::SignedDuration::from_secs(2)
            || self.valid_until <= now
            || self.valid_until <= self.observed_at
            || self.valid_until - self.observed_at > jiff::SignedDuration::from_secs(10)
        {
            return Err(PrefixdError::InvalidRequest(
                "stale or mismatched scrubber readiness".into(),
            ));
        }
        let ready = self.process_ready
            && self.filters_ready
            && self.target_reachable
            && self.capacity_available
            && self.canary_passed
            && self.export_isolated
            && return_ready;
        Ok(ProfileState {
            ready,
            readiness: if ready {
                ReadinessState::Ready
            } else {
                ReadinessState::NotReady
            },
            observed_at: Some(self.observed_at),
            valid_until: Some(
                Instant::now()
                    + std::time::Duration::try_from(self.valid_until - now)
                        .map_err(|_| PrefixdError::InvalidRequest("expired readiness".into()))?,
            ),
            ..Default::default()
        })
    }
}

/// Keep the same repository from the first ownership check through the last
/// save, including the single-row reconciliation of an operator request.
struct ScrubberDb<'a> {
    state: &'a AppState,
    repo: Arc<dyn RepositoryTrait>,
}

impl<'a> ScrubberDb<'a> {
    fn interactive(state: &'a AppState) -> Result<Self> {
        let budget = DbBudget::new(None, Duration::from_secs(1));
        Ok(Self {
            state,
            repo: state.repo.clone().for_lifecycle(budget)?,
        })
    }
}

impl ScrubberController {
    /// A profile may not disappear or retarget while its original withdrawal
    /// obligations remain. Startup stays unarmed even when configuration agrees.
    pub async fn check_startup(state: &AppState) -> Result<()> {
        let rows = state.repo.list_diversions(&state.settings.pop).await?;
        for row in rows {
            if !state.settings.scrubber.enabled || state.settings.mode != OperationMode::Enforced {
                return Err(PrefixdError::Config(
                    "drain enforced diversions before disabling scrubbers or changing mode".into(),
                ));
            }
            let profile = Self::profile(state, &row.profile.id).map_err(|_| {
                PrefixdError::Config(
                    "drain outstanding diversion before removing its profile".into(),
                )
            })?;
            if profile.snapshot() != row.profile
                || !Self::scope_agrees(state, profile, &row.rule)?
                || !profile.matches_target(&row.rule)
                || Self::owner(state, &profile.id)? != row.rule.owner
            {
                return Err(PrefixdError::Config(
                    "drain outstanding diversion before changing its profile or policy binding"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    fn scope_agrees(
        state: &AppState,
        profile: &ScrubberProfile,
        rule: &GuardedRule,
    ) -> Result<bool> {
        let scope = state.settings.bgp.resolve_scope(&profile.scope)?;
        Ok(
            scope.as_ref().map(|scope| &scope.identity) == rule.nlri.scope.as_ref()
                && scope
                    .as_ref()
                    .map(|scope| scope.route_targets.as_slice())
                    .unwrap_or_default()
                    == rule.route_targets,
        )
    }

    pub fn new(settings: &crate::config::Settings) -> Result<Self> {
        settings
            .scrubber
            .validate_with(&settings.blackhole, &settings.bgp)?;
        let mut runtime = Runtime::default();
        let mut tokens = HashMap::new();
        for profile in &settings.scrubber.profiles {
            crate::observability::metrics::SCRUBBER_READY
                .with_label_values(&[&profile.id])
                .set(0.0);
            crate::observability::metrics::SCRUBBER_ARMED
                .with_label_values(&[&profile.id])
                .set(0.0);
            runtime.profiles.insert(
                profile.id.clone(),
                ProfileState {
                    latch_reason: Some("startup: explicit re-arm required".into()),
                    ..Default::default()
                },
            );
            if settings.scrubber.enabled && settings.mode == OperationMode::Enforced {
                let token = std::env::var(&profile.readiness_token_env)
                    .ok()
                    .filter(|v| !v.is_empty() && v.len() <= 4096 && !v.contains(['\r', '\n']))
                    .ok_or_else(|| {
                        PrefixdError::Config(
                            "scrubber readiness credential is missing or invalid".into(),
                        )
                    })?;
                tokens.insert(profile.id.clone(), token);
            }
        }
        let mut client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .https_only(true);
        if let Some(path) = &settings.scrubber.readiness_ca_cert {
            let pem = std::fs::read(path).map_err(|_| {
                PrefixdError::Config("cannot read scrubber readiness CA certificate".into())
            })?;
            if pem.len() > 262_144 {
                return Err(PrefixdError::Config(
                    "scrubber readiness CA certificate is too large".into(),
                ));
            }
            let certificate = reqwest::Certificate::from_pem(&pem).map_err(|_| {
                PrefixdError::Config("invalid scrubber readiness CA certificate".into())
            })?;
            client = client.add_root_certificate(certificate);
        }
        // Building it can fail, for example when no CA certificate loads. Only
        // enabled scrubbers need it, so otherwise that must not stop startup.
        let client = match client.build() {
            Ok(client) => Some(client),
            Err(_) if !settings.scrubber.enabled => None,
            Err(_) => {
                return Err(PrefixdError::Config(
                    "cannot initialize scrubber readiness client".into(),
                ));
            }
        };
        Ok(Self {
            incarnation: Uuid::new_v4(),
            runtime: Mutex::new(runtime),
            client,
            tokens,
        })
    }

    fn profile<'a>(state: &'a AppState, id: &str) -> Result<&'a ScrubberProfile> {
        if !state.settings.scrubber.enabled {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "scrubber diversion is disabled",
            ));
        }
        state
            .settings
            .scrubber
            .profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| PrefixdError::NotFound("unknown scrubber profile".into()))
    }

    async fn probe(&self, profile: &ScrubberProfile) -> Result<ProfileState> {
        let token = self
            .tokens
            .get(&profile.id)
            .ok_or_else(|| PrefixdError::Config("readiness credential unavailable".into()))?;
        let client = self.client.as_ref().ok_or_else(|| {
            PrefixdError::Internal("scrubber readiness client unavailable".into())
        })?;
        let mut response = client
            .get(&profile.readiness_url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| PrefixdError::Internal("scrubber readiness unavailable".into()))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(PrefixdError::Internal("scrubber readiness refused".into()));
        }
        let mut body = vec![];
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| PrefixdError::Internal("scrubber readiness read failed".into()))?
        {
            if body.len() + chunk.len() > 4096 {
                return Err(PrefixdError::Internal(
                    "scrubber readiness response too large".into(),
                ));
            }
            body.extend(chunk);
        }
        let report: Readiness = serde_json::from_slice(&body)
            .map_err(|_| PrefixdError::Internal("invalid scrubber readiness response".into()))?;
        report.state(profile, Timestamp::now())
    }

    fn latch_all(runtime: &mut Runtime, reason: &str) {
        runtime.windows.clear();
        for (id, profile) in runtime.profiles.iter_mut() {
            profile.latch(reason);
            crate::observability::metrics::SCRUBBER_ARMED
                .with_label_values(&[id])
                .set(0.0);
        }
        Self::publish_profiles(&runtime.profiles);
    }

    fn publish_profiles(profiles: &HashMap<String, ProfileState>) {
        for (id, profile) in profiles {
            let fresh = profile
                .valid_until
                .is_some_and(|until| Instant::now() < until);
            crate::observability::metrics::SCRUBBER_READY
                .with_label_values(&[id])
                .set(f64::from(u8::from(profile.ready && fresh)));
            crate::observability::metrics::SCRUBBER_ARMED
                .with_label_values(&[id])
                .set(f64::from(u8::from(profile.armed)));
        }
    }

    fn failed(runtime: &mut Runtime, row: &mut Diversion, reason: &str) {
        if let Some(profile) = runtime.profiles.get_mut(&row.profile.id) {
            profile.latch(reason);
        }
        runtime.windows.remove(&row.profile.id);
        row.status = DiversionStatus::Withdrawing;
        row.withdrawal_reason.get_or_insert(reason.into());
        row.last_error = Some("local lifecycle could not be confirmed".into());
        crate::observability::metrics::SCRUBBER_LIFECYCLE_FAILURES.inc();
        Self::publish_profiles(&runtime.profiles);
    }

    fn expire_readiness(runtime: &mut Runtime) {
        for (id, profile) in &mut runtime.profiles {
            if !profile
                .valid_until
                .is_some_and(|until| Instant::now() < until)
            {
                profile.ready = false;
                profile.readiness = ReadinessState::Unknown;
                if profile.armed {
                    profile.latch("readiness expired; explicit re-arm required");
                    runtime.windows.remove(id);
                }
            }
        }
    }

    /// Latches every profile and answers `FenceLost` once `turn` has ended, or
    /// while the last pass ran in another turn. Only a pass records its turn.
    fn ensure_epoch(runtime: &mut Runtime, turn: &Turn) -> Result<()> {
        if runtime.epoch != Some(turn.epoch()) || turn.ensure().is_err() {
            Self::latch_all(runtime, "controller ownership changed");
            return Err(PrefixdError::FenceLost);
        }
        Ok(())
    }

    /// [`Self::ensure_epoch`] for a request. Dry-run runs no pass and so records
    /// no epoch: there only the request's own turn counts.
    fn ensure_request(state: &AppState, runtime: &mut Runtime, turn: &Turn) -> Result<()> {
        if state.settings.mode == OperationMode::DryRun {
            return turn.ensure();
        }
        Self::ensure_epoch(runtime, turn)
    }

    /// Stop the turn on fence loss or a database error that could be a lost
    /// COMMIT reply. Only known refusals can be handled from this snapshot.
    async fn save(
        db: &ScrubberDb<'_>,
        runtime: &mut Runtime,
        turn: &Turn,
        row: &Diversion,
        action: &str,
    ) -> Result<Option<PrefixdError>> {
        let (saved, ensured) = Self::save_and_check(db, runtime, turn, row, action).await;
        if let Some(error) = ensured {
            return Err(error);
        }
        match saved {
            Err(error) if commit_unknown(&error) => {
                Self::latch_all(runtime, "durable diversion outcome unknown");
                Err(error)
            }
            result => Ok(result.err()),
        }
    }

    /// Save one diversion row and also report a post-save turn loss. Keeping
    /// the repository result separate lets the withdrawal report whether its
    /// first write committed.
    async fn save_and_check(
        db: &ScrubberDb<'_>,
        runtime: &mut Runtime,
        turn: &Turn,
        row: &Diversion,
        action: &str,
    ) -> (Result<()>, Option<PrefixdError>) {
        let saved = db.repo.save_diversion(row, action, Some(turn.held())).await;
        let ensured = Self::ensure_request(db.state, runtime, turn).err();
        (saved, ensured)
    }

    pub async fn profiles(&self) -> HashMap<String, ProfileState> {
        let mut runtime = self.runtime.lock().await;
        Self::expire_readiness(&mut runtime);
        Self::publish_profiles(&runtime.profiles);
        runtime.profiles.clone()
    }

    pub async fn arm(&self, state: &AppState, id: &str, revision: &str, actor: &str) -> Result<()> {
        let profile = Self::profile(state, id)?;
        if profile.revision != revision {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "profile revision changed",
            ));
        }
        let fresh = self.probe(profile).await?;
        let mut runtime = self.runtime.lock().await;
        Self::expire_readiness(&mut runtime);
        let _guard = state.mitigation_lock.lock().await;
        let turn = state.fence.begin_turn()?;
        state.verified_speaker_binding()?;
        let refused = || {
            PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "re-arm requires fresh readiness and completed local withdrawal",
            )
        };
        if !runtime.initialized
            || !fresh.ready
            || !fresh
                .valid_until
                .is_some_and(|until| Instant::now() < until)
        {
            return Err(refused());
        }
        // Nothing read or done in an ended turn decides anything here.
        let db = ScrubberDb::interactive(state)?;
        let rows = db.repo.list_diversions(&state.settings.pop).await;
        Self::ensure_epoch(&mut runtime, &turn)?;
        if rows?.iter().any(|row| row.profile.id == id) {
            return Err(refused());
        }
        if runtime
            .profiles
            .get(id)
            .is_some_and(|profile| profile.armed)
        {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "profile is already armed",
            ));
        }
        // Successful issue proves the released guarded entry point, without adding a rule.
        let speaker = state
            .announcer
            .guarded_flowspec()
            .ok_or_else(|| PrefixdError::Config("guarded FlowSpec unsupported".into()))?;
        let owner = Self::owner(state, id)?;
        let inventory = speaker.guarded_inventory().await;
        Self::ensure_epoch(&mut runtime, &turn)?;
        if inventory?.iter().any(|entry| entry.rule.owner == owner) {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "profile owner still holds guarded intent; re-arm is refused",
            ));
        }
        let issued = speaker.issue_window(&owner, WINDOW_SECONDS, &turn).await;
        Self::ensure_epoch(&mut runtime, &turn)?;
        issued?;
        let audit = crate::observability::AuditEntry::new(
            crate::observability::ActorType::Operator,
            Some(actor.into()),
            "scrubber_arm",
            Some("scrubber_profile"),
            Some(id.into()),
            serde_json::json!({"revision":revision}),
        );
        let audited = db.repo.insert_scrubber_audit(&audit, turn.held()).await;
        Self::ensure_epoch(&mut runtime, &turn)?;
        audited?;
        if !fresh
            .valid_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "readiness expired before re-arm",
            ));
        }
        runtime.profiles.insert(
            id.into(),
            ProfileState {
                armed: true,
                latch_reason: None,
                ..fresh
            },
        );
        runtime.windows.remove(id);
        Self::publish_profiles(&runtime.profiles);
        let _ = state
            .ws_broadcast
            .send(crate::ws::WsMessage::ScrubberUpdated {
                profile: id.into(),
                state: runtime.profiles[id].clone(),
            });
        Ok(())
    }

    fn owner(state: &AppState, id: &str) -> Result<String> {
        let binding = state
            .verified_speaker_binding()?
            .ok_or_else(|| PrefixdError::Config("scrubber needs a registered speaker".into()))?;
        let hash = Sha256::new()
            .chain_update(binding.owner().as_bytes())
            .chain_update(b"\0scrubber\0")
            .chain_update(id.as_bytes())
            .finalize();
        Ok(format!("prefixd.scrub.{}", hex::encode(&hash[..16])))
    }

    pub async fn prepare(
        &self,
        state: &AppState,
        req: &super::api::CreateDiversion,
        actor: &str,
        turn: &Turn,
    ) -> Result<Diversion> {
        self.prepare_with_repo(state, state.repo.as_ref(), req, actor, turn)
            .await
    }

    async fn prepare_with_repo(
        &self,
        state: &AppState,
        repo: &dyn RepositoryTrait,
        req: &super::api::CreateDiversion,
        actor: &str,
        turn: &Turn,
    ) -> Result<Diversion> {
        // The return leg takes TCP flags from its profile, never from the request.
        if req.scope.tcp_flags.is_some() {
            return Err(PrefixdError::InvalidRequest(
                "diversion scope does not accept TCP flags".into(),
            ));
        }
        if req.scope.icmp_type.is_some() || req.scope.icmp_code.is_some() {
            return Err(PrefixdError::InvalidRequest(
                "diversion scope does not accept ICMP type or code".into(),
            ));
        }
        if let Some(protocol) = req.scope.protocol
            && !req.scope.dst_ports.is_empty()
            && !crate::domain::protocol_has_ports(Some(protocol))
        {
            return Err(PrefixdError::InvalidRequest(format!(
                "protocol {protocol} cannot be combined with dst_ports: only TCP and UDP have ports"
            )));
        }
        let profile = Self::profile(state, &req.profile)?;
        state.verified_speaker_binding()?;
        let scope = state.settings.bgp.resolve_scope(&profile.scope)?;
        if req.scope.scope.is_some()
            && req.scope.scope.as_ref() != scope.as_ref().map(|scope| &scope.identity)
        {
            return Err(PrefixdError::InvalidRequest(
                "diversion scope must match its configured profile".into(),
            ));
        }
        state
            .announcer
            .register_scope(scope.as_ref().map(|scope| &scope.identity))?;
        let mut nlri = req.scope.clone();
        nlri.scope = scope.as_ref().map(|scope| scope.identity.clone());
        let prefix: ipnet::IpNet = nlri
            .dst_prefix
            .parse()
            .map_err(|_| PrefixdError::InvalidRequest("diversion needs a host CIDR".into()))?;
        nlri.dst_prefix = prefix.to_string();
        crate::domain::refuse_nul("reason", Some(&req.reason))?;
        if prefix.prefix_len() != prefix.max_prefix_len()
            || !profile
                .destinations
                .iter()
                .any(|net| net.contains(&prefix.addr()))
            || req.ttl_seconds == 0
            || req.ttl_seconds > profile.max_ttl_seconds
            || req.reason.trim().is_empty()
            || req.reason.len() > 1024
        {
            return Err(PrefixdError::InvalidRequest(
                "invalid diversion host, lifetime or reason".into(),
            ));
        }
        validate_string_len(&req.reason, "reason", MAX_STRING_LEN)?;
        nlri.dst_ports = canonical_ports(&nlri.dst_ports);
        nlri.src_ports = canonical_ports(&nlri.src_ports);
        nlri.src_prefix = nlri
            .src_prefix
            .as_deref()
            .map(canonical_source_prefix)
            .transpose()
            .map_err(|e| PrefixdError::InvalidRequest(e.to_string()))?;
        let context = state
            .inventory
            .read()
            .await
            .lookup_prefix(&prefix)?
            .ok_or_else(|| {
                PrefixdError::InvalidRequest(
                    "diversion requires unambiguous inventory ownership".into(),
                )
            })?;
        let mut match_only = nlri.clone();
        match_only.scope = None;
        let mut criteria: MatchCriteria =
            serde_json::from_value(serde_json::to_value(&match_only)?)?;
        criteria.scope = scope.clone();
        let intent = MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some(context.customer_id.clone()),
            service_id: None,
            pop: state.settings.pop.clone(),
            match_criteria: criteria,
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: req.ttl_seconds,
            reason: req.reason.clone(),

            unban_hold_seconds: 0,
        };
        crate::guardrails::Guardrails::with_timers(
            state.settings.guardrails.clone(),
            state.settings.quotas.clone(),
            &state.settings.timers,
        )
        .validate(&intent, repo, repo.is_safelisted(&nlri.dst_prefix).await?)
        .await?;
        let rule = GuardedRule {
            route_targets: scope.map(|scope| scope.route_targets).unwrap_or_default(),
            nlri,
            target: profile.target(prefix.addr().is_ipv4())?,
            redirect_route_target: profile.redirect_route_target.clone(),
            owner: Self::owner(state, &profile.id)?,
            revision: 1,
            export_community: None,
        };
        rule.validate()?;
        let return_rule = derive_return(&rule, profile.return_leg.as_ref())?;
        let now = state.clock.now();
        Ok(Diversion {
            id: Uuid::new_v4(),
            controller_incarnation: self.incarnation,
            controller_epoch: turn.epoch(),
            pop: state.settings.pop.clone(),
            customer_id: context.customer_id,
            profile: profile.snapshot(),
            rule,
            created_at: now,
            expires_at: now + jiff::SignedDuration::from_secs(req.ttl_seconds.into()),
            actor: actor.into(),
            reason: req.reason.clone(),
            dry_run: state.settings.mode == OperationMode::DryRun,
            status: if state.settings.mode == OperationMode::DryRun {
                DiversionStatus::Simulated
            } else {
                DiversionStatus::Pending
            },
            withdrawal_reason: None,
            withdrawal_actor: None,
            windows: vec![],
            generation: None,
            last_error: None,
            export_observation: None,
            return_rule,
            return_export_observation: None,
        })
    }

    pub fn confirmation(row: &Diversion) -> Result<String> {
        let mut confirmation = format!(
            "{} -> {} via {}@{}",
            serde_json::to_string(&row.rule.nlri)?,
            row.rule.target_description()?,
            row.profile.id,
            row.profile.revision
        );
        if !row.rule.route_targets.is_empty() {
            confirmation.push_str(&format!(
                " scope RTs {}",
                serde_json::to_string(&row.rule.route_targets)?
            ));
        }
        // A pair confirms both legs exactly; the return leg has no destination.
        if let (Some(leg), Some(profile)) = (&row.return_rule, &row.profile.return_leg) {
            confirmation.push_str(&format!(
                "; return leg destination any {} -> {} community {} peers {}",
                serde_json::to_string(&leg.nlri)?,
                leg.target_description()?,
                leg.export_community.as_deref().unwrap_or_default(),
                serde_json::to_string(&profile.router_peers)?
            ));
        }
        Ok(confirmation)
    }

    pub async fn create(
        &self,
        state: &AppState,
        req: &super::api::CreateDiversion,
        actor: &str,
    ) -> Result<Diversion> {
        let mut runtime = self.runtime.lock().await;
        let turn = state.fence.begin_turn()?;
        Self::ensure_request(state, &mut runtime, &turn)?;
        Self::expire_readiness(&mut runtime);
        let _guard = state.mitigation_lock.lock().await;
        Self::ensure_request(state, &mut runtime, &turn)?;
        let db = ScrubberDb::interactive(state)?;
        let prepared = self
            .prepare_with_repo(state, db.repo.as_ref(), req, actor, &turn)
            .await;
        // Nothing read in an ended turn latches a profile or refuses the request.
        Self::ensure_request(state, &mut runtime, &turn)?;
        let row = match prepared {
            Ok(row) => row,
            Err(error) => {
                if error.status_code().is_server_error() {
                    Self::latch_all(&mut runtime, "durable admission checks unavailable");
                }
                return Err(error);
            }
        };
        if req.confirmation.as_deref() != Some(Self::confirmation(&row)?.as_str()) {
            return Err(PrefixdError::InvalidRequest(
                "confirm the complete match, target and profile revision from preview".into(),
            ));
        }
        if !row.dry_run
            && (!runtime.initialized
                || !runtime
                    .profiles
                    .get(&row.profile.id)
                    .is_some_and(ProfileState::eligible))
        {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "profile must be ready and explicitly armed",
            ));
        }
        let admitted = db
            .repo
            .admit_diversion(
                &row,
                Self::profile(state, &row.profile.id)?,
                &state.settings.quotas,
                Some(turn.held()),
            )
            .await
            .map_err(|error| turn.refuse(error));
        let mut row = match admitted {
            Ok(row) => row,
            // Nothing was stored, so the outcome is known.
            Err(error @ (PrefixdError::Standby | PrefixdError::FenceLost)) => {
                Self::ensure_request(state, &mut runtime, &turn)?;
                return Err(error);
            }
            Err(error) => {
                if error.status_code().is_server_error() {
                    Self::latch_all(&mut runtime, "durable admission outcome unknown");
                }
                return Err(error);
            }
        };
        // COMMIT can outlast the turn. The stored row is the next owner's to
        // drain; a dry-run row is only a record.
        Self::ensure_request(state, &mut runtime, &turn)?;
        if !row.dry_run {
            if let Err(error) = self.drive(&db, &mut runtime, &turn, &mut row).await {
                Self::ensure_epoch(&mut runtime, &turn)?;
                if commit_unknown(&error) {
                    Self::latch_all(&mut runtime, "durable diversion outcome unknown");
                    // The admission committed; a lost COMMIT of the withdrawal
                    // it then needed leaves the create's outcome unknown.
                    return Err(match error {
                        PrefixdError::WithdrawalCommitUnknown(source) => {
                            PrefixdError::Database(source)
                        }
                        error => error,
                    });
                }
                Self::failed(
                    &mut runtime,
                    &mut row,
                    "admission could not be confirmed; explicit re-arm required",
                );
                tracing::warn!(code = %error.status_code(), routing_scope = ?row.rule.nlri.scope, route_targets = ?row.rule.route_targets, "scrubber admission latched");
                if let Some(error) =
                    Self::save(&db, &mut runtime, &turn, &row, "scrubber_latched").await?
                {
                    Self::latch_all(&mut runtime, "durable withdrawal unavailable");
                    return Err(error);
                }
                if matches!(error, PrefixdError::DatabaseBudgetExceeded) {
                    return Err(error);
                }
            }
            // A row that lost its authorization ends in a delete, not in a save.
            Self::ensure_epoch(&mut runtime, &turn)?;
        }
        let _ = state
            .ws_broadcast
            .send(crate::ws::WsMessage::DiversionUpdated {
                diversion: Box::new(row.clone()),
            });
        Ok(row)
    }

    pub async fn withdraw(
        &self,
        state: &AppState,
        id: Uuid,
        actor: &str,
        reason: String,
    ) -> Result<Diversion> {
        self.withdraw_with_outcome(state, id, actor, reason)
            .await
            .map_err(|failure| failure.error)
    }

    pub(crate) async fn withdraw_with_outcome(
        &self,
        state: &AppState,
        id: Uuid,
        actor: &str,
        reason: String,
    ) -> std::result::Result<Diversion, DiversionWithdrawalFailure> {
        crate::domain::refuse_nul("reason", Some(&reason))
            .map_err(DiversionWithdrawalFailure::not_saved)?;
        if reason.trim().is_empty() || reason.len() > 1024 {
            return Err(DiversionWithdrawalFailure::not_saved(
                PrefixdError::InvalidReason(
                    "reason must contain text and be at most 1024 UTF-8 bytes",
                ),
            ));
        }
        validate_string_len(&reason, "reason", MAX_STRING_LEN)
            .map_err(DiversionWithdrawalFailure::not_saved)?;
        let mut runtime = self.runtime.lock().await;
        let turn = state
            .fence
            .begin_turn()
            .map_err(DiversionWithdrawalFailure::not_saved)?;
        Self::ensure_request(state, &mut runtime, &turn)
            .map_err(DiversionWithdrawalFailure::not_saved)?;
        let _guard = state.mitigation_lock.lock().await;
        Self::ensure_request(state, &mut runtime, &turn)
            .map_err(DiversionWithdrawalFailure::not_saved)?;
        let db = ScrubberDb::interactive(state).map_err(DiversionWithdrawalFailure::not_saved)?;
        let found = db.repo.get_diversion(id).await;
        // Another controller may have finished this row since the turn ended.
        Self::ensure_request(state, &mut runtime, &turn)
            .map_err(DiversionWithdrawalFailure::not_saved)?;
        let mut row = found
            .map_err(DiversionWithdrawalFailure::not_saved)?
            .ok_or_else(|| {
                DiversionWithdrawalFailure::not_saved(PrefixdError::NotFound(
                    "unknown diversion".into(),
                ))
            })?;
        if row.pop != state.settings.pop {
            return Err(DiversionWithdrawalFailure::not_saved(
                PrefixdError::conflict(ConflictCause::WrongPop, "diversion belongs to another POP"),
            ));
        }
        if row.status.outstanding() {
            row.status = DiversionStatus::Withdrawing;
            // The first withdrawal reason and requester are immutable.
            row.withdrawal_reason.get_or_insert(reason);
            row.withdrawal_actor.get_or_insert(actor.into());
            let action = "scrubber_withdraw_requested";
            let (saved, ensured) =
                Self::save_and_check(&db, &mut runtime, &turn, &row, action).await;
            match (saved, ensured) {
                (saved, Some(error)) => {
                    let withdrawal = match saved {
                        Ok(()) => WithdrawalOutcome::Pending,
                        Err(PrefixdError::WithdrawalCommitUnknown(_)) => WithdrawalOutcome::Unknown,
                        Err(_) => WithdrawalOutcome::NotSaved,
                    };
                    return Err(DiversionWithdrawalFailure { withdrawal, error });
                }
                (Ok(()), None) => {}
                (Err(error @ PrefixdError::WithdrawalCommitUnknown(_)), None) => {
                    Self::latch_all(&mut runtime, "durable diversion outcome unknown");
                    return Err(DiversionWithdrawalFailure::unknown(error));
                }
                (Err(error), None) => {
                    return Err(DiversionWithdrawalFailure::not_saved(error));
                }
            }
            if let Err(error) = self.drive(&db, &mut runtime, &turn, &mut row).await {
                Self::ensure_epoch(&mut runtime, &turn)
                    .map_err(DiversionWithdrawalFailure::pending)?;
                if commit_unknown(&error) {
                    Self::latch_all(&mut runtime, "durable diversion outcome unknown");
                    return Err(DiversionWithdrawalFailure::pending(error));
                }
                let before = lifecycle(&row);
                Self::failed(&mut runtime, &mut row, "withdrawal could not be confirmed");
                tracing::warn!(code = %error.status_code(), routing_scope = ?row.rule.nlri.scope, route_targets = ?row.rule.route_targets, "scrubber withdrawal remains pending");
                let action = "scrubber_withdraw_unconfirmed";
                if before != lifecycle(&row) {
                    let (saved, ensured) =
                        Self::save_and_check(&db, &mut runtime, &turn, &row, action).await;
                    if let Some(error) = ensured {
                        return Err(DiversionWithdrawalFailure::pending(error));
                    }
                    match saved {
                        Ok(()) => {}
                        Err(error) if commit_unknown(&error) => {
                            Self::latch_all(&mut runtime, "durable diversion outcome unknown");
                            return Err(DiversionWithdrawalFailure::pending(error));
                        }
                        Err(error) => {
                            Self::latch_all(&mut runtime, "durable withdrawal unavailable");
                            return Err(DiversionWithdrawalFailure::pending(error));
                        }
                    }
                }
                if matches!(error, PrefixdError::DatabaseBudgetExceeded) {
                    return Err(DiversionWithdrawalFailure::pending(error));
                }
            }
            Self::ensure_epoch(&mut runtime, &turn).map_err(DiversionWithdrawalFailure::pending)?;
        }
        let _ = state
            .ws_broadcast
            .send(crate::ws::WsMessage::DiversionUpdated {
                diversion: Box::new(row.clone()),
            });
        Ok(row)
    }

    /// Reconcile one row outside a lifecycle pass: admission or withdrawal.
    async fn drive(
        &self,
        db: &ScrubberDb<'_>,
        runtime: &mut Runtime,
        turn: &Turn,
        row: &mut Diversion,
    ) -> Result<()> {
        let durable = if row.status == DiversionStatus::Withdrawing {
            vec![]
        } else {
            let listed = db.repo.list_diversions(&db.state.settings.pop).await;
            Self::ensure_epoch(runtime, turn)?;
            listed?
        };
        let deadline = Instant::now() + EXPORT_READ;
        match self
            .reconcile(
                db,
                runtime,
                turn,
                std::slice::from_mut(row),
                &durable,
                deadline,
            )
            .await?
            .pop()
            .flatten()
        {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// This process admitted the row in this tenure of the fence, its profile is
    /// armed with fresh readiness, and its lifetime has not passed.
    fn current(&self, runtime: &Runtime, row: &Diversion, now: Timestamp) -> bool {
        row.controller_incarnation == self.incarnation
            && Some(row.controller_epoch) == runtime.epoch
            && runtime
                .profiles
                .get(&row.profile.id)
                .is_some_and(ProfileState::eligible)
            && row.expires_at > now
    }

    /// The diversions among `rows` whose announcement was confirmed locally and
    /// that nothing has stopped since. The stored status alone does not say so: a
    /// latched profile, a failed pass or a restart ends the authorization before
    /// any withdrawal is stored. This waits for a running lifecycle pass, and
    /// `rows` are from before it: a withdrawal in between shows one read later.
    pub(crate) async fn announced(
        &self,
        rows: &[Diversion],
        turn: &Turn,
        clock: &dyn crate::clock::Clock,
    ) -> std::collections::HashSet<Uuid> {
        let runtime = self.runtime.lock().await;
        let now = clock.now();
        rows.iter()
            .filter(|row| {
                row.status == DiversionStatus::Active
                    && row.withdrawal_reason.is_none()
                    && !row.dry_run
                    && runtime.epoch == Some(turn.epoch())
                    && self.current(&runtime, row, now)
            })
            .map(|row| row.id)
            .collect()
    }

    /// Make `row` one that this process admitted in `turn` under an armed profile.
    #[cfg(all(test, feature = "test-utils"))]
    pub(crate) async fn authorize_for_test(&self, row: &mut Diversion, turn: &Turn) {
        row.controller_incarnation = self.incarnation;
        row.controller_epoch = turn.epoch();
        let mut runtime = self.runtime.lock().await;
        runtime.epoch = Some(turn.epoch());
        runtime.profiles.insert(
            row.profile.id.clone(),
            ProfileState {
                armed: true,
                ready: true,
                valid_until: Some(Instant::now() + Duration::from_secs(3600)),
                ..Default::default()
            },
        );
    }

    #[cfg(all(test, feature = "test-utils"))]
    pub(crate) async fn latch_for_test(&self) {
        Self::latch_all(&mut *self.runtime.lock().await, "test");
    }

    /// Whether durable intent still authorizes a live diversion.
    fn authorized(
        &self,
        state: &AppState,
        runtime: &Runtime,
        inventory: &crate::config::Inventory,
        safelist: &[crate::db::SafelistEntry],
        row: &Diversion,
    ) -> Result<bool> {
        let prefix: ipnet::IpNet = row
            .rule
            .nlri
            .dst_prefix
            .parse()
            .map_err(|_| PrefixdError::InvalidRequest("invalid saved diversion".into()))?;
        Ok(self.current(runtime, row, state.clock.now())
            && Self::profile(state, &row.profile.id).is_ok_and(|p| {
                p.snapshot() == row.profile
                    && Self::scope_agrees(state, p, &row.rule).unwrap_or(false)
                    && p.matches_target(&row.rule)
            })
            && Self::owner(state, &row.profile.id)? == row.rule.owner
            && !safelisted(safelist, prefix.addr())?
            && inventory
                .lookup_prefix(&prefix)?
                .is_some_and(|owner| owner.customer_id == row.customer_id))
    }

    /// One serialized lifecycle step over durable rows. It reads the guarded
    /// inventory once, issues at most one window and one renewal per owner,
    /// reads back once and bounds export reads by `export_deadline`. Speaker
    /// work therefore grows with the number of profiles, not diversions.
    ///
    /// Returns each row's failure for the caller to latch. Authorization loss
    /// and a slow or failed export read are not failures: the first withdraws
    /// the row and the second degrades its evidence. `Err` applies to every row;
    /// `Standby` means that `turn` ended, and nothing more may be done in it. The
    /// caller checks `turn` before this, and again before it uses the result. In
    /// between it is checked after every wait for the database or the customer
    /// inventory, before an owner's window is opened, and after every guarded
    /// add and renewal, including a failed one, before any read-back or export
    /// read. A renewal that expires at the owner filter or up to the end of the
    /// renewal call is left for the next pass's ordinary lifetime withdrawal
    /// without failing or latching the profile; a failure while any renewed row
    /// is still live fails its rows and adds as before.
    /// Deletes name the exact rule and revision, windows are bounded authority
    /// spent only by checked calls, and reads change nothing.
    async fn reconcile(
        &self,
        db: &ScrubberDb<'_>,
        runtime: &mut Runtime,
        turn: &Turn,
        rows: &mut [Diversion],
        durable: &[Diversion],
        export_deadline: Instant,
    ) -> Result<Vec<Option<PrefixdError>>> {
        use DiversionStatus::{Active, Pending, Withdrawing, Withdrawn};
        let state = db.state;
        let conflict =
            |reason: &str| Some(PrefixdError::conflict(ConflictCause::ScrubberState, reason));
        Self::expire_readiness(runtime);
        state.verified_speaker_binding()?;
        let speaker = state
            .announcer
            .guarded_flowspec()
            .ok_or_else(|| PrefixdError::Config("guarded FlowSpec unsupported".into()))?;
        let mut failures: Vec<Option<PrefixdError>> = rows.iter().map(|_| None).collect();
        let before: Vec<_> = rows.iter().map(lifecycle).collect();

        // Durable withdrawal precedes any delete for intent that lost authorization.
        if rows.iter().any(|row| row.status != Withdrawing) {
            let safelist = db.repo.list_safelist().await;
            let authorized = {
                let inventory = state.inventory.read().await;
                Self::ensure_epoch(runtime, turn)?;
                let safelist = safelist?;
                rows.iter()
                    .map(|row| {
                        Ok(row.status == Withdrawing
                            || self.authorized(state, runtime, &inventory, &safelist, row)?)
                    })
                    .collect::<Result<Vec<_>>>()?
            };
            for ((row, failure), authorized) in rows.iter_mut().zip(&mut failures).zip(authorized) {
                if authorized {
                    continue;
                }
                row.status = Withdrawing;
                row.withdrawal_reason.get_or_insert(
                    "readiness, lifetime, ownership or configuration no longer authorizes diversion"
                        .into(),
                );
                let action = "scrubber_withdraw_requested";
                *failure = Self::save(db, runtime, turn, row, action).await?;
            }
        }

        // Delete early to restore ordinary routing, but retain durable exclusion
        // until old adds are unable to commit and a final exact delete/read passes.
        let mut finalize = vec![];
        for (index, row) in rows.iter().enumerate() {
            if failures[index].is_some() || row.status != Withdrawing {
                continue;
            }
            // Only this process's windows have a known lifetime.
            let wait = if row.controller_incarnation == self.incarnation {
                Duration::from_secs(WINDOW_SECONDS.into())
            } else {
                SERVER_WINDOW_CAP
            };
            let barrier = *runtime
                .drains
                .entry(row.id)
                .or_insert_with(|| Instant::now() + wait);
            // Inbound leg first, then the return leg. Each delete names its
            // recorded rule and revision, so a retry after an ambiguous delete
            // never removes a newer admission or a foreign rule.
            let mut failure = None;
            for leg in row.legs() {
                if let Err(error) = speaker.delete_guarded(leg, turn).await {
                    failure.get_or_insert(error);
                }
            }
            match failure {
                None if Instant::now() >= barrier => finalize.push(index),
                None => {}
                Some(error) => failures[index] = Some(error),
            }
        }

        let live: Vec<usize> = (0..rows.len())
            .filter(|&index| failures[index].is_none() && rows[index].status != Withdrawing)
            .collect();
        if live.is_empty() && finalize.is_empty() {
            return Ok(failures);
        }
        let inventory = match speaker.guarded_inventory().await {
            Ok(inventory) => inventory,
            Err(error) => {
                tracing::warn!(code = %error.status_code(), "guarded inventory unavailable");
                for &index in live.iter().chain(&finalize) {
                    failures[index] = conflict("guarded inventory unavailable");
                }
                return Ok(failures);
            }
        };
        let observed = Observed::new(&inventory, durable)?;
        for index in finalize {
            let row = &mut rows[index];
            if row
                .legs()
                .any(|leg| observed.has_key(&leg.nlri.compute_hash()))
            {
                failures[index] = conflict("diversion withdrawal is not confirmed");
                continue;
            }
            row.status = Withdrawn;
            row.last_error = None;
            failures[index] = Self::save(db, runtime, turn, row, "scrubber_withdrawn").await?;
            if failures[index].is_none() {
                runtime.drains.remove(&row.id);
            }
        }
        if live.is_empty() {
            return Ok(failures);
        }

        // Adopt an owner only when its complete inventory matches this
        // controller's durable intent.
        let mut known: HashMap<&str, HashMap<String, &GuardedRule>> = HashMap::new();
        let mut disputed = std::collections::HashSet::new();
        for intent in durable {
            let admissions = known.entry(intent.rule.owner.as_str()).or_default();
            for leg in intent.legs() {
                admissions.insert(leg.nlri.compute_hash(), leg);
            }
            if intent.controller_incarnation != self.incarnation
                || Some(intent.controller_epoch) != runtime.epoch
            {
                disputed.insert(intent.rule.owner.as_str());
            }
        }
        for (key, entry) in &observed.guarded {
            if known
                .get(entry.rule.owner.as_str())
                .is_some_and(|admissions| {
                    admissions
                        .get(key)
                        .is_none_or(|saved| !entry.rule.same_admission(saved))
                })
            {
                disputed.insert(entry.rule.owner.as_str());
            }
        }
        let mut owners: HashMap<String, Vec<usize>> = HashMap::new();
        for &index in &live {
            let row = &mut rows[index];
            let keys: Vec<String> = row.legs().map(|leg| leg.nlri.compute_hash()).collect();
            let held: Vec<_> = keys.iter().map(|key| observed.guarded.get(key)).collect();
            let existing = held[0];
            failures[index] = if disputed.contains(row.rule.owner.as_str())
                || !known.contains_key(row.rule.owner.as_str())
            {
                conflict("guarded owner inventory disagrees with this controller's durable intent")
            } else if observed.foreign_victim_overlap(row, &keys)? {
                conflict("another local rule affects the diversion victim")
            } else if keys
                .iter()
                .zip(&held)
                .any(|(key, held)| held.is_none() && observed.has_key(key))
            {
                conflict("diversion key is held by ordinary or foreign intent")
            } else if row.legs().zip(&held).any(|(leg, held)| {
                held.is_some_and(|existing| {
                    !existing.rule.same_admission(leg)
                        || existing.remaining_ms == 0
                        || row
                            .generation
                            .is_some_and(|generation| generation != existing.generation)
                })
            }) {
                conflict("guarded ownership or generation does not match durable intent")
            } else if held.iter().any(Option::is_some)
                && held.iter().any(|leg| {
                    leg.map(|leg| leg.generation) != existing.map(|first| first.generation)
                })
            {
                // A pair is never partially live (ADR 030 R3).
                conflict(
                    "diversion pair lost a leg or its shared generation; drain both legs and re-arm",
                )
            } else if existing.is_none() && row.status == Active {
                conflict("active diversion lost its speaker generation; drain and re-arm")
            } else if !runtime
                .profiles
                .get(&row.profile.id)
                .is_some_and(ProfileState::eligible)
            {
                conflict("scrubber readiness expired before dispatch")
            } else if existing.is_none() && row.windows.len() >= 2048 {
                conflict("diversion mutation history exhausted")
            } else {
                None
            };
            if failures[index].is_none() {
                if let Some(existing) = existing {
                    row.generation = Some(existing.generation);
                }
                owners
                    .entry(row.profile.id.clone())
                    .or_default()
                    .push(index);
            }
        }

        let mut mutated = vec![];
        for (profile, members) in owners {
            Self::ensure_epoch(runtime, turn)?;
            let owner = rows[members[0]].rule.owner.clone();
            let window = match self.window(runtime, speaker, &profile, &owner, turn).await {
                Ok(window) => window,
                Err(error) => {
                    tracing::warn!(code = %error.status_code(), "scrubber window unavailable");
                    for &index in &members {
                        failures[index] = conflict("mutation window unavailable");
                    }
                    continue;
                }
            };
            // A window authorizing an add is durable before dispatch, so an
            // unknown outcome stays bounded by a recorded authorization.
            let mut adds = vec![];
            let mut renewals = vec![];
            for &index in &members {
                let row = &mut rows[index];
                if row.generation.is_some() {
                    renewals.push(index);
                    continue;
                }
                if row.windows.last() != Some(&window) {
                    row.windows.push(window);
                }
                failures[index] = Self::save(db, runtime, turn, row, "scrubber_window").await?;
                if failures[index].is_none() {
                    adds.push(index);
                }
            }
            Self::ensure_epoch(runtime, turn)?;
            let eligible = runtime
                .profiles
                .get(&profile)
                .is_some_and(ProfileState::eligible);
            let now = state.clock.now();
            if !eligible {
                for &index in adds.iter().chain(&renewals) {
                    failures[index] = conflict(
                        "scrubber readiness or diversion lifetime expired before mutation",
                    );
                }
            } else {
                for &index in &adds {
                    if rows[index].expires_at <= now {
                        failures[index] = conflict(
                            "scrubber readiness or diversion lifetime expired before mutation",
                        );
                    }
                }
            }
            renewals.retain(|&index| failures[index].is_none() && rows[index].expires_at > now);
            adds.retain(|&index| failures[index].is_none());
            // The owner's rules share one generation and one lease deadline.
            // A shared renewal stays authorized while any renewed row is live.
            let generation = renewals.first().and_then(|&index| rows[index].generation);
            let uniform = renewals
                .iter()
                .all(|&index| rows[index].generation == generation);
            if let (Some(generation), true) = (generation, uniform) {
                let expires_at = renewals
                    .iter()
                    .map(|&index| rows[index].expires_at)
                    .max()
                    .unwrap_or_else(|| state.clock.now());
                let auth = AddAuth::new(turn, expires_at, state.clock.as_ref());
                match speaker
                    .renew_guarded(&owner, generation, window, WINDOW_SECONDS, auth)
                    .await
                {
                    Ok(_) => mutated.extend(&renewals),
                    Err(PrefixdError::Standby | PrefixdError::FenceLost) => {
                        Self::ensure_epoch(runtime, turn)?;
                        return Err(PrefixdError::FenceLost);
                    }
                    Err(error) => {
                        Self::ensure_epoch(runtime, turn)?;
                        let now = state.clock.now();
                        if renewals.iter().all(|&index| rows[index].expires_at <= now) {
                            // No renewed row is live. The next pass deletes these
                            // rows by exact rule and revision; adds may still run.
                        } else {
                            tracing::warn!(code = %error.status_code(), "scrubber renewal failed");
                            for &index in renewals.iter().chain(&adds) {
                                failures[index] = conflict("guarded renewal failed");
                            }
                            continue;
                        }
                    }
                }
            } else if !renewals.is_empty() {
                for &index in renewals.iter().chain(&adds) {
                    failures[index] = conflict("guarded owner reports several generations");
                }
                continue;
            }
            // A pair's adds share this window and pass: the return leg first,
            // then the inbound leg. Any refusal or unknown outcome fails the
            // whole row, which then drains both legs (ADR 030 R3).
            for index in adds {
                let row = &rows[index];
                let (mut generation, mut failure) = (None, None);
                for leg in row.return_rule.iter().chain([&row.rule]) {
                    let auth = AddAuth::new(turn, row.expires_at, state.clock.as_ref());
                    match speaker.add_guarded(leg, window, WINDOW_SECONDS, auth).await {
                        Ok(added) if generation.is_none_or(|first| first == added) => {
                            generation = Some(added);
                        }
                        Ok(_) => {
                            failure = conflict("diversion legs report different lease generations");
                            break;
                        }
                        Err(PrefixdError::Standby | PrefixdError::FenceLost) => {
                            Self::ensure_epoch(runtime, turn)?;
                            return Err(PrefixdError::FenceLost);
                        }
                        Err(error) => {
                            Self::ensure_epoch(runtime, turn)?;
                            failure = Some(error);
                            break;
                        }
                    }
                }
                match failure {
                    None => {
                        rows[index].generation = generation;
                        mutated.push(index);
                    }
                    failure => failures[index] = failure,
                }
            }
        }
        if mutated.is_empty() {
            return Ok(failures);
        }

        let inventory = match speaker.guarded_inventory().await {
            Ok(inventory) => inventory,
            Err(error) => {
                tracing::warn!(code = %error.status_code(), "guarded read-back unavailable");
                for &index in &mutated {
                    failures[index] = conflict("guarded read-back unavailable");
                }
                return Ok(failures);
            }
        };
        let observed = Observed::new(&inventory, durable)?;
        let mut confirmed = vec![];
        for index in mutated {
            let row = &rows[index];
            let keys: Vec<String> = row.legs().map(|leg| leg.nlri.compute_hash()).collect();
            if observed.foreign_victim_overlap(row, &keys)? {
                failures[index] = conflict("local victim overlap appeared during mutation");
            } else if !row.legs().zip(&keys).all(|(leg, key)| {
                observed.guarded.get(key).is_some_and(|entry| {
                    entry.rule.same_admission(leg)
                        && entry.remaining_ms > 0
                        && Some(entry.generation) == row.generation
                })
            }) {
                // One read-back confirms both legs of a pair.
                failures[index] = conflict("guarded add is not confirmed by read-back");
            } else {
                confirmed.push(index);
            }
        }

        // Read new admissions first, then rotate established rows across passes.
        let Some(exports) = state.announcer.flowspec_export_observer() else {
            for index in confirmed {
                failures[index] = Some(PrefixdError::Config(
                    "scrubber export observation unsupported".into(),
                ));
            }
            return Ok(failures);
        };
        // Each leg is one read with its own evidence and peer set (ADR 030 R4).
        let legs = |index: usize| {
            [(index, false)]
                .into_iter()
                .chain(rows[index].return_rule.is_some().then_some((index, true)))
        };
        let (new, established): (Vec<usize>, Vec<usize>) = confirmed
            .iter()
            .partition(|&&index| rows[index].status == Pending);
        let new: Vec<_> = new.into_iter().flat_map(legs).collect();
        let mut established: Vec<_> = established.into_iter().flat_map(legs).collect();
        if !established.is_empty() {
            let start = runtime.export_cursor % established.len();
            established.rotate_left(start);
        }
        let mut read = 0;
        for &(index, return_leg) in new.iter().chain(&established) {
            let now = Instant::now();
            if now >= export_deadline {
                break;
            }
            if failures[index].is_some() {
                continue;
            }
            let row = &mut rows[index];
            let (rule, peers, evidence) = match (return_leg, &row.return_rule) {
                (true, Some(rule)) => (
                    rule,
                    row.profile
                        .return_leg
                        .as_ref()
                        .map(|leg| leg.router_peers.as_slice())
                        .unwrap_or_default(),
                    &mut row.return_export_observation,
                ),
                _ => (
                    &row.rule,
                    row.profile.router_peers.as_slice(),
                    &mut row.export_observation,
                ),
            };
            let result = match tokio::time::timeout_at(
                export_deadline.min(now + EXPORT_READ),
                exports.flowspec_exports(&rule.nlri),
            )
            .await
            {
                Ok(Ok(Some(peers))) => Ok(peers),
                Ok(Ok(None)) => Err("scrubber export inventory unavailable"),
                Ok(Err(_)) => Err("scrubber export observation failed"),
                Err(_) => Err("scrubber export observation timed out"),
            };
            if row.status != Pending {
                read += 1;
            }
            if result.as_ref().is_ok_and(|observed| {
                observed.iter().any(|peer| {
                    peer.disposition == ExportDisposition::Committed
                        && !peers.contains(&peer.peer_address)
                })
            }) {
                failures[index] = conflict(if return_leg {
                    "diversion return leg exported outside its router scope"
                } else {
                    "diversion exported outside configured router scope"
                });
                continue;
            }
            observe_exports(evidence, result);
        }
        runtime.export_cursor = runtime.export_cursor.wrapping_add(read);

        // Persist only real transitions; a steady renewal writes nothing.
        for index in confirmed {
            if failures[index].is_some() {
                continue;
            }
            let row = &mut rows[index];
            row.status = Active;
            row.last_error = None;
            let (status, generation, ..) = &before[index];
            let action = if *status != Active {
                "scrubber_observed_local"
            } else if *generation != row.generation {
                "scrubber_generation"
            } else {
                "scrubber_export_observed"
            };
            if before[index] != lifecycle(row) {
                failures[index] = Self::save(db, runtime, turn, row, action).await?;
            }
        }
        Ok(failures)
    }

    /// A profile's cached window, or a fresh one when the cache would expire
    /// before the next renewal could run.
    async fn window(
        &self,
        runtime: &mut Runtime,
        speaker: &dyn GuardedFlowSpecSpeaker,
        profile: &str,
        owner: &str,
        turn: &Turn,
    ) -> Result<GuardedStamp> {
        let started = Instant::now();
        if let Some((stamp, until)) = runtime.windows.get(profile)
            && *until > started + WINDOW_REUSE
        {
            return Ok(*stamp);
        }
        let issued = speaker.issue_window(owner, WINDOW_SECONDS, turn).await?;
        // Anchor the conservative cache horizon before the RPC, rather than
        // adding network delay to the server's remaining time.
        let until =
            started + Duration::from_millis(issued.remaining_ms.saturating_sub(1000).into());
        runtime
            .windows
            .insert(profile.into(), (issued.stamp, until));
        Ok(issued.stamp)
    }

    pub async fn tick(&self, state: &AppState) -> Result<()> {
        if !state.settings.scrubber.enabled || state.settings.mode == OperationMode::DryRun {
            return Ok(());
        }
        let started = Instant::now();
        let probes = futures_util::future::join_all(
            state
                .settings
                .scrubber
                .profiles
                .iter()
                .map(|p| async move { (&p.id, self.probe(p).await) }),
        )
        .await;
        self.pass(state, probes, started).await
    }

    /// Apply readiness probes, then reconcile every outstanding row once.
    async fn pass(
        &self,
        state: &AppState,
        probes: Vec<(&String, Result<ProfileState>)>,
        started: Instant,
    ) -> Result<()> {
        let mut runtime = self.runtime.lock().await;
        // A fresh report cannot erase a gap in readiness since the last pass.
        Self::expire_readiness(&mut runtime);
        let turn = state.fence.begin_turn().ok();
        let epoch = turn.as_ref().map(Turn::epoch);
        if epoch.is_none() || runtime.epoch.is_some() && runtime.epoch != epoch {
            Self::latch_all(&mut runtime, "controller ownership lost");
        }
        // The only place that records an epoch: requests wait for a pass in it.
        runtime.epoch = epoch;
        // Standby is a state, not a failed pass.
        let Some(turn) = turn else { return Ok(()) };
        let _guard = state.mitigation_lock.lock().await;
        Self::ensure_epoch(&mut runtime, &turn)?;
        state.verified_speaker_binding()?;
        let deadline = started + Duration::from_secs(PASS_BUDGET_SECONDS);
        let budget = DbBudget::new(Some(started..deadline), Duration::ZERO);
        let db = ScrubberDb {
            state,
            repo: state.repo.clone().for_lifecycle(budget)?,
        };
        let listed = db.repo.list_diversions(&state.settings.pop).await;
        Self::ensure_epoch(&mut runtime, &turn)?;
        let mut rows = match listed {
            Ok(rows) => rows,
            Err(error) => {
                Self::latch_all(&mut runtime, "durable intent unavailable");
                return Err(error);
            }
        };
        for (id, probe) in probes {
            let current = runtime
                .profiles
                .get_mut(id)
                .expect("configured profile state");
            let before = (current.armed, current.readiness);
            match probe {
                Ok(fresh) => {
                    current.ready = fresh.ready;
                    current.readiness = fresh.readiness;
                    current.observed_at = fresh.observed_at;
                    current.valid_until = fresh.valid_until;
                    if !current.ready {
                        current.latch("scrubber not ready");
                    }
                }
                Err(_) => {
                    current.ready = false;
                    current.readiness = ReadinessState::Unknown;
                    current.valid_until = None;
                    current.latch("scrubber readiness unknown");
                }
            }
            if before != (current.armed, current.readiness) {
                let audit = crate::observability::AuditEntry::new(
                    crate::observability::ActorType::System,
                    Some("scrubber".into()),
                    "scrubber_readiness",
                    Some("scrubber_profile"),
                    Some(id.clone()),
                    serde_json::json!({"revision":Self::profile(state,id)?.revision,"state":current}),
                );
                let audited = db.repo.insert_scrubber_audit(&audit, turn.held()).await;
                Self::ensure_epoch(&mut runtime, &turn)?;
                if let Err(error) = audited {
                    Self::latch_all(&mut runtime, "readiness audit unavailable");
                    return Err(error);
                }
            }
        }
        if !runtime.initialized {
            Self::latch_all(&mut runtime, "startup drain: explicit re-arm required");
            runtime.initialized = true;
        }
        for profile in &state.settings.scrubber.profiles {
            for status in [
                DiversionStatus::Pending,
                DiversionStatus::Active,
                DiversionStatus::Withdrawing,
            ] {
                crate::observability::metrics::SCRUBBER_INTENTS
                    .with_label_values(&[profile.id.as_str(), status.as_str()])
                    .set(
                        rows.iter()
                            .filter(|row| row.profile.id == profile.id && row.status == status)
                            .count() as f64,
                    );
            }
        }
        let before: Vec<_> = rows.iter().map(lifecycle).collect();
        let durable = rows.clone();
        let failures = match self
            .reconcile(
                &db,
                &mut runtime,
                &turn,
                &mut rows,
                &durable,
                started + EXPORT_BUDGET,
            )
            .await
        {
            Ok(failures) => failures,
            Err(error) if commit_unknown(&error) => {
                Self::latch_all(&mut runtime, "durable diversion outcome unknown");
                return Err(error);
            }
            Err(error) => {
                tracing::warn!(code = %error.status_code(), "scrubber lifecycle pass failed");
                rows.iter()
                    .map(|_| Some(PrefixdError::Internal("lifecycle pass failed".into())))
                    .collect()
            }
        };
        // The last read or speaker call may have outlasted the turn, also with no
        // row left to blame. From here on only `save` waits, and it checks again.
        Self::ensure_epoch(&mut runtime, &turn)?;
        for ((mut row, failure), before) in rows.into_iter().zip(failures).zip(before) {
            if let Some(error) = failure {
                tracing::warn!(code = %error.status_code(), "scrubber lifecycle latched");
                let unchanged = lifecycle(&row);
                Self::failed(
                    &mut runtime,
                    &mut row,
                    "diversion lifecycle failed; explicit re-arm required",
                );
                if unchanged != lifecycle(&row)
                    && let Some(storage) =
                        Self::save(&db, &mut runtime, &turn, &row, "scrubber_latched").await?
                {
                    Self::latch_all(&mut runtime, "durable withdrawal unavailable");
                    return Err(storage);
                }
            }
            if before != lifecycle(&row) {
                let _ = state
                    .ws_broadcast
                    .send(crate::ws::WsMessage::DiversionUpdated {
                        diversion: Box::new(row),
                    });
            }
        }
        Self::publish_profiles(&runtime.profiles);
        for (id, profile) in &runtime.profiles {
            let _ = state
                .ws_broadcast
                .send(crate::ws::WsMessage::ScrubberUpdated {
                    profile: id.clone(),
                    state: profile.clone(),
                });
        }
        Ok(())
    }

    /// Run one pass, and latch every profile unless it completed in its budget.
    async fn within_budget(state: &AppState, pass: impl Future<Output = Result<()>>) {
        let budget = Duration::from_secs(PASS_BUDGET_SECONDS);
        if !matches!(tokio::time::timeout(budget, pass).await, Ok(Ok(()))) {
            Self::latch_all(
                &mut *state.scrubber.runtime.lock().await,
                "scrubber reconciliation incomplete",
            );
            crate::observability::metrics::SCRUBBER_LIFECYCLE_FAILURES.inc();
            tracing::warn!("scrubber profiles latched after incomplete reconciliation");
        }
    }

    pub async fn run(state: Arc<AppState>) {
        let mut shutdown = state.subscribe_shutdown();
        let mut interval = tokio::time::interval(Duration::from_secs(PASS_PERIOD_SECONDS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=shutdown.recv()=>break,
                _=interval.tick()=>{
                    Self::within_budget(&state, state.scrubber.tick(&state)).await;
                }
            }
        }
    }
}
