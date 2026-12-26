use crate::api::error::Json;
use axum::{extract::State, http::StatusCode, response::IntoResponse};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;

use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::api::auth::require_auth;
use crate::error::ApiErrorCode;

use super::ErrorResponse;

/// Router session summary states. `unknown` means no peer observer; `error` means a failed read.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RouterSessionsStatus {
    Observed,
    NoPeers,
    Unknown,
    Error,
}

/// Per-peer observation states. `unsupported` means no peer observer.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PeerSessionsStatus {
    Observed,
    NoPeers,
    Unsupported,
    Error,
}

/// Speaker daemon health observation states.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DaemonHealthStatus {
    Observed,
    Error,
    Unsupported,
}

#[derive(Serialize, ToSchema)]
pub struct PublicHealthResponse {
    /// Health status (healthy, degraded)
    status: String,
    /// Controller (prefixd) version
    version: String,
    /// Authentication mode (none, bearer, credentials, mtls)
    auth_mode: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    oidc_enabled: bool,
}

#[derive(Serialize, ToSchema)]
pub struct SchemaHealth {
    /// Highest recorded migration, null for an empty ledger or an unavailable read.
    #[schema(required = true)]
    applied: Option<i32>,
    /// Latest migration embedded in this controller binary.
    expected: i32,
}

#[derive(Serialize, ToSchema)]
pub struct HealthResponse {
    /// Health status (healthy, degraded, standby)
    status: String,
    /// Configured controller operation mode (dry-run or enforced).
    #[schema(value_type = crate::config::OperationMode)]
    mode: &'static str,
    /// Controller (prefixd) version
    version: String,
    /// Controller build metadata, independent of its package version.
    build: crate::BuildIdentity,
    /// POP identifier
    pop: String,
    /// Seconds since the controller (prefixd) started
    uptime_seconds: u64,
    /// BGP session states by peer name
    bgp_sessions: std::collections::HashMap<String, String>,
    /// Number of active mitigations, null when the database read failed.
    #[schema(required = true)]
    active_mitigations: Option<u32>,
    /// Database connectivity status: `connected`, or `error: unavailable` with the error in the controller log
    database: String,
    /// Schema versions observed independently of the mitigation count.
    schema: SchemaHealth,
    /// Peer observation status (legacy field name)
    gobgp: ComponentHealth,
    /// Selected backend, capabilities and independent daemon observation
    speaker: SpeakerHealth,
    /// Authentication mode (none, bearer, credentials, mtls)
    auth_mode: String,
    /// Pending durable withdrawals for this controller's POP, read through the
    /// same backlog query as the scheduler sample. A failed read is `unknown`,
    /// never zero or null.
    withdrawal_backlog: WithdrawalBacklogHealth,
    /// Whether automatic mitigations are paused at this POP. A failed read is
    /// `unknown`, never `active`. A pause does not change `status`.
    automation: super::AutomationStatus,
    /// Enabled/disabled router session summary from health's fresh peer read.
    router_sessions: RouterSessionsHealth,
    /// Playbooks that only observe and install no rules (ADR 044).
    observing_playbooks: Vec<String>,
    /// Which detector sources keep their attacks open until the detector ends
    /// them (ADR 045), and for how long at most.
    open_attacks: OpenAttackSettings,
    /// Local detector receipts only. No effect on health or readiness.
    detector_watches: Vec<crate::domain::detector::WatchDetail>,
    /// Playbooks whose FlowSpec first step is outside the running TTL limits.
    playbook_ttl_warnings: Vec<String>,
    /// Current inventory and safelist warnings; null if coverage could not be read.
    #[schema(required = true)]
    protection_warnings: Option<Vec<String>>,
    /// Operations incident state for this POP: ok, degraded, unknown or
    /// not_evaluated (standby, dry run, or before the first reconciliation pass).
    operations: OperationsHealth,
    /// Every cause currently making `status` degraded; empty otherwise.
    reasons: Vec<HealthReason>,
}

#[derive(Serialize, ToSchema)]
pub struct OpenAttackSettings {
    /// The effective `reports_end` of each configured source, webhook adapter
    /// and of `fastnetmon` and `alertmanager`.
    sources: std::collections::BTreeMap<String, bool>,
    /// Maximum ages for these sources, by the action of the rule. An attack
    /// closes at the longer one.
    max_age_seconds: crate::config::OpenAttackMaxAge,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationsStatus {
    Ok,
    Degraded,
    Unknown,
    NotEvaluated,
}

#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OperationsReason {
    ReadFailed,
    NotConfirmed,
    DetectorWaiting,
}

#[derive(Serialize, ToSchema)]
pub struct OperationsHealth {
    /// `ok` (within 15 s, an evaluator step read every supported input, none
    /// confirmed degradation, and no incident is open), `degraded`, `unknown`
    /// or `not_evaluated`.
    #[schema(value_type = OperationsStatus)]
    status: &'static str,
    /// Why the state is `unknown`: `read_failed` (the incident read failed or
    /// timed out), `not_confirmed` (no clean evaluator step within 15 s,
    /// including a step with an unread input or a pending confirmation hold)
    /// or `detector_waiting` (only a detector watch without evidence yet keeps
    /// the last step from being clean).
    #[schema(value_type = Option<OperationsReason>)]
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    /// Open operations incidents for this POP, ordered `controller` then
    /// `detector` (at most one per class); empty unless `status` is `degraded`.
    incidents: Vec<crate::domain::OperationsIncident>,
}

impl OperationsHealth {
    fn not_evaluated() -> Self {
        Self {
            status: "not_evaluated",
            reason: None,
            incidents: Vec::new(),
        }
    }
    fn unknown(reason: &'static str) -> Self {
        Self {
            status: "unknown",
            reason: Some(reason),
            incidents: Vec::new(),
        }
    }
}

/// The operations state, and the fence epoch of its snapshot and read. The
/// caller checks that epoch against the fence it reports `status` from.
async fn observe_operations(
    state: &AppState,
    deadline: tokio::time::Instant,
) -> (OperationsHealth, Option<u64>) {
    // `health_detail` already read `is_active`; `epoch` refuses a standby.
    if state.is_dry_run() {
        return (OperationsHealth::not_evaluated(), None);
    }
    let Ok(epoch) = state.fence.epoch() else {
        return (OperationsHealth::not_evaluated(), None);
    };
    let snapshot = state.observations.current(Some(epoch));
    if snapshot.reconciliation.is_none() {
        return (OperationsHealth::not_evaluated(), Some(epoch));
    }
    let is_recent = |at: Option<tokio::time::Instant>| {
        at.is_some_and(|at| at.elapsed() <= std::time::Duration::from_secs(15))
    };
    let repo = match state.repo.clone().for_bounded_reads(deadline) {
        Ok(repo) => repo,
        Err(error) => {
            tracing::warn!(%error, "operations incident health check failed");
            return (OperationsHealth::unknown("read_failed"), Some(epoch));
        }
    };
    let health = match repo.open_operations_incidents(&state.settings.pop).await {
        Ok(incidents) if !incidents.is_empty() => OperationsHealth {
            status: "degraded",
            reason: None,
            incidents,
        },
        // `ok` needs a recent clean evaluator step in this epoch, not just no
        // row. Three missed 5-second ticks mean the evaluator may be wedged.
        Ok(_) if is_recent(snapshot.incidents_evaluated_at) => OperationsHealth {
            status: "ok",
            reason: None,
            incidents: Vec::new(),
        },
        Ok(_) if is_recent(snapshot.detectors_waiting_at) => {
            OperationsHealth::unknown("detector_waiting")
        }
        Ok(_) => OperationsHealth::unknown("not_confirmed"),
        Err(error) => {
            tracing::warn!(%error, "operations incident health check failed");
            OperationsHealth::unknown("read_failed")
        }
    };
    (health, Some(epoch))
}

#[derive(Serialize, ToSchema)]
pub struct HealthReason {
    /// Stable short reason code listed in the API reference.
    code: String,
    /// Operator guidance; never contains speaker error text, credentials or URLs.
    message: String,
}

#[derive(Serialize, ToSchema)]
pub struct RouterSessionsHealth {
    /// `observed`, `no_peers`, `unknown` or `error`.
    #[schema(value_type = RouterSessionsStatus)]
    status: &'static str,
    /// All configured peers reported by the speaker; absent for `unknown`/`error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    configured: Option<usize>,
    /// Configured peers administratively disabled; absent for `unknown`/`error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    disabled: Option<usize>,
    /// Established enabled peers; absent for `unknown`/`error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    established: Option<usize>,
    /// Administrative state keyed like bgp_sessions. Empty for no_peers, absent for unknown/error.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<std::collections::HashMap<String, crate::bgp::PeerAdminState>>)]
    admin_state: Option<std::collections::HashMap<String, &'static str>>,
    /// Enabled peers that are not Established, sorted by peer and capped at 32.
    down: Vec<RouterDownPeer>,
}

#[derive(Serialize, ToSchema)]
pub struct RouterDownPeer {
    peer: String,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct PeerSessionEntry {
    /// Peer identity as the speaker reports it, usually the address.
    peer: String,
    /// Peer address; differs from `peer` for interface-only peers.
    address: String,
    /// Raw BGP FSM state. Session health is not mitigation enforcement evidence.
    state: String,
    /// Administrative or latch state reported by the speaker.
    #[schema(value_type = crate::bgp::PeerAdminState)]
    admin_state: &'static str,
    /// Age of the current session in seconds, when established and reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    session_age_seconds: Option<f64>,
}

#[derive(Serialize, ToSchema)]
pub struct PeerSessionsResponse {
    /// `observed`, `no_peers`, `unsupported` or `error`.
    #[schema(value_type = PeerSessionsStatus)]
    status: &'static str,
    /// Controller time when the peer read started.
    observed_at: jiff::Timestamp,
    /// Per-peer rows for `observed` and `no_peers`; absent for `unsupported` or `error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    peers: Option<Vec<PeerSessionEntry>>,
}

impl RouterSessionsHealth {
    fn unavailable(status: &'static str) -> Self {
        Self {
            status,
            configured: None,
            disabled: None,
            established: None,
            admin_state: None,
            down: Vec::new(),
        }
    }

    fn from_peers(peers: &[crate::bgp::PeerStatus]) -> Self {
        let configured = peers.len();
        let disabled = peers.iter().filter(|peer| peer.is_admin_disabled()).count();
        let established = peers
            .iter()
            .filter(|peer| !peer.is_admin_disabled() && peer.is_up())
            .count();
        let mut down: Vec<_> = peers
            .iter()
            .filter(|peer| !peer.is_admin_disabled() && !peer.is_up())
            .map(|peer| RouterDownPeer {
                peer: peer.name.clone(),
                state: peer.down_state().to_string(),
                description: peer
                    .description
                    .as_deref()
                    .filter(|description| !description.is_empty())
                    .map(|description| description.chars().take(64).collect()),
            })
            .collect();
        down.sort_by(|left, right| left.peer.cmp(&right.peer));
        down.truncate(32);
        Self {
            status: if configured == 0 {
                "no_peers"
            } else {
                "observed"
            },
            configured: Some(configured),
            disabled: Some(disabled),
            established: Some(established),
            admin_state: Some(
                peers
                    .iter()
                    .map(|peer| (peer.name.clone(), peer.admin_state.as_str()))
                    .collect(),
            ),
            down,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct WithdrawalBacklogHealth {
    /// `observed` when the ledger read succeeded; `unknown` when it failed.
    status: String,
    /// Pending withdrawal requests for this POP; absent when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<u64>,
    /// Age in seconds of the oldest pending request; zero for an observed empty
    /// queue, absent when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    oldest_age_seconds: Option<f64>,
}

#[derive(Serialize, ToSchema)]
pub struct SpeakerHealth {
    backend: &'static str,
    /// Configured VPN families and local backend scope support;
    /// `observed_at` is when health checked it, not a daemon read.
    vpn_families: Vec<VpnFamilyCapability>,
    capabilities: crate::bgp::SpeakerCapabilities,
    /// Enforced detector blackholes run without the rustbgpd injection lease
    /// because `blackhole.leased` is off or the backend lacks support, so they
    /// stay announced if prefixd stops while the speaker runs.
    detector_unleased: bool,
    /// The controller's injection lease, present with `blackhole.leased` or
    /// `bgp.rustbgpd.leased_flowspec`: its state, the last renewal, and the TTL
    /// bound that stops renewal during a database outage.
    #[serde(skip_serializing_if = "Option::is_none")]
    lease: Option<crate::domain::LeaseHealth>,
    /// Export evidence of active enforced blackholes from the last
    /// reconciliation pass; present when the speaker reports export.
    #[serde(skip_serializing_if = "Option::is_none")]
    blackhole_exports: Option<crate::domain::BlackholeExportSummary>,
    /// FlowSpec export evidence from the same bounded reconciliation pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    flowspec_exports: Option<crate::domain::FlowSpecExportSummary>,
    daemon: DaemonHealthObservation,
    #[serde(skip_serializing_if = "Option::is_none")]
    scrubbers: Option<std::collections::HashMap<String, crate::scrubber::ProfileState>>,
    /// Enabled, but the profile snapshot could not be read before the deadline.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    scrubbers_unavailable: bool,
}

#[derive(Serialize, ToSchema)]
pub struct VpnFamilyCapability {
    family: crate::domain::VpnFlowSpecFamily,
    /// supported, unsupported, or error from the local backend scope check.
    status: &'static str,
    /// When health performed the local check; it performs a fresh check per request.
    observed_at: jiff::Timestamp,
}

fn observe_vpn_families(state: &AppState) -> Vec<VpnFamilyCapability> {
    use crate::domain::VpnFlowSpecFamily::{Ipv4, Ipv6};
    [Ipv4, Ipv6]
        .into_iter()
        .filter_map(|family| {
            let (name, policy) = state
                .settings
                .bgp
                .vpn_scopes
                .iter()
                .find(|(_, policy)| policy.family == family)?;
            let status = match policy.snapshot(name) {
                Ok(snapshot) => match state.announcer.register_scope(Some(&snapshot.identity)) {
                    Ok(()) => "supported",
                    Err(crate::error::PrefixdError::UnsupportedFlowSpecScope { .. }) => {
                        "unsupported"
                    }
                    Err(_) => "error",
                },
                Err(_) => "error",
            };
            Some(VpnFamilyCapability {
                family,
                status,
                observed_at: state.clock.now(),
            })
        })
        .collect()
}

#[derive(Serialize, ToSchema)]
pub struct DaemonHealthObservation {
    /// observed, error, or unsupported; independent of peer session state.
    #[schema(value_type = DaemonHealthStatus)]
    status: String,
    version: Option<String>,
    uptime_seconds: Option<u64>,
    ready: Option<bool>,
    /// Controller receipt time after a successful authenticated speaker RPC.
    observed_at: Option<jiff::Timestamp>,
}

impl WithdrawalBacklogHealth {
    fn unknown() -> Self {
        Self {
            status: "unknown".into(),
            pending: None,
            oldest_age_seconds: None,
        }
    }
}

async fn observe_withdrawal_backlog(state: &AppState) -> WithdrawalBacklogHealth {
    let target = match state.verified_speaker_binding() {
        Ok(binding) => binding.map(|binding| binding.target_id()),
        Err(error) => {
            tracing::warn!(%error, "withdrawal backlog health check failed");
            return WithdrawalBacklogHealth::unknown();
        }
    };
    match state
        .repo
        .withdrawal_backlog(&state.settings.pop, target)
        .await
    {
        Ok(backlog) => WithdrawalBacklogHealth {
            status: "observed".into(),
            pending: Some(u64::try_from(backlog.pending).unwrap_or(0)),
            oldest_age_seconds: Some(backlog.oldest_seconds),
        },
        Err(error) => {
            tracing::warn!(%error, "withdrawal backlog health check failed");
            WithdrawalBacklogHealth::unknown()
        }
    }
}

async fn observe_daemon_health(state: &AppState) -> DaemonHealthObservation {
    let Some(observer) = state.announcer.daemon_health_observer() else {
        return DaemonHealthObservation {
            status: "unsupported".into(),
            version: None,
            uptime_seconds: None,
            ready: None,
            observed_at: None,
        };
    };
    // Bound the added operational probe, including any adapter retries.
    match tokio::time::timeout(std::time::Duration::from_secs(2), observer.daemon_health()).await {
        Ok(Ok(health)) => DaemonHealthObservation {
            status: "observed".into(),
            version: health.version,
            uptime_seconds: Some(health.uptime_seconds),
            ready: Some(health.ready),
            observed_at: Some(state.clock.now()),
        },
        _ => DaemonHealthObservation {
            status: "error".into(),
            version: None,
            uptime_seconds: None,
            ready: None,
            observed_at: None,
        },
    }
}

#[derive(Serialize, ToSchema)]
pub struct ComponentHealth {
    /// Component status (connected, error, unsupported)
    status: String,
    /// Error message if status is error
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Health check endpoint
fn resolve_auth_mode(state: &AppState) -> String {
    serde_json::to_value(state.settings.http.auth.mode)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_else(|| "unknown".to_string())
}

struct PeerObservation {
    bgp_map: std::collections::HashMap<String, String>,
    gobgp: ComponentHealth,
    router_sessions: RouterSessionsHealth,
    fresh: Option<Vec<crate::bgp::PeerStatus>>,
    observed_at: jiff::Timestamp,
}

async fn observe_peers(state: &AppState) -> PeerObservation {
    // Session age is sampled before the speaker answers. Using the request
    // start widens the export freshness allowance toward fresh by the read time.
    let observed_at = state.clock.now();
    let observation = match state.announcer.peer_observer() {
        // Interactive read: the adapter's durable retry budget would hold the request.
        Some(observer) => Some(
            tokio::time::timeout(crate::bgp::GUARDED_RPC_DEADLINE, observer.session_status())
                .await
                .unwrap_or_else(|_| {
                    Err(crate::error::PrefixdError::Internal(format!(
                        "peer observation did not answer within {} s",
                        crate::bgp::GUARDED_RPC_DEADLINE.as_secs()
                    )))
                }),
        ),
        None => None,
    };
    match observation {
        None => PeerObservation {
            bgp_map: std::collections::HashMap::new(),
            gobgp: ComponentHealth {
                status: "unsupported".into(),
                error: None,
            },
            router_sessions: RouterSessionsHealth::unavailable("unknown"),
            fresh: None,
            observed_at,
        },
        Some(Ok(sessions)) => {
            let router_sessions = RouterSessionsHealth::from_peers(&sessions);
            let bgp_map = sessions
                .iter()
                .map(|peer| (peer.name.clone(), peer.state.to_string()))
                .collect();
            PeerObservation {
                bgp_map,
                gobgp: ComponentHealth {
                    status: "connected".to_string(),
                    error: None,
                },
                router_sessions,
                fresh: Some(sessions),
                observed_at,
            }
        }
        Some(Err(error)) => {
            super::log_database_error(&error, "health peer observation");
            PeerObservation {
                bgp_map: std::collections::HashMap::new(),
                gobgp: ComponentHealth {
                    status: "error".to_string(),
                    error: Some(error.public_message()),
                },
                router_sessions: RouterSessionsHealth::unavailable("error"),
                fresh: None,
                observed_at,
            }
        }
    }
}

/// Public health endpoint: minimal info safe for unauthenticated access
#[utoipa::path(
    get,
    path = "/v1/health",
    tag = "health",
    responses(
        (status = 200, description = "Service is healthy", body = PublicHealthResponse)
    )
)]
pub async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // Lightweight liveness check: no DB or GoBGP calls.
    // Use /v1/health/detail for full operational status.
    Json(PublicHealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        auth_mode: resolve_auth_mode(&state),
        oidc_enabled: state.settings.http.auth.oidc.is_some(),
    })
}

/// Readiness, in precedence order: standby, then draining, then ready.
#[derive(Serialize, ToSchema, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReadinessStatus {
    /// Another controller holds this POP's fence.
    Standby,
    /// Shutdown has begun; the fence stays held until the process exits.
    Draining,
    /// This controller holds the fence and accepts mutations.
    Ready,
}

#[derive(Serialize, ToSchema)]
pub struct ReadinessResponse {
    status: ReadinessStatus,
    /// Present on a 503: why this controller is not ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<ApiErrorCode>,
}

/// Public readiness: route detectors and load balancers only to the controller
/// holding this POP's fence (ADR 027) and not draining. Liveness stays on `/v1/health`.
#[utoipa::path(
    get,
    path = "/v1/ready",
    tag = "health",
    responses(
        (status = 200, description = "This controller holds its POP's fence and accepts mutations", body = ReadinessResponse),
        (status = 503, description = "Standby (another controller holds this POP's fence) or draining after a shutdown signal", body = ReadinessResponse)
    )
)]
pub async fn ready(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let status = if !state.fence.is_active() {
        ReadinessStatus::Standby
    } else if state.is_shutting_down() {
        ReadinessStatus::Draining
    } else {
        ReadinessStatus::Ready
    };
    let (http_status, code) = match status {
        ReadinessStatus::Ready => (StatusCode::OK, None),
        ReadinessStatus::Standby => (StatusCode::SERVICE_UNAVAILABLE, Some(ApiErrorCode::Standby)),
        ReadinessStatus::Draining => (
            StatusCode::SERVICE_UNAVAILABLE,
            Some(ApiErrorCode::ShuttingDown),
        ),
    };
    (http_status, Json(ReadinessResponse { status, code }))
}

/// Authenticated health detail: full operational status
#[utoipa::path(
    get,
    path = "/v1/health/detail",
    tag = "health",
    responses(
        (status = 200, description = "Detailed health status", body = HealthResponse),
        (status = 503, description = "Health request deadline or credential store unavailable", body = ErrorResponse)
    )
)]
pub async fn health_detail(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let deadline = tokio::time::Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
    let health_pop = state.settings.pop.clone();
    let (
        peers,
        daemon,
        database_reads,
        scrubbers,
        withdrawal_backlog,
        automation,
        operations,
        protection_warnings,
    ) = tokio::join!(
        observe_peers(&state),
        observe_daemon_health(&state),
        // Another binary can migrate a shared database while this one is
        // running, so the version is read on every request, before the count.
        tokio::time::timeout_at(deadline, async {
            // Bound server work too: dropping the SQLx future alone can
            // leave the pool's release ping waiting for a blocked COUNT.
            let repo = state.repo.clone().for_bounded_reads(deadline)?;
            repo.read_health(&health_pop).await
        }),
        async {
            if state.settings.scrubber.enabled {
                tokio::time::timeout_at(deadline, state.scrubber.profiles())
                    .await
                    .ok()
            } else {
                None
            }
        },
        tokio::time::timeout_at(deadline, observe_withdrawal_backlog(&state)),
        super::automation::observe(&state, &principal, deadline),
        tokio::time::timeout_at(deadline, observe_operations(&state, deadline)),
        state.protection_warnings(deadline)
    );
    let (applied, active_counts) = match database_reads {
        Ok(Ok((applied, counts))) => (
            applied
                .inspect_err(|error| tracing::warn!(%error, "schema version health check failed"))
                .ok()
                .flatten(),
            counts
                .inspect_err(|error| tracing::warn!(%error, "database health check failed"))
                .ok(),
        ),
        Ok(Err(error)) => {
            tracing::warn!(%error, "database health check failed");
            (None, None)
        }
        Err(_) => {
            tracing::warn!("database health check timed out");
            (None, None)
        }
    };
    let schema = SchemaHealth {
        applied,
        expected: crate::db::migrate::LATEST_VERSION,
    };
    let scrubbers_unavailable = state.settings.scrubber.enabled && scrubbers.is_none();
    let active_mitigations = active_counts.map(|counts| counts.total);
    let withdrawal_backlog = withdrawal_backlog.unwrap_or_else(|_| {
        tracing::warn!("withdrawal backlog health check timed out");
        WithdrawalBacklogHealth::unknown()
    });
    let vpn_families = observe_vpn_families(&state);
    let now = peers.observed_at;
    let fresh_sessions = peers.fresh.as_deref();
    // Read from the reconciler's snapshot: health never reads export itself.
    // Compare listed peers with the fresh session read so stale export is not
    // presented as current health.
    let blackhole_exports = state.announcer.export_observer().map(|_| {
        state.fence.with_observation_epoch(|epoch| {
            state
                .export_evidence
                .health_summary(epoch, fresh_sessions, now)
        })
    });
    let upstream_not_sent = state.fence.with_observation_epoch(|epoch| {
        (state.export_evidence).upstream_not_sent(epoch, &state.settings.blackhole)
    });
    let flowspec_exports = state.announcer.flowspec_export_observer().map(|_| {
        state.fence.with_observation_epoch(|epoch| {
            crate::domain::FlowSpecExportSummary::from(
                state
                    .flowspec_export_evidence
                    .health_summary(epoch, fresh_sessions, now),
            )
        })
    });
    let lease = state.lease.as_ref().map(|lease| lease.health());
    let mut reasons = Vec::new();
    // Finish all asynchronous reads before sampling the common response epoch.
    // Reload holds the playbooks and correlation guards at once, so this never does.
    let correlation = state.correlation_config.read().await;
    let open_attacks = OpenAttackSettings {
        sources: correlation.reports_end_by_source(),
        max_age_seconds: state.settings.timers.open_attack_max_age_seconds,
    };
    drop(correlation);
    let playbooks = state.playbooks.read().await;
    let (response_epoch, detector_watches) = state.detector_watches.snapshot(&state.fence);
    let fence_active = response_epoch.is_some();
    if fence_active {
        if active_mitigations.is_none() {
            reasons.push(HealthReason {
                code: "database_unavailable".into(),
                message: "Active mitigation count could not be read; see database and the controller log.".into(),
            });
        }
        if scrubbers_unavailable {
            reasons.push(HealthReason {
                code: "scrubbers_unavailable".into(),
                message: "Enabled scrubber profiles could not be read; see speaker.scrubbers_unavailable and the controller log.".into(),
            });
        }
        if peers.gobgp.status == "error" {
            reasons.push(HealthReason {
                code: "peer_observation_failed".into(),
                message: "Router peer observation failed; see gobgp and the controller log.".into(),
            });
        }
        if daemon.status == "error" {
            reasons.push(HealthReason {
                code: "daemon_observation_failed".into(),
                message: "Speaker daemon metadata could not be read; see speaker.daemon and the controller log.".into(),
            });
        }
        if daemon.ready == Some(false) {
            reasons.push(HealthReason {
                code: "daemon_not_ready".into(),
                message: "The speaker daemon reported not ready; see speaker.daemon.ready.".into(),
            });
        }
        if let Some(exports) = &blackhole_exports {
            if exports.historical {
                reasons.push(HealthReason {
                    code: "blackhole_export_historical".into(),
                    message: "Blackhole export evidence is historical or a listed peer left Established after it was read; see speaker.blackhole_exports.".into(),
                });
            }
            if exports.errors > 0 {
                reasons.push(HealthReason {
                    code: "blackhole_export_error".into(),
                    message: "Blackhole export evidence is incomplete or failed; see speaker.blackhole_exports.errors.".into(),
                });
            }
            if exports.unexported.iter().any(|row| !row.retained) {
                reasons.push(HealthReason {
                    code: "blackhole_export_unexported".into(),
                    message: "An active blackhole is committed to no Established peer; see speaker.blackhole_exports.unexported.".into(),
                });
            }
        }
        if upstream_not_sent {
            reasons.push(HealthReason {
                code: "upstream_blackhole_not_sent".into(),
                message: "A blackhole is not known to be sent to the edge routers of every selected provider; see upstreams in the rule detail.".into(),
            });
        }
        if let Some(exports) = &flowspec_exports {
            if exports.historical {
                reasons.push(HealthReason {
                    code: "flowspec_export_historical".into(),
                    message: "FlowSpec export evidence is historical or a listed peer left Established after it was read; see speaker.flowspec_exports.".into(),
                });
            }
            if exports.errors > 0 {
                reasons.push(HealthReason {
                    code: "flowspec_export_error".into(),
                    message: "FlowSpec export evidence is incomplete or failed; see speaker.flowspec_exports.errors.".into(),
                });
            }
            if exports.no_local_route > 0 {
                reasons.push(HealthReason {
                    code: "flowspec_export_no_local_route".into(),
                    message: "The speaker holds no local FlowSpec route for an active rule; see speaker.flowspec_exports.no_local_route.".into(),
                });
            }
            if exports.unexported.iter().any(|row| !row.retained) {
                reasons.push(HealthReason {
                    code: "flowspec_export_unexported".into(),
                    message: "An active FlowSpec rule is committed to no Established peer; see speaker.flowspec_exports.unexported.".into(),
                });
            }
        }
        if let Some(lease) = &lease
            && lease.has_leased_intent != Some(false)
        {
            match lease.state {
                crate::domain::LeaseState::RenewalFailing => reasons.push(HealthReason {
                    code: "lease_renewal_failing".into(),
                    message: "Injection lease renewal is failing; see speaker.lease.".into(),
                }),
                crate::domain::LeaseState::EstimateLapsed => reasons.push(HealthReason {
                    code: "lease_estimate_lapsed".into(),
                    message: "Injection lease estimate lapsed; awaiting speaker confirmation."
                        .into(),
                }),
                crate::domain::LeaseState::Unknown => reasons.push(HealthReason {
                    code: "lease_unknown".into(),
                    message: "Could not confirm the injection lease at the speaker.".into(),
                }),
                crate::domain::LeaseState::Expired => reasons.push(HealthReason {
                    code: "lease_expired".into(),
                    message: "Injection lease expired; see speaker.lease.".into(),
                }),
                _ => {}
            }
            if lease.renewal_overdue {
                reasons.push(HealthReason {
                    code: "lease_renewal_overdue".into(),
                    message: "Injection lease renewal is overdue; see speaker.lease.".into(),
                });
            }
        }
        if state.settings.mode.as_str() == "enforced"
            && active_counts.is_some_and(|counts| counts.non_dry_run > 0)
            && peers.gobgp.status == "connected"
            && peers.router_sessions.status == "observed"
            && !peers.router_sessions.down.is_empty()
        {
            reasons.push(HealthReason {
                code: "router_session_down".into(),
                message: "An enabled router session is not Established; active rules are not applied there. See router_sessions.".into(),
            });
        }
        // Last: the dashboard shows only the first reason, and an expected
        // mismatch during a shared-database upgrade must not hide enforcement.
        match schema.applied {
            None => reasons.push(HealthReason {
                code: "schema_unavailable".into(),
                message: "Cannot confirm the applied migration; check schema_migrations.".into(),
            }),
            Some(applied) if applied != schema.expected => reasons.push(HealthReason {
                code: "schema_mismatch".into(),
                message:
                    "Database and controller schema versions differ; check schema before upgrading."
                        .into(),
            }),
            Some(_) => {}
        }
    }
    // The operations read and `status` must describe one tenure. The fence
    // can change after that read while a sibling probe is still pending.
    let operations = match operations {
        Err(_) => {
            tracing::warn!("operations incident health check timed out");
            OperationsHealth::unknown("read_failed")
        }
        Ok((_, Some(_))) if !fence_active => OperationsHealth::not_evaluated(),
        Ok((_, Some(epoch))) if response_epoch != Some(epoch) => {
            OperationsHealth::unknown("not_confirmed")
        }
        Ok((operations, _)) => operations,
    };
    let status = if !fence_active {
        "standby"
    } else if reasons.is_empty() {
        "healthy"
    } else {
        "degraded"
    };

    Ok(Json(HealthResponse {
        status: status.into(),
        mode: state.settings.mode.as_str(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        build: crate::BuildIdentity::current(),
        pop: state.settings.pop.clone(),
        uptime_seconds: state.start_time.elapsed().as_secs(),
        bgp_sessions: peers.bgp_map,
        active_mitigations,
        database: if active_mitigations.is_some() {
            "connected"
        } else {
            "error: unavailable"
        }
        .into(),
        schema,
        gobgp: peers.gobgp,
        speaker: SpeakerHealth {
            vpn_families,
            backend: state.announcer.backend(),
            capabilities: state.announcer.capabilities(),
            detector_unleased: crate::guardrails::detector_unleased(
                &state.settings,
                state.announcer.capabilities().blackhole_lease,
            ),
            lease,
            blackhole_exports,
            flowspec_exports,
            daemon,
            scrubbers,
            scrubbers_unavailable,
        },
        auth_mode: resolve_auth_mode(&state),
        withdrawal_backlog,
        automation,
        router_sessions: peers.router_sessions,
        open_attacks,
        detector_watches,
        protection_warnings,
        playbook_ttl_warnings: playbooks
            .ttl_issues(&state.settings)
            .into_iter()
            .map(|(_, message)| message)
            .collect(),
        observing_playbooks: playbooks
            .observing()
            .map(|book| book.name.clone())
            .collect(),
        operations,
        reasons,
    }))
}

/// Authenticated narrow projection of per-peer BGP session state for operators.
///
/// Session health is not mitigation enforcement evidence. `unsupported` means
/// the speaker has no peer observer; `error` means the bounded peer read failed
/// or timed out. Neither is reported as a successful empty list.
#[utoipa::path(
    get,
    path = "/v1/health/peers",
    tag = "health",
    responses(
        (status = 200, description = "Per-peer BGP session state", body = PeerSessionsResponse),
        (status = 401, description = "Authentication required", body = ErrorResponse),
        (status = 403, description = "Insufficient role", body = ErrorResponse),
        (status = 503, description = "Health request deadline or credential store unavailable", body = ErrorResponse)
    )
)]
pub async fn health_peers(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;
    let PeerObservation {
        gobgp,
        fresh,
        observed_at,
        ..
    } = observe_peers(&state).await;
    let status = match (gobgp.status.as_str(), fresh.as_ref()) {
        ("unsupported", _) => "unsupported",
        ("connected", Some(peers)) if peers.is_empty() => "no_peers",
        ("connected", Some(_)) => "observed",
        _ => "error",
    };
    let peers = if matches!(status, "observed" | "no_peers") {
        let mut rows: Vec<_> = fresh
            .unwrap_or_default()
            .into_iter()
            .map(|peer| PeerSessionEntry {
                peer: peer.name,
                address: peer.address,
                state: peer.state.to_string(),
                admin_state: peer.admin_state.as_str(),
                session_age_seconds: if peer.state.is_established() {
                    peer.session_age_seconds
                        .filter(|age| age.is_finite() && *age >= 0.0)
                } else {
                    None
                },
            })
            .collect();
        rows.sort_by(|left, right| {
            left.peer
                .cmp(&right.peer)
                .then_with(|| left.address.cmp(&right.address))
        });
        Some(rows)
    } else {
        None
    };
    Ok(Json(PeerSessionsResponse {
        status,
        observed_at,
        peers,
    }))
}

#[cfg(all(test, feature = "test-utils"))]
#[tokio::test]
async fn health_reads_release_the_only_connection_while_tables_stay_locked() {
    use crate::db::turn_tests::{postgres, while_waiting};
    use axum::{body::Body, http::Request};
    use std::time::Duration;
    use tower::ServiceExt;

    let (_container, observer) = postgres().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(observer.connect_options().as_ref().clone())
        .await
        .unwrap();
    let mut settings: crate::config::Settings =
        crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
    settings.http.auth.mode = crate::config::AuthMode::None;
    settings.bgp.mode = crate::config::BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    let state = AppState::new(
        settings,
        crate::config::Inventory::new(vec![]),
        crate::config::Playbooks { playbooks: vec![] },
        Arc::new(crate::db::Repository::new(pool.clone())),
        Arc::new(crate::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = crate::api::create_test_router(state);
    for (lock_sql, waiting, field) in [
        (
            "LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE",
            "SELECT COUNT(*)%FROM mitigations%",
            "/active_mitigations",
        ),
        (
            "LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE",
            "SELECT MAX(version) FROM schema_migrations%",
            "/schema/applied",
        ),
    ] {
        let mut lock = observer.begin().await.unwrap();
        sqlx::query(lock_sql).execute(&mut *lock).await.unwrap();
        let response = while_waiting(
            &observer,
            waiting,
            app.clone().oneshot(
                Request::get("/v1/health/detail")
                    .body(Body::empty())
                    .unwrap(),
            ),
            async {},
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["status"], "degraded");
        assert_eq!(health.pointer(field), Some(&serde_json::Value::Null));
        if field == "/active_mitigations" {
            // The version is read first, so a blocked count still reports it.
            assert_eq!(
                health["schema"]["applied"],
                crate::db::migrate::LATEST_VERSION,
                "{health}"
            );
            assert_eq!(health["reasons"][0]["code"], "database_unavailable");
        }
        tokio::time::timeout(
            Duration::from_secs(1),
            sqlx::query("SELECT 1").execute(&pool),
        )
        .await
        .expect("blocked health read still occupies the pool")
        .unwrap();
        lock.rollback().await.unwrap();
    }
}

#[cfg(all(test, feature = "test-utils"))]
#[tokio::test]
async fn health_count_query_plan_uses_live_expiry_index_with_finished_rows() {
    use crate::db::RepositoryTrait;
    use crate::db::turn_tests::postgres;
    let (_container, pool) = postgres().await;
    sqlx::raw_sql(
        r#"
        INSERT INTO mitigations (
            mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
            status, created_at, updated_at, expires_at, triggering_event_id, last_event_id,
            reason, origin_mode
        )
        SELECT gen_random_uuid(), 'terminal-' || lpad(g::text, 7, '0'), 'test-pop',
               '198.51.100.1', 'udp_flood', '{"dst_prefix":"198.51.100.1/32"}', 'discard',
               'withdrawn', now() - make_interval(secs => g / 1000),
               now(), now() - interval '1 hour', gen_random_uuid(), gen_random_uuid(),
               'terminal seed', 'enforced'
        FROM generate_series(1, 1000000) g;
        INSERT INTO mitigations (
            mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
            status, created_at, updated_at, expires_at, triggering_event_id, last_event_id,
            reason, origin_mode
        )
        SELECT gen_random_uuid(), 'active-' || lpad(g::text, 5, '0'), 'test-pop',
               '198.51.100.1', 'udp_flood', '{"dst_prefix":"198.51.100.1/32"}', 'discard',
               'active', now() - make_interval(secs => g), now(),
               now() + interval '10 minutes',
               gen_random_uuid(), gen_random_uuid(), 'active seed',
               CASE WHEN g <= 10 THEN 'dry-run' ELSE 'enforced' END
        FROM generate_series(1, 200) g;
        INSERT INTO mitigations (
            mitigation_id, scope_hash, pop, victim_ip, vector, match_json, action_type,
            status, created_at, updated_at, expires_at, triggering_event_id, last_event_id,
            reason, origin_mode
        )
        SELECT gen_random_uuid(), 'other-pop-' || lpad(g::text, 3, '0'), 'other-pop',
               '198.51.100.1', 'udp_flood', '{"dst_prefix":"198.51.100.1/32"}', 'discard',
               'active', now(), now(), now() + interval '10 minutes',
               gen_random_uuid(), gen_random_uuid(), 'other POP active seed', 'enforced'
        FROM generate_series(1, 5) g;
        ANALYZE mitigations;
        "#,
    )
    .execute(&pool)
    .await
    .unwrap();
    let repo = crate::db::Repository::new(pool.clone());
    let (schema, counts) = repo.read_health("test-pop").await.unwrap();
    assert_eq!(schema.unwrap(), Some(crate::db::migrate::LATEST_VERSION));
    let counts = counts.unwrap();
    assert_eq!(counts.total, 205);
    assert_eq!(counts.non_dry_run, 190);
    let plan: Vec<(String,)> = sqlx::query_as(
        r#"
        EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT)
        SELECT COUNT(*), COUNT(*) FILTER (WHERE pop = $1 AND origin_mode IS DISTINCT FROM 'dry-run')
        FROM mitigations
        WHERE status IN ('active', 'escalated')
        "#,
    )
    .bind("test-pop")
    .fetch_all(&pool)
    .await
    .unwrap();
    let text = plan
        .iter()
        .map(|(line,)| line.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    println!("HEALTH COUNT PLAN\n{text}");
    assert!(text.contains("idx_mitigations_expires"), "{text}");
    assert!(!text.contains("Seq Scan on mitigations"), "{text}");
}

/// Unknown and error are not observations: no counts and no `admin_state`,
/// so an empty roster `{}` is never fabricated from a failed read.
#[test]
fn router_sessions_unknown_and_error_omit_counts_and_admin_state() {
    for status in ["unknown", "error"] {
        assert_eq!(
            serde_json::to_value(RouterSessionsHealth::unavailable(status)).unwrap(),
            serde_json::json!({"status": status, "down": []})
        );
    }
}
