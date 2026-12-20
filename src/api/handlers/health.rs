use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;

use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::api::auth::require_auth;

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
pub struct HealthResponse {
    /// Health status (healthy, degraded, standby)
    status: String,
    /// Configured controller operation mode (dry-run or enforced).
    mode: &'static str,
    /// Controller (prefixd) version
    version: String,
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
    observed_at: chrono::DateTime<chrono::Utc>,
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
                observed_at: chrono::Utc::now(),
            })
        })
        .collect()
}

#[derive(Serialize, ToSchema)]
pub struct DaemonHealthObservation {
    /// observed, error, or unsupported; independent of peer session state.
    status: String,
    version: Option<String>,
    uptime_seconds: Option<u64>,
    ready: Option<bool>,
    /// Controller receipt time after a successful authenticated speaker RPC.
    observed_at: Option<chrono::DateTime<chrono::Utc>>,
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
            observed_at: Some(chrono::Utc::now()),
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

async fn observe_peers(
    state: &AppState,
) -> (std::collections::HashMap<String, String>, ComponentHealth) {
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
    let (sessions, gobgp_health) = match observation {
        None => (
            vec![],
            ComponentHealth {
                status: "unsupported".into(),
                error: None,
            },
        ),
        Some(Ok(s)) => (
            s,
            ComponentHealth {
                status: "connected".to_string(),
                error: None,
            },
        ),
        Some(Err(e)) => {
            super::log_database_error(&e, "health peer observation");
            (
                vec![],
                ComponentHealth {
                    status: "error".to_string(),
                    error: Some(e.public_message()),
                },
            )
        }
    };

    let bgp_map: std::collections::HashMap<_, _> = sessions
        .into_iter()
        .map(|s| (s.name, s.state.to_string()))
        .collect();

    (bgp_map, gobgp_health)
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
    let code = if status == ReadinessStatus::Ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(ReadinessResponse { status }))
}

/// Authenticated health detail: full operational status
#[utoipa::path(
    get,
    path = "/v1/health/detail",
    tag = "health",
    responses(
        (status = 200, description = "Detailed health status", body = HealthResponse),
        (status = 503, description = "Health request deadline or credential store unavailable")
    )
)]
pub async fn health_detail(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&principal)?;

    let deadline = tokio::time::Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
    let ((bgp_map, gobgp_health), daemon, count, scrubbers, withdrawal_backlog, automation) = tokio::join!(
        observe_peers(&state),
        observe_daemon_health(&state),
        tokio::time::timeout_at(deadline, async {
            // Bound server work too: dropping the SQLx future alone can
            // leave the pool's release ping waiting for a blocked COUNT.
            let repo = state.repo.clone().for_bounded_reads(deadline)?;
            repo.count_active_global().await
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
        super::automation::observe(&state, &principal, deadline)
    );
    let scrubbers_unavailable = state.settings.scrubber.enabled && scrubbers.is_none();
    let active = match count {
        Ok(Ok(count)) => Some(count),
        Ok(Err(error)) => {
            tracing::warn!(%error, "database health check failed");
            None
        }
        Err(_) => {
            tracing::warn!("database health check timed out");
            None
        }
    };
    let withdrawal_backlog = withdrawal_backlog.unwrap_or_else(|_| {
        tracing::warn!("withdrawal backlog health check timed out");
        WithdrawalBacklogHealth::unknown()
    });
    let vpn_families = observe_vpn_families(&state);
    // Read from the reconciler's snapshot: health never reads export itself.
    let blackhole_exports = state.announcer.export_observer().map(|_| {
        state
            .fence
            .with_observation_epoch(|epoch| state.export_evidence.summary(epoch))
    });
    let flowspec_exports = state.announcer.flowspec_export_observer().map(|_| {
        state.fence.with_observation_epoch(|epoch| {
            crate::domain::FlowSpecExportSummary::from(
                state.flowspec_export_evidence.summary(epoch),
            )
        })
    });
    // Historical export cannot establish current health after ownership returns.
    let export_degraded = blackhole_exports
        .as_ref()
        .is_some_and(|exports| exports.historical || !exports.unexported.is_empty())
        || flowspec_exports.as_ref().is_some_and(|exports| {
            exports.historical
                || exports.errors > 0
                || exports.no_local_route > 0
                || !exports.unexported.is_empty()
        });
    let lease = state.lease.as_ref().map(|lease| lease.health());
    let lease_degraded = lease.as_ref().is_some_and(|lease| {
        lease.has_leased_intent != Some(false)
            && (matches!(
                lease.state,
                crate::domain::LeaseState::RenewalFailing | crate::domain::LeaseState::Expired
            ) || lease.renewal_overdue)
    });
    let status = if !state.fence.is_active() {
        "standby"
    } else if active.is_none()
        || scrubbers_unavailable
        || gobgp_health.status == "error"
        || daemon.status == "error"
        || daemon.ready == Some(false)
        || export_degraded
        || lease_degraded
    {
        "degraded"
    } else {
        "healthy"
    };

    Ok(Json(HealthResponse {
        status: status.into(),
        mode: state.settings.mode.as_str(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        pop: state.settings.pop.clone(),
        uptime_seconds: state.start_time.elapsed().as_secs(),
        bgp_sessions: bgp_map,
        active_mitigations: active,
        database: if active.is_some() {
            "connected"
        } else {
            "error: unavailable"
        }
        .into(),
        gobgp: gobgp_health,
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
    }))
}

#[cfg(all(test, feature = "test-utils"))]
#[tokio::test]
async fn health_count_releases_the_only_connection_while_mitigations_stays_locked() {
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
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let response = while_waiting(
        &observer,
        "SELECT COUNT(*) FROM mitigations%",
        app.oneshot(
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
    assert_eq!(
        health.get("active_mitigations"),
        Some(&serde_json::Value::Null)
    );
    tokio::time::timeout(
        Duration::from_secs(1),
        sqlx::query("SELECT 1").execute(&pool),
    )
    .await
    .expect("blocked health count still occupies the pool")
    .unwrap();
    lock.rollback().await.unwrap();
}
