//! Side-effect-free manual FlowSpec preparation shared by creation and preview.

use crate::api::error::Json;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::api::auth::require_role;
use crate::domain::{
    ActionParams, ActionType, AttackVector, FlowSpecAction, FlowSpecNlri, MatchCriteria,
    Mitigation, MitigationIntent, MitigationRoute, OperatorRole, find_mitigation_owner,
};
use crate::error::{ApiErrorCode, PrefixdError};
use crate::guardrails::Guardrails;

use super::{
    CreateMitigationRequest, MAX_STRING_LEN, MAX_USERNAME_LEN, validate_ip, validate_string_len,
};

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlowSpecAdmissionOutcome {
    /// Admission checks passed at observation time; no reservation or mutation.
    Admissible,
    Refused,
    /// A required safety read could not be completed. This never means safe.
    Unavailable,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlowSpecAdmissionCheck {
    Input,
    Target,
    Ownership,
    Safelist,
    Guardrails,
    CreationRate,
    Capability,
    Lifetime,
    /// The read-only deadline covers inventory preparation and safety reads.
    Timeout,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FlowSpecAdmissionCandidate {
    pub victim_ip: String,
    /// Source-only rules affect every destination in the selected VRF.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<FlowSpecDestinationKind>)]
    pub destination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_scope: Option<crate::domain::VpnScopeSnapshot>,
    pub customer_id: Option<String>,
    pub service_id: Option<String>,
    pub pop: String,
    /// Complete canonical traffic match; no component is dropped on refusal.
    pub scope: FlowSpecNlri,
    pub action: FlowSpecAction,
    /// Requested lifetime, subject to the optional absolute expiry ceiling.
    pub ttl_seconds: u32,
    pub expires_at_cap: Option<Timestamp>,
}

/// The preview never observes the speaker; this documents the fixed value.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum FlowSpecSpeakerState {
    Unobserved,
}

/// The only destination a source-only rule reports is `any`.
#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum FlowSpecDestinationKind {
    Any,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FlowSpecAdmissionPreview {
    pub outcome: FlowSpecAdmissionOutcome,
    pub checked_at: Timestamp,
    /// The controller's configured operation mode, not evidence of enforcement.
    #[schema(value_type = crate::config::OperationMode)]
    pub mode: String,
    /// Candidate state remains unobserved. VPN preview checks backend scope
    /// support locally, but cannot establish candidate ownership, acceptance,
    /// export or enforcement.
    #[schema(value_type = FlowSpecSpeakerState)]
    pub speaker_state: String,
    /// Present after input and inventory preparation, even if admission is refused.
    pub candidate: Option<FlowSpecAdmissionCandidate>,
    pub failed_check: Option<FlowSpecAdmissionCheck>,
    /// Stable code for a refused or unavailable outcome; absent when admissible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ApiErrorCode>,
    /// Safe refusal detail or a bounded unavailable message; never database diagnostics.
    pub reason: Option<String>,
    /// Present when a single destination address belongs to no inventory customer.
    /// Creation remains allowed; unowned CIDRs are still refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

pub(super) struct AdmissionFailure {
    pub check: FlowSpecAdmissionCheck,
    pub error: PrefixdError,
}

impl AdmissionFailure {
    fn at(check: FlowSpecAdmissionCheck) -> impl FnOnce(PrefixdError) -> Self {
        move |error| Self { check, error }
    }

    /// A client refusal keeps its typed cause and status. Any other failure is
    /// the preview's unavailable outcome, never a safe or empty inventory.
    fn preview_outcome(&self) -> (StatusCode, FlowSpecAdmissionOutcome, ApiErrorCode) {
        if self.error.status_code().is_client_error() {
            (
                self.error.status_code(),
                FlowSpecAdmissionOutcome::Refused,
                self.error.code(),
            )
        } else {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                FlowSpecAdmissionOutcome::Unavailable,
                ApiErrorCode::LookupUnavailable,
            )
        }
    }
}

pub(super) struct PreparedManualFlowSpec {
    intent: MitigationIntent,
    target: String,
    expires_at_cap: Option<Timestamp>,
    unowned_address: bool,
}

impl PreparedManualFlowSpec {
    fn candidate(&self) -> FlowSpecAdmissionCandidate {
        let mut scope = FlowSpecNlri::from(&self.intent.match_criteria);
        // Preserve legacy host identity spelling internally; display the exact
        // canonical prefix encoded by the speaker without changing that identity.
        if let Ok(prefix) = scope.dst_prefix.parse::<ipnet::IpNet>() {
            scope.dst_prefix = prefix.to_string();
        }
        FlowSpecAdmissionCandidate {
            victim_ip: self.target.clone(),
            destination: self
                .intent
                .match_criteria
                .dst_prefix
                .is_empty()
                .then(|| "any".into()),
            vpn_scope: self.intent.match_criteria.scope.clone(),
            customer_id: self.intent.customer_id.clone(),
            service_id: self.intent.service_id.clone(),
            pop: self.intent.pop.clone(),
            scope,
            action: FlowSpecAction {
                dscp: self.intent.action_params.dscp,
                action_type: self.intent.action_type,
                rate_bps: self.intent.action_params.rate_bps,
            },
            ttl_seconds: self.intent.ttl_seconds,
            expires_at_cap: self.expires_at_cap,
        }
    }

    fn warning(&self) -> Option<String> {
        self.unowned_address.then(|| {
            format!(
                "Address {} belongs to no customer in the inventory.",
                self.target
            )
        })
    }
}

/// Creation calls this under the lifecycle mutex; preview does not. It mutates nothing.
pub(super) async fn prepare_manual_flowspec(
    state: &AppState,
    req: CreateMitigationRequest,
    operator_id: &str,
) -> Result<PreparedManualFlowSpec, AdmissionFailure> {
    use FlowSpecAdmissionCheck::{Input, Ownership, Target};
    if !(req.upstreams.is_empty() && req.confirm_untested_providers.is_empty()) {
        return Err(AdmissionFailure {
            check: Input,
            error: PrefixdError::InvalidRequest(
                "upstreams and confirm_untested_providers need action blackhole".into(),
            ),
        });
    }
    state
        .verified_speaker_binding()
        .map_err(AdmissionFailure::at(Target))?;
    let routing_scope = req
        .vpn_scope
        .as_deref()
        .map(|name| {
            validate_string_len(name, "scope", MAX_STRING_LEN)?;
            state
                .settings
                .bgp
                .resolve_scope(name)
                .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))
                .and_then(|scope| {
                    scope.ok_or_else(|| {
                        PrefixdError::InvalidRequest(
                            "VPN admission requires a named VPN scope".into(),
                        )
                    })
                })
        })
        .transpose()
        .map_err(AdmissionFailure::at(Input))?;
    if req.source_only && routing_scope.is_none() {
        return Err(AdmissionFailure {
            check: Input,
            error: PrefixdError::InvalidRequest("source-only rules require VPN scope".into()),
        });
    }
    let parse = || -> crate::error::Result<_> {
        let destination = if req.source_only {
            let source = req.src_prefix.as_deref().ok_or_else(|| {
                PrefixdError::InvalidRequest("source-only rules require src_prefix".into())
            })?;
            crate::domain::canonical_source_prefix(source)
                .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?
                .parse::<ipnet::IpNet>()
                .map_err(|_| PrefixdError::InvalidRequest("invalid source prefix".into()))?
        } else {
            let destination = if req.victim_ip.contains('/') {
                crate::domain::parse_flowspec_destination(&req.victim_ip)
                    .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?
            } else {
                validate_ip(&req.victim_ip).map(ipnet::IpNet::from)?
            };
            crate::domain::refuse_ipv4_mapped(&destination)
                .map_err(PrefixdError::InvalidRequest)?;
            destination
        };
        validate_string_len(&req.reason, "reason", MAX_STRING_LEN)?;
        if req.source_only && req.reason.trim().is_empty() {
            return Err(PrefixdError::InvalidRequest(
                "source-only rules require a reason".into(),
            ));
        }
        validate_string_len(operator_id, "operator_id", MAX_USERNAME_LEN)?;
        let address = destination.addr();
        let protocol = match req.protocol.as_deref() {
            Some("udp") => Some(17),
            Some("tcp") => Some(6),
            Some("icmp") if address.is_ipv4() => Some(1),
            Some("icmpv6") if address.is_ipv6() => Some(58),
            Some(protocol @ ("icmp" | "icmpv6")) => {
                return Err(PrefixdError::InvalidRequest(format!(
                    "protocol {protocol} does not match victim IP address family"
                )));
            }
            Some("any" | "") => None,
            Some(_) => {
                return Err(PrefixdError::InvalidRequest(
                    "invalid protocol, expected: udp, tcp, icmp, icmpv6, any".into(),
                ));
            }
            None => {
                return Err(PrefixdError::InvalidRequest(
                    "protocol is required for FlowSpec".into(),
                ));
            }
        };
        if !req.dst_ports.is_empty() && !crate::domain::protocol_has_ports(protocol) {
            return Err(PrefixdError::InvalidRequest(format!(
                "protocol {} cannot be combined with dst_ports: only TCP and UDP have ports",
                req.protocol.as_deref().unwrap_or_default()
            )));
        }
        let action_type = match req.action.as_str() {
            "discard" => ActionType::Discard,
            "police" => ActionType::Police,
            "mark" if routing_scope.is_some() && !req.source_only => ActionType::Mark,
            "blackhole" => return Err(PrefixdError::InvalidRequest(
                "blackhole admission preview is unsupported; use the dedicated creation workflow"
                    .into(),
            )),
            _ => {
                return Err(PrefixdError::InvalidRequest(
                    "invalid action, expected: discard, police, scoped mark, blackhole".into(),
                ));
            }
        };
        FlowSpecAction {
            dscp: req.dscp,
            action_type,
            rate_bps: req.rate_bps,
        }
        .validate()
        .map_err(|error| PrefixdError::InvalidRequest(error.to_string()))?;
        Ok((destination, protocol, action_type))
    };
    let (destination, protocol, action_type) = parse().map_err(AdmissionFailure::at(Input))?;
    let is_subnet = destination.prefix_len() != destination.max_prefix_len();
    let target = if req.source_only {
        "any".into()
    } else if is_subnet {
        destination.to_string()
    } else {
        destination.addr().to_string()
    };
    let inventory = state.inventory.read().await;
    let context = if req.source_only {
        None
    } else if is_subnet {
        // An invalid inventory is an error, never an unowned or admissible prefix.
        Some(
            inventory
                .lookup_prefix(&destination)
                .map_err(AdmissionFailure::at(Ownership))?
                .ok_or_else(|| AdmissionFailure {
                    check: Ownership,
                    error: PrefixdError::InvalidRequest(
                        "destination CIDR must fit within one inventory customer prefix without conflicting ownership".into(),
                    ),
                })?,
        )
    } else {
        inventory.lookup_ip(&target)
    };
    let unowned_address = !req.source_only && !is_subnet && context.is_none();
    let customer_id = context.map(|context| context.customer_id);
    drop(inventory);
    let src_prefix = req
        .src_prefix
        .as_deref()
        .map(crate::domain::canonical_source_prefix)
        .transpose()
        .map_err(|error| AdmissionFailure {
            check: Input,
            error: PrefixdError::InvalidRequest(error.to_string()),
        })?;
    Ok(PreparedManualFlowSpec {
        target,
        expires_at_cap: req.expires_at_cap,
        unowned_address,
        intent: MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id,
            service_id: None,
            pop: state.settings.pop.clone(),
            match_criteria: MatchCriteria {
                scope: routing_scope,
                dst_prefix: if req.source_only {
                    String::new()
                } else {
                    destination.to_string()
                },
                src_prefix,
                protocol,
                dst_ports: crate::domain::canonicalize_ports(req.dst_ports),
                src_ports: crate::domain::canonicalize_ports(req.src_ports),
                fragment: req.fragment,
                packet_length: req.packet_length,
                tcp_flags: req.tcp_flags,
                icmp_type: req.icmp_type,
                icmp_code: req.icmp_code,
            },
            action_type,
            action_params: ActionParams {
                dscp: req.dscp,
                rate_bps: req.rate_bps,
                ..Default::default()
            },
            ttl_seconds: req.ttl_seconds,
            reason: req.reason,

            unban_hold_seconds: 0,
        },
    })
}

/// Shared controller-side admission. It neither reserves capacity nor reads or
/// mutates speaker routes. Atomic persistence and owner-protected RPC remain later.
pub(super) async fn validate_manual_flowspec_on(
    state: &AppState,
    prepared: PreparedManualFlowSpec,
    repo: &dyn crate::db::RepositoryTrait,
    turn: Option<&crate::fence::Turn>,
) -> Result<Mitigation, AdmissionFailure> {
    use FlowSpecAdmissionCheck::{
        Capability, CreationRate, Guardrails as Safety, Lifetime, Ownership, Safelist,
    };
    let intent = &prepared.intent;
    let owner = find_mitigation_owner(
        repo,
        &state.settings.pop,
        &MitigationRoute::new(
            intent.action_type,
            &intent.match_criteria,
            &intent.action_params,
        ),
        &intent.match_criteria.scope_hash_for(intent.action_type),
    )
    .await
    .map_err(AdmissionFailure::at(Ownership))?;
    if owner.is_some() {
        return Err(AdmissionFailure {
            check: Ownership,
            error: PrefixdError::conflict(
                crate::error::ConflictCause::ActiveMitigation,
                "FlowSpec rule already has an active owner",
            ),
        });
    }
    let guardrails = Guardrails::with_timers(
        state.settings.guardrails.clone(),
        state.settings.quotas.clone(),
        &state.settings.timers,
    );
    if intent.match_criteria.dst_prefix.is_empty() {
        crate::guardrails::validate_source_only(state, intent)
            .await
            .map_err(AdmissionFailure::at(Safety))?;
        let policy = crate::guardrails::source_only_policy(state, &intent.match_criteria)
            .map_err(AdmissionFailure::at(Safety))?;
        let scope = intent
            .match_criteria
            .scope
            .as_ref()
            .ok_or_else(|| AdmissionFailure {
                check: Safety,
                error: PrefixdError::InvalidRequest("source-only rules require VPN scope".into()),
            })?;
        let count = repo
            .active_mitigations_for_pop(&intent.pop)
            .await
            .map_err(AdmissionFailure::at(Safety))?
            .into_iter()
            .filter(|row| {
                row.is_active()
                    && row.match_criteria.dst_prefix.is_empty()
                    && row
                        .match_criteria
                        .scope
                        .as_ref()
                        .is_some_and(|other| other.identity == scope.identity)
            })
            .count();
        if count >= policy.max_source_only_active as usize {
            return Err(AdmissionFailure {
                check: Safety,
                error: PrefixdError::GuardrailViolation(
                    crate::error::GuardrailError::QuotaExceeded {
                        quota_type: "source_only".into(),
                        current: u32::try_from(count).unwrap_or(u32::MAX),
                        max: policy.max_source_only_active,
                    },
                ),
            });
        }
    }
    let safelist_match = if intent.match_criteria.dst_prefix.is_empty() {
        intent
            .match_criteria
            .src_prefix
            .as_deref()
            .ok_or_else(|| AdmissionFailure {
                check: Safety,
                error: PrefixdError::InvalidRequest("source-only rules require src_prefix".into()),
            })?
    } else {
        &intent.match_criteria.dst_prefix
    };
    let is_safelisted = repo
        .is_safelisted(safelist_match)
        .await
        .map_err(AdmissionFailure::at(Safelist))?;
    guardrails
        .validate(intent, repo, is_safelisted)
        .await
        .map_err(AdmissionFailure::at(Safety))?;
    repo.check_new_mitigation_rate(&intent.pop, state.settings.quotas.max_new_per_minute)
        .await
        .map_err(AdmissionFailure::at(CreationRate))?;
    let mut mitigation = Mitigation::from_intent_at(
        prepared.intent,
        prepared.target,
        AttackVector::Unknown,
        state.clock.now(),
    );
    if let Some(cap) = prepared.expires_at_cap {
        mitigation.expires_at = mitigation.expires_at.min(cap);
        guardrails
            .validate_remaining_ttl(mitigation.expires_at - mitigation.created_at)
            .map_err(AdmissionFailure::at(Lifetime))?;
    }
    crate::guardrails::validate_total_lifetime(
        mitigation.expires_at - mitigation.created_at,
        state.settings.guardrails.max_lifetime_seconds,
    )
    .map_err(AdmissionFailure::at(Lifetime))?;
    let rule = super::flowspec_rule_for_admission(state, &mut mitigation)
        .map_err(AdmissionFailure::at(Capability))?;
    if let Some(turn) = turn {
        turn.ensure().map_err(AdmissionFailure::at(Capability))?;
    }
    state
        .announcer
        .register_scope(rule.nlri.scope.as_ref())
        .map_err(AdmissionFailure::at(Capability))?;
    Ok(mitigation)
}

/// An authenticated snapshot of controller-side checks, without saved intent.
#[utoipa::path(
    post,
    path = "/v1/mitigations/preview",
    tag = "mitigations",
    description = "Side-effect-free manual discard/police admission snapshot. Requires Operator. Uses creation's preparation and safety checks. No capacity reservation, saved intent, audit or event. A preview sends no speaker RPC; a VPN scope is checked locally for backend scope support. Creation rechecks. This is not speaker acceptance, export or router enforcement. Like creation, requires the active controller.",
    request_body = CreateMitigationRequest,
    responses(
        (status = 200, description = "Controller-side checks passed at checked_at; nothing was saved", body = FlowSpecAdmissionPreview),
        (status = 400, description = "Invalid FlowSpec input; blackhole preview is unsupported. A malformed JSON body gets an `ErrorResponse`.", body = FlowSpecAdmissionPreview),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operator role required"),
        (status = 409, description = "Conflicting target or owner", body = FlowSpecAdmissionPreview),
        (status = 422, description = "Guardrail refusal uses the preview response. A malformed JSON body gets an `ErrorResponse`.", body = FlowSpecAdmissionPreview),
        (status = 503, description = "Safety-read failures or the five-second read-only deadline use the preview response. Before the handler runs, the answer is an `ErrorResponse`.", body = FlowSpecAdmissionPreview)
    )
)]
pub async fn preview_manual_flowspec(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<CreateMitigationRequest>,
) -> Result<Response, StatusCode> {
    let operator = require_role(&principal, OperatorRole::Operator)?;
    let mut candidate = None;
    let mut warning = None;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    // A read-only snapshot needs no lifecycle mutex: it mutates nothing, and
    // creation rechecks everything under the mutex. Not taking it keeps preview
    // from delaying detector ingest, expiry or withdrawal. Every awaited
    // operation is read-only, so cancellation leaves no uncertain mutation.
    // Keep any prepared candidate outside the future to retain it when a later
    // read stalls.
    let result = tokio::time::timeout_at(deadline, async {
        let prepared = prepare_manual_flowspec(&state, req, &operator.username).await?;
        candidate = Some(prepared.candidate());
        warning = prepared.warning();
        let repo = state
            .repo
            .clone()
            .for_bounded_reads(deadline)
            .map_err(AdmissionFailure::at(FlowSpecAdmissionCheck::Ownership))?;
        validate_manual_flowspec_on(&state, prepared, repo.as_ref(), None)
            .await
            .map(|_| ())
    })
    .await
    .unwrap_or_else(|_| {
        Err(AdmissionFailure {
            check: FlowSpecAdmissionCheck::Timeout,
            error: PrefixdError::Internal("admission preview timed out".into()),
        })
    });
    let (status, outcome, failed_check, reason, code) = match result {
        Ok(()) => (
            StatusCode::OK,
            FlowSpecAdmissionOutcome::Admissible,
            None,
            None,
            None,
        ),
        Err(failure) if failure.error.status_code().is_client_error() => {
            let (status, outcome, code) = failure.preview_outcome();
            (
                status,
                outcome,
                Some(failure.check),
                Some(failure.error.public_message()),
                Some(code),
            )
        }
        Err(failure) => {
            super::log_database_error(&failure.error, "manual FlowSpec preview");
            let (status, outcome, code) = failure.preview_outcome();
            (
                status,
                outcome,
                Some(failure.check),
                Some(if matches!(failure.check, FlowSpecAdmissionCheck::Timeout) {
                    "Admission check timed out after five seconds. No intent was saved; retry the check."
                } else {
                    "Admission safety checks are unavailable. No intent was saved; retry the check."
                }.into()),
                Some(code),
            )
        }
    };
    Ok((
        status,
        Json(FlowSpecAdmissionPreview {
            outcome,
            checked_at: Timestamp::now(),
            mode: state.settings.mode.as_str().into(),
            speaker_state: "unobserved".into(),
            candidate,
            failed_check,
            code,
            reason,
            warning,
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    mod event_preview;
    use crate::bgp::{
        FlowSpecAnnouncer, FlowSpecMatchSupport, FlowSpecReader, FlowSpecWriter, InjectionLeases,
        LeaseGeneration, LeaseObservation,
    };
    use crate::config::{AuthMode, BgpMode, Inventory, OperationMode, Playbooks, Settings};
    use crate::db::{ListParams, MitigationListParams, MockRepository, RepositoryTrait};
    use crate::domain::{FlowSpecRule, MitigationStatus};
    use crate::test_support::{CapturedLogs, capture};
    use axum::body::Body;
    use axum::http::Request;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use tower::ServiceExt;

    struct NoRpcSpeaker {
        support: FlowSpecMatchSupport,
        registrations: AtomicUsize,
        calls: AtomicUsize,
    }

    impl NoRpcSpeaker {
        fn rpc<T>(&self) -> crate::error::Result<T> {
            self.calls.fetch_add(1, SeqCst);
            Err(PrefixdError::Internal(
                "preview called a speaker RPC".into(),
            ))
        }
    }

    impl FlowSpecAnnouncer for NoRpcSpeaker {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn match_support(&self) -> FlowSpecMatchSupport {
            self.support
        }
        fn reader(&self) -> Option<&dyn FlowSpecReader> {
            Some(self)
        }
        fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
            Some(self)
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecWriter for NoRpcSpeaker {
        fn register_scope(
            &self,
            _scope: Option<&crate::domain::VpnFlowSpecIdentity>,
        ) -> crate::error::Result<()> {
            self.registrations.fetch_add(1, SeqCst);
            Ok(())
        }
        async fn announce(
            &self,
            _rule: &FlowSpecRule,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> crate::error::Result<()> {
            self.rpc()
        }
        async fn announce_leased(
            &self,
            _rule: &FlowSpecRule,
            _lease_seconds: u32,
            _auth: crate::bgp::AddAuth<'_>,
        ) -> crate::error::Result<LeaseGeneration> {
            self.rpc()
        }
        async fn withdraw(
            &self,
            _rule: &FlowSpecRule,
            _turn: &crate::fence::Turn,
        ) -> crate::error::Result<()> {
            self.rpc()
        }
    }
    #[async_trait::async_trait]
    impl FlowSpecReader for NoRpcSpeaker {
        async fn list_active(&self) -> crate::error::Result<Vec<FlowSpecRule>> {
            self.rpc()
        }
    }
    #[async_trait::async_trait]
    impl InjectionLeases for NoRpcSpeaker {
        async fn incarnation(&self) -> crate::error::Result<u64> {
            self.rpc()
        }
        async fn observe_lease(
            &self,
            _owner: &str,
        ) -> crate::error::Result<Option<LeaseObservation>> {
            self.rpc()
        }
        async fn renew_lease(
            &self,
            _owner: &str,
            _generation: LeaseGeneration,
            _lease_seconds: u32,
        ) -> crate::error::Result<bool> {
            self.rpc()
        }
    }

    struct Fixture {
        state: Arc<AppState>,
        repo: Arc<MockRepository>,
        speaker: Arc<NoRpcSpeaker>,
        seeded_safelist: AtomicUsize,
        seeded_operators: AtomicUsize,
        audit_baseline: std::sync::Mutex<Vec<uuid::Uuid>>,
    }

    impl Fixture {
        fn settings() -> Settings {
            let mut settings: Settings =
                crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
            settings.http.auth.mode = AuthMode::None;
            settings.bgp.mode = BgpMode::Mock;
            settings.bgp.rustbgpd = None;
            settings.mode = OperationMode::DryRun;
            settings.guardrails.dst_prefix_minlen = 22;
            settings.guardrails.dst_prefix_minlen_v6 = Some(48);
            settings.guardrails.allow_src_prefix_match = true;
            settings.guardrails.allow_fragment_match = true;
            settings.guardrails.allow_packet_length_match = true;
            settings.guardrails.allow_tcp_flags_match = true;
            settings.quotas.max_active_per_customer = 20;
            settings.quotas.max_active_per_pop = 50;
            settings.quotas.max_active_global = 100;
            settings.quotas.max_new_per_minute = 100;
            settings
        }
        fn new(settings: Settings, support: FlowSpecMatchSupport) -> Self {
            let inventory: Inventory = serde_json::from_value(json!({"customers": [{
                "customer_id": "allocation", "name": "Allocation", "prefixes": ["203.0.112.0/22", "2001:db8::/32"]
            }]})).unwrap();
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(NoRpcSpeaker {
                support,
                registrations: AtomicUsize::new(0),
                calls: AtomicUsize::new(0),
            });
            let state = AppState::new(
                settings,
                inventory,
                Playbooks { playbooks: vec![] },
                repo.clone(),
                speaker.clone(),
                ".".into(),
            )
            .unwrap();
            Self {
                state,
                repo,
                speaker,
                seeded_safelist: AtomicUsize::new(0),
                seeded_operators: AtomicUsize::new(0),
                audit_baseline: std::sync::Mutex::new(Vec::new()),
            }
        }
        async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
            self.post_with_auth(path, body, None).await
        }
        async fn post_with_auth(
            &self,
            path: &str,
            body: &Value,
            auth: Option<(&str, &str)>,
        ) -> (StatusCode, Value) {
            let mut request = Request::post(path).header("content-type", "application/json");
            if let Some((name, value)) = auth {
                request = request.header(name, value);
            }
            let response = crate::api::create_test_router(self.state.clone())
                .oneshot(request.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes)
                    .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)})),
            )
        }
        async fn seed_safelist(&self, source: &str) {
            self.repo
                .insert_safelist("203.0.113.10/32", source, None)
                .await
                .unwrap();
            self.seeded_safelist.fetch_add(1, SeqCst);
        }
        async fn record_audit_baseline(&self) {
            let audit: Vec<uuid::Uuid> = self
                .repo
                .list_audit(&all())
                .await
                .unwrap()
                .into_iter()
                .map(|entry| entry.audit_id)
                .collect();
            *self.audit_baseline.lock().unwrap() = audit;
        }
        async fn assert_no_mutations(&self) {
            let mitigations = self
                .repo
                .list_mitigations(
                    None,
                    None,
                    None,
                    None,
                    &MitigationListParams {
                        limit: u32::MAX,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert!(mitigations.is_empty(), "mitigations: {}", mitigations.len());
            let audit: Vec<uuid::Uuid> = self
                .repo
                .list_audit(&all())
                .await
                .unwrap()
                .into_iter()
                .map(|entry| entry.audit_id)
                .collect();
            assert_eq!(
                audit,
                *self.audit_baseline.lock().unwrap(),
                "audit log changed"
            );
            assert!(self.repo.list_events(&all()).await.unwrap().is_empty());
            assert!(
                self.repo
                    .pending_withdrawals(None)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                self.repo.list_safelist().await.unwrap().len(),
                self.seeded_safelist.load(SeqCst)
            );
            assert_eq!(
                self.repo.list_operators().await.unwrap().len(),
                self.seeded_operators.load(SeqCst)
            );
            assert!(
                self.repo
                    .list_signal_groups(&Default::default(), &all())
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(self.speaker.calls.load(SeqCst), 0);
        }
    }

    /// Mock listings `take(limit)`; the default limit of zero would list nothing.
    fn all() -> ListParams {
        ListParams {
            limit: u32::MAX,
            ..Default::default()
        }
    }

    /// Negative control: the helper must detect a real creation's writes.
    #[tokio::test]
    #[should_panic(expected = "mitigations: 1")]
    async fn no_mutation_check_detects_real_creation() {
        // The creation increments `MITIGATIONS_CREATED`.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        let (status, created) = fixture
            .post("/v1/mitigations", &request("203.0.113.10"))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        fixture.assert_no_mutations().await;
    }

    fn request(target: &str) -> Value {
        json!({"victim_ip": target, "protocol": "udp", "dst_ports": [443], "action": "discard", "ttl_seconds": 300, "reason": "operator preview"})
    }

    #[test]
    fn preview_codes_follow_typed_causes_including_unavailable() {
        use crate::error::{ConflictCause, GuardrailError};

        for (error, status, outcome, code) in [
            (
                PrefixdError::InvalidRequest("invalid input".into()),
                StatusCode::BAD_REQUEST,
                "refused",
                "validation_failed",
            ),
            (
                PrefixdError::conflict(ConflictCause::ActiveMitigation, "active owner"),
                StatusCode::CONFLICT,
                "refused",
                "conflict_active_mitigation",
            ),
            (
                PrefixdError::PendingWithdrawal {
                    route: "FlowSpec rule",
                },
                StatusCode::CONFLICT,
                "refused",
                "conflict_pending_withdrawal",
            ),
            (
                PrefixdError::GuardrailViolation(GuardrailError::PrefixLengthViolation {
                    len: 22,
                    min: 32,
                    max: 32,
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                "prefix_length_violation",
            ),
            (
                PrefixdError::GuardrailViolation(GuardrailError::Safelisted {
                    ip: "203.0.113.10".into(),
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                "safelisted",
            ),
            (
                PrefixdError::GuardrailViolation(GuardrailError::TtlOutOfBounds {
                    ttl: 1,
                    min: 60,
                    max: 3600,
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                "ttl_out_of_bounds",
            ),
            (
                PrefixdError::GuardrailViolation(GuardrailError::LifetimeCapExceeded {
                    max_seconds: 60,
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                "lifetime_cap_exceeded",
            ),
            (
                PrefixdError::GuardrailViolation(GuardrailError::QuotaExceeded {
                    quota_type: "customer".into(),
                    current: 1,
                    max: 1,
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                "quota_exceeded",
            ),
            (
                PrefixdError::GuardrailViolation(GuardrailError::NewMitigationRateExceeded {
                    current: 1,
                    max: 0,
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "refused",
                "new_mitigation_rate_exceeded",
            ),
            (
                PrefixdError::Database(sqlx::Error::Protocol("sensitive driver text".into())),
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "lookup_unavailable",
            ),
            (
                PrefixdError::Internal("admission preview timed out".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "lookup_unavailable",
            ),
            (
                PrefixdError::StorageUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "lookup_unavailable",
            ),
        ] {
            let failure = AdmissionFailure {
                check: FlowSpecAdmissionCheck::Guardrails,
                error,
            };
            let (actual_status, actual_outcome, actual_code) = failure.preview_outcome();
            assert_eq!(actual_status, status, "{actual_code:?}");
            assert_eq!(
                serde_json::to_value(actual_outcome).unwrap(),
                json!(outcome)
            );
            assert_eq!(serde_json::to_value(actual_code).unwrap(), json!(code));
            assert!(
                actual_code.allows_status(actual_status),
                "{actual_status} -> {actual_code:?}"
            );
        }
    }

    #[tokio::test]
    async fn destination_port_repeats_count_once_in_preview_and_creation() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings = Fixture::settings();
        settings.guardrails.max_ports = 5;
        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let mut body = request("203.0.113.10");
        body["dst_ports"] = json!([6, 1, 2, 3, 4, 5]);
        for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
            let (status, result) = fixture.post(path, &body).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{result}");
        }
        body["dst_ports"] = json!([5, 1, 2, 3, 4, 1]);
        let (status, preview) = fixture.post("/v1/mitigations/preview", &body).await;
        assert_eq!(status, StatusCode::OK, "{preview}");
        let ports = json!([1, 2, 3, 4, 5]);
        assert_eq!(preview["candidate"]["scope"]["dst_ports"], ports);
        fixture.assert_no_mutations().await;
        let (status, created) = fixture.post("/v1/mitigations", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["dst_ports"], ports);
    }

    #[tokio::test]
    async fn total_lifetime_cap_checks_actual_expiry_after_the_creation_cap() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let rejections = crate::observability::metrics::GUARDRAIL_REJECTIONS
            .with_label_values(&["LifetimeCapExceeded"]);
        let before_rejections = rejections.get();
        let mut settings = Fixture::settings();
        settings.guardrails.max_lifetime_seconds = Some(60);
        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let mut body = request("203.0.113.10");
        for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
            let (status, result) = fixture.post(path, &body).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{result}");
        }
        fixture.assert_no_mutations().await;
        body["expires_at_cap"] =
            json!(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(45));
        assert_eq!(rejections.get() - before_rejections, 1.0);
        let (status, result) = fixture.post("/v1/mitigations/preview", &body).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        fixture.assert_no_mutations().await;
        let (status, result) = fixture.post("/v1/mitigations", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{result}");
    }

    #[tokio::test]
    async fn preview_skips_the_lifecycle_mutex_and_bounds_preparation() {
        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        // A held lifecycle mutex (ingest, expiry, withdrawal) does not delay preview.
        let held = fixture.state.mitigation_lock.lock().await;
        let (status, result) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fixture.post("/v1/mitigations/preview", &request("203.0.113.10")),
        )
        .await
        .expect("preview must not wait for the lifecycle mutex");
        assert_eq!(status, StatusCode::OK, "{result}");
        drop(held);
        fixture.assert_no_mutations().await;

        // A stalled preparation still ends at the five-second deadline.
        let inventory = fixture.state.inventory.write().await;
        let (status, result) = tokio::time::timeout(
            std::time::Duration::from_secs(7),
            fixture.post("/v1/mitigations/preview", &request("203.0.113.10")),
        )
        .await
        .expect("preview must time out while inventory preparation is blocked");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(result["outcome"], "unavailable");
        assert_eq!(result["code"], "lookup_unavailable");
        assert_eq!(result["failed_check"], "timeout");
        assert!(result["candidate"].is_null());
        assert!(result["reason"].as_str().unwrap().contains("timed out"));
        fixture.assert_no_mutations().await;
        drop(inventory);
        let (status, _) = fixture
            .post("/v1/mitigations/preview", &request("203.0.113.10"))
            .await;
        assert_eq!(status, StatusCode::OK);
        fixture.assert_no_mutations().await;
    }

    #[tokio::test]
    async fn preview_and_creation_share_exact_host_cidr_source_and_extended_matches() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for mut body in [
            request("203.0.113.10"),
            request("203.0.112.0/22"),
            request("2001:db8:1234::/48"),
            request("2001:0DB8::10"),
            request("203.0.112.0/22"),
            request("2001:db8:1234::/48"),
        ]
        .into_iter()
        .enumerate()
        {
            let (index, body) = &mut body;
            match index {
                0 => {
                    body["src_prefix"] = json!("198.51.100.9/24");
                    body["src_ports"] = json!([389, 123, 389]);
                    body["packet_length"] = json!({"min": 1000, "max": 1200});
                }
                1 => {
                    body["src_prefix"] = json!("198.51.100.9/24");
                    body["protocol"] = json!("tcp");
                }
                2 => {
                    body["src_prefix"] = json!("2001:db8:ffff::9/64");
                    body["src_ports"] = json!([53]);
                    body["packet_length"] = json!({"min": 1000, "max": 1200});
                    body["action"] = json!("police");
                    body["rate_bps"] = json!(8_000_000);
                }
                3 => {
                    body["protocol"] = json!("icmpv6");
                    body["dst_ports"] = json!([]);
                }
                4 => {
                    body["fragment"] = json!("non_first");
                    body["dst_ports"] = json!([]);
                }
                5 => {
                    body["protocol"] = json!("tcp");
                    body["src_prefix"] = json!("2001:db8:ffff::9/64");
                    body["tcp_flags"] = json!({"set": ["ack", "syn"]});
                }
                _ => unreachable!(),
            }
            let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
            let (status, preview) = fixture.post("/v1/mitigations/preview", body).await;
            assert_eq!(status, StatusCode::OK, "{preview}");
            assert_eq!(preview["outcome"], "admissible");
            assert!(preview.get("code").is_none(), "{preview}");
            assert_eq!(preview["speaker_state"], "unobserved");
            assert_eq!(preview["mode"], "dry-run");
            fixture.assert_no_mutations().await;
            let (status, created) = fixture.post("/v1/mitigations", body).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            for key in [
                "dst_prefix",
                "src_prefix",
                "protocol",
                "dst_ports",
                "src_ports",
                "fragment",
                "packet_length",
                "tcp_flags",
            ] {
                // Empty optional components serialize differently in the two existing models.
                if preview["candidate"]["scope"].get(key).is_some() {
                    let actual = if key == "dst_prefix" {
                        json!(
                            created[key]
                                .as_str()
                                .unwrap()
                                .parse::<ipnet::IpNet>()
                                .unwrap()
                                .to_string()
                        )
                    } else {
                        created[key].clone()
                    };
                    assert_eq!(
                        preview["candidate"]["scope"][key], actual,
                        "{key}: {preview} {created}"
                    );
                }
            }
            assert_eq!(preview["candidate"]["customer_id"], created["customer_id"]);
            assert_eq!(
                preview["candidate"]["action"]["action_type"],
                created["action_type"]
            );
            assert_eq!(
                preview["candidate"]["action"]["rate_bps"],
                created["rate_bps"]
            );
            if *index == 5 {
                assert_eq!(created["tcp_flags"], json!({"set": ["syn", "ack"]}));
            }
            assert_eq!(fixture.speaker.calls.load(SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn tcp_flags_refusals_never_mutate() {
        for (protocol, flags, allow, expected) in [
            (
                "udp",
                json!({"set": ["syn"]}),
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "any",
                json!({"set": ["syn"]}),
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            ("tcp", json!({}), true, StatusCode::UNPROCESSABLE_ENTITY),
            (
                "tcp",
                json!({"set": ["syn"], "not_set": ["syn"]}),
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "tcp",
                json!({"set": ["syn"]}),
                false,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "tcp",
                json!({"set": ["synack"]}),
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "tcp",
                json!({"set": ["syn"], "any": ["ack"]}),
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let mut settings = Fixture::settings();
            settings.guardrails.allow_tcp_flags_match = allow;
            let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
            let mut body = request("203.0.113.10");
            body["protocol"] = json!(protocol);
            body["tcp_flags"] = flags;
            for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
                let (status, response) = fixture.post(path, &body).await;
                assert_eq!(status, expected, "{path} {body}: {response}");
            }
            fixture.assert_no_mutations().await;
            assert_eq!(fixture.speaker.calls.load(SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn preview_refusals_preserve_candidates_and_never_mutate() {
        for (kind, expected_status, check, expected_code) in [
            (
                "prefix",
                StatusCode::UNPROCESSABLE_ENTITY,
                "guardrails",
                "prefix_length_violation",
            ),
            (
                "safelist",
                StatusCode::UNPROCESSABLE_ENTITY,
                "guardrails",
                "safelisted",
            ),
            (
                "ttl",
                StatusCode::UNPROCESSABLE_ENTITY,
                "guardrails",
                "ttl_out_of_bounds",
            ),
            (
                "quota",
                StatusCode::UNPROCESSABLE_ENTITY,
                "guardrails",
                "quota_exceeded",
            ),
            (
                "rate",
                StatusCode::UNPROCESSABLE_ENTITY,
                "creation_rate",
                "new_mitigation_rate_exceeded",
            ),
            (
                "capability",
                StatusCode::BAD_REQUEST,
                "capability",
                "validation_failed",
            ),
            (
                "cap",
                StatusCode::UNPROCESSABLE_ENTITY,
                "lifetime",
                "ttl_out_of_bounds",
            ),
        ] {
            let mut settings = Fixture::settings();
            let mut body = request("203.0.112.0/22");
            let mut support = FlowSpecMatchSupport::ALL;
            match kind {
                "prefix" => settings.guardrails.dst_prefix_minlen = 32,
                "ttl" => body["ttl_seconds"] = json!(1),
                "quota" => settings.quotas.max_active_per_customer = 0,
                "rate" => settings.quotas.max_new_per_minute = 0,
                "capability" => {
                    support.source_prefix = false;
                    body["src_prefix"] = json!("198.51.100.9/24");
                }
                "cap" => {
                    body["expires_at_cap"] =
                        json!((Timestamp::now() + jiff::SignedDuration::from_secs(1)).to_string())
                }
                _ => {}
            }
            let fixture = Fixture::new(settings, support);
            if kind == "safelist" {
                fixture.seed_safelist("config").await;
            }
            let (status, preview) = fixture.post("/v1/mitigations/preview", &body).await;
            assert_eq!(status, expected_status, "{kind}: {preview}");
            assert_eq!(preview["outcome"], "refused");
            assert_eq!(preview["code"], expected_code, "{kind}: {preview}");
            assert_eq!(preview["failed_check"], check);
            assert_eq!(
                preview["candidate"]["scope"]["dst_prefix"],
                "203.0.112.0/22"
            );
            assert_eq!(preview["candidate"]["scope"]["dst_ports"], json!([443]));
            fixture.assert_no_mutations().await;
        }
    }

    #[tokio::test]
    async fn unavailable_safety_reads_are_sanitized_and_never_safe() {
        for failure in ["owner", "safelist", "quota", "rate"] {
            let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
            match failure {
                "owner" => fixture.repo.fail_active_reads.store(true, SeqCst),
                "safelist" => fixture.repo.fail_safelist.store(true, SeqCst),
                "quota" => fixture.repo.fail_quota_reads.store(true, SeqCst),
                "rate" => fixture.repo.fail_creation_rate_reads.store(true, SeqCst),
                _ => unreachable!(),
            }
            let (status, preview) = fixture
                .post("/v1/mitigations/preview", &request("203.0.112.0/22"))
                .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{preview}");
            assert_eq!(preview["outcome"], "unavailable");
            assert_eq!(preview["code"], "lookup_unavailable", "{preview}");
            assert_eq!(
                preview["candidate"]["scope"]["dst_prefix"],
                "203.0.112.0/22"
            );
            assert!(!preview.to_string().contains("sensitive"));
            assert!(!preview.to_string().contains("diagnostic"));
            fixture.repo.fail_active_reads.store(false, SeqCst);
            fixture.repo.fail_safelist.store(false, SeqCst);
            fixture.assert_no_mutations().await;
        }
    }

    #[tokio::test]
    async fn successful_preview_does_not_reserve_or_bypass_fresh_creation_safety() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for change in ["safelist", "owner", "quota"] {
            let mut settings = Fixture::settings();
            settings.quotas.max_active_per_customer = 1;
            let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
            let body = request("203.0.112.0/22");
            let (status, _) = fixture.post("/v1/mitigations/preview", &body).await;
            assert_eq!(status, StatusCode::OK);
            fixture.assert_no_mutations().await;
            if change == "safelist" {
                fixture.seed_safelist("operator").await;
            } else {
                let target = if change == "owner" {
                    "203.0.112.0/22"
                } else {
                    "203.0.113.20"
                };
                let prepared = prepare_manual_flowspec(
                    &fixture.state,
                    serde_json::from_value(request(target)).unwrap(),
                    "test",
                )
                .await
                .ok()
                .unwrap();
                let mut mitigation = validate_manual_flowspec_on(
                    &fixture.state,
                    prepared,
                    fixture.state.repo.as_ref(),
                    None,
                )
                .await
                .ok()
                .unwrap();
                mitigation.activate();
                fixture.repo.insert_mitigation(&mitigation).await.unwrap();
            }
            let (status, _) = fixture.post("/v1/mitigations", &body).await;
            assert_eq!(
                status,
                if change == "owner" {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
            );
            assert_eq!(fixture.speaker.calls.load(SeqCst), 0);
            assert!(fixture.repo.list_audit(&all()).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn preview_uses_all_recent_row_kinds_and_statuses_for_creation_rate() {
        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        let prepared = prepare_manual_flowspec(
            &fixture.state,
            serde_json::from_value(request("203.0.113.20")).unwrap(),
            "test",
        )
        .await
        .ok()
        .unwrap();
        let mut historical = validate_manual_flowspec_on(
            &fixture.state,
            prepared,
            fixture.state.repo.as_ref(),
            None,
        )
        .await
        .ok()
        .unwrap();
        historical.action_type = ActionType::Blackhole;
        historical.status = MitigationStatus::Withdrawn;
        fixture.repo.insert_mitigation(&historical).await.unwrap();
        assert!(
            fixture
                .repo
                .check_new_mitigation_rate(&fixture.state.settings.pop, 1)
                .await
                .is_err()
        );
        historical.created_at = Timestamp::now() - jiff::SignedDuration::from_secs(61);
        fixture.repo.update_mitigation(&historical).await.unwrap();
        fixture
            .repo
            .check_new_mitigation_rate(&fixture.state.settings.pop, 1)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn preview_refuses_pending_withdrawals_even_without_an_active_row() {
        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        let body = request("203.0.112.0/22");
        let prepared = prepare_manual_flowspec(
            &fixture.state,
            serde_json::from_value(body.clone()).unwrap(),
            "operator",
        )
        .await
        .ok()
        .unwrap();
        let mut mitigation = validate_manual_flowspec_on(
            &fixture.state,
            prepared,
            fixture.state.repo.as_ref(),
            None,
        )
        .await
        .ok()
        .unwrap();
        mitigation.activate();
        fixture.repo.insert_mitigation(&mitigation).await.unwrap();
        crate::domain::request_withdrawal(
            fixture.repo.as_ref(),
            &mitigation,
            false,
            "operator",
            "test",
            "cleanup".into(),
            false,
            None,
        )
        .await
        .unwrap();
        mitigation.status = MitigationStatus::Withdrawn;
        fixture.repo.update_mitigation(&mitigation).await.unwrap();
        let (status, preview) = fixture.post("/v1/mitigations/preview", &body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{preview}");
        assert_eq!(preview["code"], "conflict_pending_withdrawal", "{preview}");
        assert_eq!(preview["failed_check"], "ownership");
        assert!(
            preview["reason"]
                .as_str()
                .unwrap()
                .contains("pending withdrawal")
        );
        assert_eq!(
            fixture.repo.pending_withdrawals(None).await.unwrap().len(),
            1
        );
        assert!(fixture.repo.list_audit(&all()).await.unwrap().is_empty());
        assert_eq!(fixture.speaker.calls.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn standby_preview_keeps_the_existing_active_controller_boundary() {
        let mut fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        Arc::get_mut(&mut fixture.state).unwrap().fence =
            Arc::new(crate::fence::ControllerFence::new(false));
        let (status, response) = fixture
            .post("/v1/mitigations/preview", &request("203.0.112.0/22"))
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(response["error"].as_str().unwrap().contains("standby"));
        assert!(response.get("outcome").is_none());
        fixture.assert_no_mutations().await;
    }

    #[tokio::test]
    async fn preview_invalid_input_and_blackholes_are_refused_without_writes() {
        for target in [
            "203.0.113.10/22",
            "2001:db8::1/48",
            "192.0.2.0/24",
            "bad",
            "203.0.112.0/33",
        ] {
            let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
            let (status, preview) = fixture
                .post("/v1/mitigations/preview", &request(target))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{target}: {preview}");
            assert_eq!(preview["outcome"], "refused");
            assert_eq!(preview["code"], "validation_failed", "{target}: {preview}");
            fixture.assert_no_mutations().await;
        }
        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        let mut blackhole = request("203.0.113.10");
        blackhole["action"] = json!("blackhole");
        let (status, preview) = fixture.post("/v1/mitigations/preview", &blackhole).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(preview["outcome"], "refused");
        assert_eq!(preview["code"], "validation_failed", "{preview}");
        fixture.assert_no_mutations().await;
    }

    #[tokio::test]
    async fn viewer_sessions_cannot_preview() {
        use argon2::{Argon2, PasswordHasher};
        let mut settings = Fixture::settings();
        settings.http.auth.mode = AuthMode::Credentials;
        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let hash = Argon2::default()
            .hash_password_with_salt(b"preview-viewer-password", b"preview-viewer")
            .unwrap()
            .to_string();
        fixture
            .repo
            .create_operator(
                "preview-viewer",
                &hash,
                OperatorRole::Viewer,
                None,
                &crate::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
        fixture.seeded_operators.fetch_add(1, SeqCst);
        fixture.record_audit_baseline().await;
        let app = crate::api::create_test_router(fixture.state.clone());
        let login = app
            .clone()
            .oneshot(
                Request::post("/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username": "preview-viewer", "password": "preview-viewer-password"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let cookie = login.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        // The session store belongs to this router, so reuse it.
        let response = app
            .oneshot(
                Request::post("/v1/mitigations/preview")
                    .header("content-type", "application/json")
                    .header("cookie", cookie)
                    .body(Body::from(request("203.0.112.0/22").to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("outcome"));
        fixture.assert_no_mutations().await;
    }

    #[tokio::test]
    async fn preview_requires_authentication_and_does_not_update_operational_metrics() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings = Fixture::settings();
        settings.http.auth.mode = AuthMode::None;
        let mut fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let state = Arc::get_mut(&mut fixture.state).unwrap();
        state.settings.http.auth.mode = AuthMode::Credentials;
        let token = fixture.repo.mint_token_for_test(
            "preview-test-token",
            crate::domain::TokenScope::Operator,
            None,
        );
        let (status, _) = fixture
            .post("/v1/mitigations/preview", &request("203.0.112.0/22"))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        fixture.assert_no_mutations().await;
        let (status, _) = fixture
            .post_with_auth(
                "/v1/mitigations/preview",
                &request("203.0.112.0/22"),
                Some(("authorization", &format!("Bearer {token}"))),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        fixture.assert_no_mutations().await;
        let mut settings = Fixture::settings();
        settings.mode = OperationMode::Enforced;
        // Its own POP label: tests without the metrics lock also create rules.
        settings.pop = "preview-metrics".into();
        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let created = crate::observability::metrics::MITIGATIONS_CREATED
            .with_label_values(&["discard", &fixture.state.settings.pop]);
        let refused =
            crate::observability::metrics::GUARDRAIL_REJECTIONS.with_label_values(&["Safelisted"]);
        let before = (created.get(), refused.get());
        let (status, preview) = fixture
            .post("/v1/mitigations/preview", &request("203.0.112.0/22"))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(preview["mode"], "enforced");
        fixture.seed_safelist("config").await;
        let (status, _) = fixture
            .post("/v1/mitigations/preview", &request("203.0.112.0/22"))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!((created.get(), refused.get()), before);
        fixture.assert_no_mutations().await;
    }

    #[tokio::test]
    async fn creation_preserves_guardrail_counter_stages_while_preview_counts_nothing() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let labels = [
            "unknown",
            "InvalidSourceOnly",
            "TtlOutOfBounds",
            "NewMitigationRateExceeded",
        ];
        let values = || {
            labels.map(|label| {
                crate::observability::metrics::GUARDRAIL_REJECTIONS
                    .with_label_values(&[label])
                    .get()
            })
        };
        for (failure, expected_label) in [
            ("guardrail_read", None),
            ("ttl", Some("TtlOutOfBounds")),
            ("cap", Some("TtlOutOfBounds")),
            ("rate", Some("NewMitigationRateExceeded")),
            ("rate_read", None),
            ("capability", None),
            ("input", None),
        ] {
            let mut settings = Fixture::settings();
            if failure == "rate" {
                settings.quotas.max_new_per_minute = 0;
            }
            let mut support = FlowSpecMatchSupport::ALL;
            if failure == "capability" {
                support.source_prefix = false;
            }
            let fixture = Fixture::new(settings, support);
            let mut body = request("203.0.112.0/22");
            match failure {
                "guardrail_read" => fixture.repo.fail_quota_reads.store(true, SeqCst),
                "rate_read" => fixture.repo.fail_creation_rate_reads.store(true, SeqCst),
                "ttl" => body["ttl_seconds"] = json!(1),
                "cap" => {
                    body["expires_at_cap"] =
                        json!((Timestamp::now() + jiff::SignedDuration::from_secs(1)).to_string())
                }
                "capability" => body["src_prefix"] = json!("198.51.100.0/24"),
                "input" => body["victim_ip"] = json!("bad"),
                _ => {}
            }
            let before = values();
            let (status, _) = fixture.post("/v1/mitigations/preview", &body).await;
            assert!(
                status.is_client_error() || status.is_server_error(),
                "{failure}"
            );
            assert_eq!(values(), before, "preview changed counters: {failure}");
            let (status, _) = fixture.post("/v1/mitigations", &body).await;
            assert!(
                status.is_client_error() || status.is_server_error(),
                "{failure}"
            );
            for (index, label) in labels.iter().enumerate() {
                assert_eq!(
                    values()[index],
                    before[index] + f64::from(u8::from(Some(*label) == expected_label)),
                    "creation {failure}: {label}"
                );
            }
            fixture.assert_no_mutations().await;
        }
    }

    #[tokio::test]
    async fn rate_refused_creation_logs_the_admission_rejection_once() {
        // The refusal increments `GUARDRAIL_REJECTIONS{NewMitigationRateExceeded}`.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings = Fixture::settings();
        settings.quotas.max_new_per_minute = 0;
        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let logs = CapturedLogs::default();
        let _subscriber = capture(
            tracing_subscriber::fmt()
                .json()
                .without_time()
                .with_writer(logs.clone())
                .finish(),
        );
        tracing::warn!("capture probe");
        let (status, _) = fixture
            .post("/v1/mitigations/preview", &request("203.0.112.0/22"))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let preview = logs.text();
        assert!(
            !preview.contains("admission rejected"),
            "preview must not log a mutation refusal"
        );
        assert!(preview.contains("capture probe"), "{preview}");
        let (status, _) = fixture
            .post("/v1/mitigations", &request("203.0.112.0/22"))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let output = logs.text();
        let events: Vec<Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|event: &Value| {
                event["fields"]["message"] == "admission rejected new mitigation"
            })
            .collect();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(events[0]["fields"]["pop"], fixture.state.settings.pop);
        assert_eq!(events[0]["fields"]["reason"], "NewMitigationRateExceeded");
        assert!(events[0]["fields"]["error"].is_string());
        fixture.assert_no_mutations().await;
    }
    fn vpn_settings() -> Settings {
        let mut settings = Fixture::settings();
        settings.timers.min_ttl_seconds = 1;
        settings.bgp.vpn_scopes = serde_json::from_value(json!({
            "TRANSIT": {"family":"ipv4", "rd":"64500:40", "route_targets":["64500:777"], "allow_source_only":true},
            "TRANSIT6": {"family":"ipv6", "rd":"64500:60", "route_targets":["64500:777"], "allow_source_only":true}
        })).unwrap();
        settings
    }

    fn source_only_request(scope: &str, source: &str) -> Value {
        json!({"scope":scope,"src_prefix":source,"protocol":"any","action":"discard",
            "ttl_seconds":60,"reason":"Block the confirmed attack source", "confirm_destination_any":true})
    }

    #[tokio::test]
    async fn vpn_source_only_previews_and_creates_both_families_without_destination_authorization()
    {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for (scope, source, family) in [
            ("TRANSIT", "198.51.100.7/24", "ipv4"),
            ("TRANSIT6", "2001:db9::7/64", "ipv6"),
        ] {
            let fixture = Fixture::new(vpn_settings(), FlowSpecMatchSupport::ALL);
            // A protected destination does not prohibit explicit whole-VRF authorization.
            fixture.seed_safelist("operator").await;
            let body = source_only_request(scope, source);
            let (status, preview) = fixture.post("/v1/vpn/source-rules/preview", &body).await;
            assert_eq!(status, StatusCode::OK, "{preview}");
            assert_eq!(preview["candidate"]["destination"], "any");
            assert_eq!(preview["candidate"]["scope"]["dst_prefix"], "");
            assert_eq!(preview["candidate"]["scope"]["scope"]["family"], family);
            assert_eq!(
                preview["candidate"]["vpn_scope"]["route_targets"],
                json!(["64500:777"])
            );
            fixture.assert_no_mutations().await;
            let (status, created) = fixture.post("/v1/vpn/source-rules", &body).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            let rows = fixture
                .repo
                .active_mitigations_for_pop(&fixture.state.settings.pop)
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].match_criteria.dst_prefix, "");
            assert_eq!(rows[0].match_criteria.scope.as_ref().unwrap().name, scope);
        }
    }

    #[tokio::test]
    async fn vpn_source_only_refuses_unsafe_scope_source_ttl_actions_and_confirmation() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let labels = [
            "unknown",
            "InvalidSourceOnly",
            "Safelisted",
            "SrcPrefixNotAllowed",
        ];
        let counts = || {
            labels.map(|label| {
                crate::observability::metrics::GUARDRAIL_REJECTIONS
                    .with_label_values(&[label])
                    .get()
            })
        };
        for case in [
            "scope",
            "optin",
            "source-optin",
            "own",
            "infrastructure",
            "safelist",
            "prefix",
            "ttl-zero",
            "ttl-long",
            "family",
            "marking",
            "redirect",
            "confirmation",
        ] {
            let mut settings = vpn_settings();
            let mut body = source_only_request("TRANSIT", "198.51.100.0/24");
            match case {
                "scope" => body["scope"] = json!("global"),
                "optin" => {
                    settings
                        .bgp
                        .vpn_scopes
                        .get_mut("TRANSIT")
                        .unwrap()
                        .allow_source_only = false
                }
                "source-optin" => settings.guardrails.allow_src_prefix_match = false,
                "own" => body["src_prefix"] = json!("203.0.113.0/24"),
                "infrastructure" => {
                    settings
                        .bgp
                        .vpn_scopes
                        .get_mut("TRANSIT")
                        .unwrap()
                        .infrastructure_prefixes = vec!["198.51.100.128/25".into()]
                }
                "prefix" => body["src_prefix"] = json!("198.51.100.0/23"),
                "ttl-zero" => body["ttl_seconds"] = json!(0),
                "ttl-long" => body["ttl_seconds"] = json!(61),
                "family" => body["src_prefix"] = json!("2001:db9::/64"),
                "marking" => body["action"] = json!("mark"),
                "redirect" => body["action"] = json!("redirect"),
                "confirmation" => body["confirm_destination_any"] = json!(false),
                "safelist" => {}
                _ => unreachable!(),
            }
            let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
            if case == "safelist" {
                fixture
                    .repo
                    .insert_safelist("198.51.100.128/25", "operator", None)
                    .await
                    .unwrap();
                fixture.seeded_safelist.fetch_add(1, SeqCst);
            }
            let before = counts();
            fixture.post("/v1/vpn/source-rules/preview", &body).await;
            assert_eq!(counts(), before, "preview changed counters: {case}");
            let (status, result) = fixture.post("/v1/vpn/source-rules", &body).await;
            assert!(status.is_client_error(), "{case}: {status} {result}");
            fixture.assert_no_mutations().await;
            let refused = match case {
                "optin" | "own" | "infrastructure" | "prefix" | "ttl-zero" | "ttl-long"
                | "family" => {
                    assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {result}");
                    Some("InvalidSourceOnly")
                }
                "safelist" => Some("Safelisted"),
                "source-optin" => Some("SrcPrefixNotAllowed"),
                _ => None,
            };
            for (index, label) in labels.iter().enumerate() {
                assert_eq!(
                    counts()[index],
                    before[index] + f64::from(u8::from(Some(*label) == refused)),
                    "{case}: {label}"
                );
            }
        }
    }

    #[tokio::test]
    async fn vpn_source_only_quota_is_separate_and_scope_qualified() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings = vpn_settings();
        settings
            .bgp
            .vpn_scopes
            .get_mut("TRANSIT")
            .unwrap()
            .max_source_only_active = 1;
        let mut other = settings.bgp.vpn_scopes["TRANSIT"].clone();
        other.rd = "64500:41".into();
        settings.bgp.vpn_scopes.insert("OTHER".into(), other);
        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let (status, first) = fixture
            .post(
                "/v1/vpn/source-rules",
                &source_only_request("TRANSIT", "198.51.100.0/24"),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        let (status, second) = fixture
            .post(
                "/v1/vpn/source-rules",
                &source_only_request("TRANSIT", "198.51.101.0/24"),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{second}");
        let (status, other) = fixture
            .post(
                "/v1/vpn/source-rules",
                &source_only_request("OTHER", "198.51.100.0/24"),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{other}");
        assert_eq!(
            fixture
                .repo
                .active_mitigations_for_pop(&fixture.state.settings.pop)
                .await
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn vpn_wrappers_refuse_unknown_fields_and_global_source_only() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let fixture = Fixture::new(vpn_settings(), FlowSpecMatchSupport::ALL);
        let mut nested = json!({"scope":"TRANSIT", "rule":request("203.0.113.1")});
        nested["rule"]["scope"] = json!("OTHER");
        let (status, _) = fixture.post("/v1/vpn/mitigations", &nested).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let mut source = source_only_request("TRANSIT", "198.51.100.0/24");
        source["victim_ip"] = json!("203.0.113.1");
        let (status, _) = fixture.post("/v1/vpn/source-rules", &source).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let (status, _) = fixture
            .post(
                "/v1/mitigations",
                &source_only_request("global", "198.51.100.0/24"),
            )
            .await;
        assert!(status.is_client_error());
        fixture.assert_no_mutations().await;
    }
    #[tokio::test]
    async fn vpn_routes_require_authentication_before_scope_or_policy_reads() {
        let mut settings = vpn_settings();
        settings.http.auth.mode = AuthMode::Credentials;
        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        for path in ["/v1/vpn/source-rules", "/v1/vpn/source-rules/preview"] {
            let (status, _) = fixture
                .post(path, &source_only_request("TRANSIT", "198.51.100.0/24"))
                .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        for path in ["/v1/vpn/mitigations", "/v1/vpn/mitigations/preview"] {
            let (status, _) = fixture
                .post(
                    path,
                    &json!({"scope":"TRANSIT","rule":request("203.0.113.1")}),
                )
                .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        fixture.assert_no_mutations().await;
    }

    #[tokio::test]
    async fn preview_warns_for_unowned_single_address_and_refuses_unowned_cidr() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);

        let (status, owned) = fixture
            .post("/v1/mitigations/preview", &request("203.0.112.10"))
            .await;
        assert_eq!(status, StatusCode::OK, "{owned}");
        assert_eq!(owned["outcome"], "admissible");
        assert_eq!(owned["candidate"]["customer_id"], "allocation");
        assert!(owned.get("warning").is_none(), "{owned}");

        let (status, unowned) = fixture
            .post("/v1/mitigations/preview", &request("198.51.100.10"))
            .await;
        assert_eq!(status, StatusCode::OK, "{unowned}");
        assert_eq!(unowned["outcome"], "admissible");
        assert_eq!(unowned["candidate"]["customer_id"], serde_json::Value::Null);
        assert_eq!(
            unowned["warning"],
            "Address 198.51.100.10 belongs to no customer in the inventory."
        );

        let (status, cidr) = fixture
            .post("/v1/mitigations/preview", &request("198.51.100.0/24"))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cidr}");
        assert_eq!(cidr["outcome"], "refused");
        assert_eq!(cidr["failed_check"], "ownership");
        assert!(cidr["candidate"].is_null());
        fixture.assert_no_mutations().await;

        let (status, created) = fixture
            .post("/v1/mitigations", &request("198.51.100.10"))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["customer_id"], serde_json::Value::Null);
        let audit = fixture.repo.list_audit(&all()).await.unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.action == "create")
            .expect("creation audit entry");
        assert_eq!(entry.details["customer_id"], serde_json::Value::Null);
        assert_eq!(entry.details["destination_owned"], false);
    }

    #[tokio::test]
    async fn vpn_preview_warns_for_unowned_single_address_and_refuses_unowned_cidr() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let fixture = Fixture::new(vpn_settings(), FlowSpecMatchSupport::ALL);
        for (target, warning, expected_status, check) in [
            ("203.0.112.10", false, StatusCode::OK, None),
            ("198.51.100.10", true, StatusCode::OK, None),
            (
                "198.51.100.0/24",
                false,
                StatusCode::BAD_REQUEST,
                Some("ownership"),
            ),
        ] {
            let body = json!({"scope":"TRANSIT", "rule": request(target)});
            let (status, preview) = fixture.post("/v1/vpn/mitigations/preview", &body).await;
            assert_eq!(status, expected_status, "{target}: {preview}");
            match check {
                Some(check) => {
                    assert_eq!(preview["outcome"], "refused", "{target}: {preview}");
                    assert_eq!(preview["failed_check"], check, "{target}: {preview}");
                }
                None => {
                    assert_eq!(preview["outcome"], "admissible", "{target}: {preview}");
                    assert_eq!(
                        preview.get("warning").is_some(),
                        warning,
                        "{target}: {preview}"
                    );
                    if warning {
                        assert_eq!(
                            preview["warning"],
                            format!("Address {target} belongs to no customer in the inventory.")
                        );
                    }
                }
            }
        }
        fixture.assert_no_mutations().await;
        let (status, created) = fixture
            .post(
                "/v1/vpn/mitigations",
                &json!({"scope":"TRANSIT", "rule": request("198.51.100.10")}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }

    #[tokio::test]
    async fn create_audit_records_destination_ownership_for_destination_rules_only() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;

        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        let (status, created) = fixture
            .post("/v1/mitigations", &request("203.0.112.10"))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let audit = fixture.repo.list_audit(&all()).await.unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.action == "create")
            .expect("owned creation audit entry");
        assert_eq!(entry.details["destination_owned"], true);

        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        let (status, created) = fixture
            .post("/v1/mitigations", &request("2001:db9::10"))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let audit = fixture.repo.list_audit(&all()).await.unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.action == "create")
            .expect("unowned IPv6 creation audit entry");
        assert_eq!(entry.details["customer_id"], serde_json::Value::Null);
        assert_eq!(entry.details["destination_owned"], false);

        let fixture = Fixture::new(vpn_settings(), FlowSpecMatchSupport::ALL);
        let (status, created) = fixture
            .post(
                "/v1/vpn/mitigations",
                &json!({"scope":"TRANSIT", "rule": request("203.0.112.10")}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let audit = fixture.repo.list_audit(&all()).await.unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.action == "create")
            .expect("VPN destination creation audit entry");
        assert_eq!(entry.details["destination_owned"], true);

        let fixture = Fixture::new(vpn_settings(), FlowSpecMatchSupport::ALL);
        let (status, created) = fixture
            .post(
                "/v1/vpn/source-rules",
                &source_only_request("TRANSIT", "198.51.100.0/24"),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let audit = fixture.repo.list_audit(&all()).await.unwrap();
        let entry = audit
            .iter()
            .find(|entry| entry.action == "create")
            .expect("source-only creation audit entry");
        assert!(
            entry.details.get("destination_owned").is_none(),
            "{:?}",
            entry.details
        );
    }

    fn icmp_body(
        victim: &str,
        protocol: &str,
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
    ) -> Value {
        let mut body = json!({
            "victim_ip": victim, "protocol": protocol, "dst_ports": [],
            "action": "discard", "ttl_seconds": 300, "reason": "operator icmp"
        });
        if let Some(value) = icmp_type {
            body["icmp_type"] = json!(value);
        }
        if let Some(value) = icmp_code {
            body["icmp_code"] = json!(value);
        }
        body
    }

    #[tokio::test]
    async fn icmp_type_code_preview_create_and_zero_values() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for (victim, protocol, icmp_type, icmp_code, source) in [
            ("203.0.113.10", "icmp", 0, None, None),
            ("203.0.113.10", "icmp", 8, Some(0), None),
            ("203.0.113.10", "icmp", 8, Some(1), Some("198.51.100.9/24")),
            ("2001:0DB8::10", "icmpv6", 128, Some(0), None),
        ] {
            let mut settings = Fixture::settings();
            settings.guardrails.allow_icmp_type_code_match = true;
            let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
            let mut body = icmp_body(victim, protocol, Some(icmp_type), icmp_code);
            if let Some(source) = source {
                body["src_prefix"] = json!(source);
            }
            let (status, preview) = fixture.post("/v1/mitigations/preview", &body).await;
            assert_eq!(status, StatusCode::OK, "{preview}");
            assert_eq!(preview["outcome"], "admissible");
            assert_eq!(preview["candidate"]["scope"]["icmp_type"], json!(icmp_type));
            match icmp_code {
                Some(code) => {
                    assert_eq!(preview["candidate"]["scope"]["icmp_code"], json!(code))
                }
                None => assert!(preview["candidate"]["scope"].get("icmp_code").is_none()),
            }
            fixture.assert_no_mutations().await;
            let (status, created) = fixture.post("/v1/mitigations", &body).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            assert_eq!(created["icmp_type"], json!(icmp_type));
            assert_eq!(created["icmp_code"], json!(icmp_code));
            let saved = fixture
                .repo
                .active_mitigations_for_pop(&fixture.state.settings.pop)
                .await
                .unwrap()
                .remove(0);
            assert_eq!(saved.match_criteria.icmp_type, Some(icmp_type));
            assert_eq!(saved.match_criteria.icmp_code, icmp_code);
            assert_eq!(
                saved.match_criteria.protocol,
                Some(if protocol == "icmp" { 1 } else { 58 })
            );
        }
    }

    #[tokio::test]
    async fn icmp_type_code_refusals_never_mutate() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let valid = icmp_body("203.0.113.10", "icmp", Some(8), Some(0));
        let fixture = Fixture::new(Fixture::settings(), FlowSpecMatchSupport::ALL);
        for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
            let (status, body) = fixture.post(path, &valid).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert_eq!(body["code"], "icmp_type_code_match_not_allowed");
        }
        fixture.assert_no_mutations().await;
        let rejections = crate::observability::metrics::GUARDRAIL_REJECTIONS
            .with_label_values(&["IcmpTypeCodeMatchNotAllowed"]);
        let before = rejections.get();
        let (status, body) = fixture.post("/v1/mitigations", &valid).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(rejections.get(), before + 1.0);

        let mut settings = Fixture::settings();
        settings.guardrails.allow_icmp_type_code_match = true;
        let cases = [
            (
                icmp_body("203.0.113.10", "icmp", None, Some(0)),
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_match",
                "requires an ICMP type match",
            ),
            (
                json!({"victim_ip":"203.0.113.10","protocol":"udp","dst_ports":[53],
                    "icmp_type":8,"action":"discard","ttl_seconds":300,"reason":"icmp udp"}),
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_match",
                "require protocol 1 (ICMP) on IPv4",
            ),
            (
                icmp_body("2001:db8::10", "icmp", Some(8), None),
                StatusCode::BAD_REQUEST,
                "validation_failed",
                "does not match victim IP address family",
            ),
            (
                icmp_body("203.0.113.10", "icmpv6", Some(8), None),
                StatusCode::BAD_REQUEST,
                "validation_failed",
                "does not match victim IP address family",
            ),
            (
                {
                    let mut body = icmp_body("203.0.113.10", "icmp", Some(8), None);
                    body["src_ports"] = json!([123]);
                    body
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_match",
                "cannot share a rule with source ports",
            ),
            (
                {
                    let mut body = icmp_body("203.0.113.10", "icmp", Some(8), None);
                    body["fragment"] = json!("non_first");
                    body
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_match",
                "cannot share a rule with fragment match",
            ),
            (
                {
                    let mut body = icmp_body("203.0.113.10", "icmp", Some(8), None);
                    body["packet_length"] = json!({"min": 100, "max": 200});
                    body
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_match",
                "cannot share a rule with packet length",
            ),
            (
                {
                    let mut body = icmp_body("203.0.113.10", "icmp", Some(8), None);
                    body["tcp_flags"] = json!({"set": ["syn"]});
                    body
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_match",
                "TCP flags match requires protocol 6",
            ),
            (
                {
                    let mut body = icmp_body("203.0.113.10", "icmp", Some(8), None);
                    body["dst_ports"] = json!([80]);
                    body
                },
                StatusCode::BAD_REQUEST,
                "validation_failed",
                "cannot be combined with dst_ports",
            ),
        ];
        for (body, expected_status, expected_code, expected_error) in cases {
            let fixture = Fixture::new(settings.clone(), FlowSpecMatchSupport::ALL);
            for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
                let (status, response) = fixture.post(path, &body).await;
                assert_eq!(status, expected_status, "{path} {body}: {response}");
                if path.ends_with("/preview") {
                    assert_eq!(response["code"], expected_code, "{response}");
                    assert!(
                        response["reason"]
                            .as_str()
                            .is_some_and(|reason| reason.contains(expected_error)),
                        "{response}"
                    );
                } else {
                    assert_eq!(response["code"], expected_code, "{response}");
                    assert!(
                        response["error"]
                            .as_str()
                            .is_some_and(|error| error.contains(expected_error)),
                        "{response}"
                    );
                }
                fixture.assert_no_mutations().await;
            }
        }
        for body in [
            {
                let mut body = icmp_body("203.0.113.10", "icmp", Some(8), None);
                body["icmp_type"] = json!(256);
                body
            },
            {
                let mut body = icmp_body("203.0.113.10", "icmp", Some(8), None);
                body["icmp_type"] = json!("8");
                body
            },
            {
                let mut body = icmp_body("203.0.113.10", "icmp", Some(8), Some(0));
                body["icmp_code"] = json!(-1);
                body
            },
        ] {
            let fixture = Fixture::new(settings.clone(), FlowSpecMatchSupport::ALL);
            for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
                let (status, response) = fixture.post(path, &body).await;
                assert_eq!(
                    status,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "{path} {response}"
                );
                fixture.assert_no_mutations().await;
            }
        }
    }

    #[tokio::test]
    async fn icmp_capability_refusal_precedes_persistence_and_rpc() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings = Fixture::settings();
        settings.guardrails.allow_icmp_type_code_match = true;
        for (support, icmp_code, component) in [
            (
                FlowSpecMatchSupport {
                    icmp_type: false,
                    ..FlowSpecMatchSupport::ALL
                },
                None,
                "ICMP type",
            ),
            (
                FlowSpecMatchSupport {
                    icmp_code: false,
                    ..FlowSpecMatchSupport::ALL
                },
                Some(0),
                "ICMP code",
            ),
        ] {
            let fixture = Fixture::new(settings.clone(), support);
            let body = icmp_body("203.0.113.10", "icmp", Some(8), icmp_code);
            for path in ["/v1/mitigations/preview", "/v1/mitigations"] {
                let (status, response) = fixture.post(path, &body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {response}");
                let text = response["error"]
                    .as_str()
                    .or_else(|| response["reason"].as_str())
                    .unwrap();
                assert!(
                    text.contains(&format!(
                        "the selected speaker cannot encode the {component} match"
                    )),
                    "{response}"
                );
                fixture.assert_no_mutations().await;
            }
        }
    }

    #[tokio::test]
    async fn icmp_type_code_vpn_mark_and_source_only_paths() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let mut settings = vpn_settings();
        settings.guardrails.allow_icmp_type_code_match = true;
        let fixture = Fixture::new(settings.clone(), FlowSpecMatchSupport::ALL);
        let mark = json!({"scope":"TRANSIT","rule":{
            "victim_ip":"203.0.113.10","protocol":"icmp","dst_ports":[],
            "icmp_type":8,"icmp_code":0,"action":"mark","dscp":46,
            "ttl_seconds":60,"reason":"mark icmp echo"}});
        let (status, preview) = fixture.post("/v1/vpn/mitigations/preview", &mark).await;
        assert_eq!(status, StatusCode::OK, "{preview}");
        assert_eq!(preview["candidate"]["scope"]["icmp_type"], 8);
        assert_eq!(preview["candidate"]["scope"]["icmp_code"], 0);
        fixture.assert_no_mutations().await;
        let (status, created) = fixture.post("/v1/vpn/mitigations", &mark).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["action_type"], "mark");
        assert_eq!(created["dscp"], 46);
        assert_eq!(created["icmp_type"], 8);
        assert_eq!(created["icmp_code"], 0);

        let fixture = Fixture::new(settings, FlowSpecMatchSupport::ALL);
        let source = json!({
            "scope":"TRANSIT6","src_prefix":"2001:db9::7/64","protocol":"icmpv6",
            "icmp_type":128,"icmp_code":0,"action":"discard","ttl_seconds":60,
            "reason":"block icmpv6 source","confirm_destination_any":true});
        let (status, preview) = fixture.post("/v1/vpn/source-rules/preview", &source).await;
        assert_eq!(status, StatusCode::OK, "{preview}");
        assert_eq!(preview["candidate"]["destination"], "any");
        assert_eq!(preview["candidate"]["scope"]["icmp_type"], 128);
        assert_eq!(preview["candidate"]["scope"]["icmp_code"], 0);
        fixture.assert_no_mutations().await;
        let (status, created) = fixture.post("/v1/vpn/source-rules", &source).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["protocol"], 58);
        assert_eq!(created["icmp_type"], 128);
        assert_eq!(created["icmp_code"], 0);

        let mut invalid = source;
        invalid.as_object_mut().unwrap().remove("icmp_type");
        let (status, response) = fixture.post("/v1/vpn/source-rules/preview", &invalid).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{response}");
        assert_eq!(response["code"], "invalid_match");
        assert_eq!(
            fixture
                .repo
                .active_mitigations_for_pop(&fixture.state.settings.pop)
                .await
                .unwrap()
                .len(),
            1
        );
    }
}
