mod lifetime;
mod upstreams;
pub use upstreams::{__path_change_upstreams, ChangeUpstreamsRequest, change_upstreams};
mod withdrawal;
use withdrawal::withdraw_one;
pub(super) use withdrawal::withdrawal_errors;
pub use withdrawal::{
    BulkWithdrawResponse, BulkWithdrawResult, DiversionWithdrawalError, PendingWithdrawalAnswer,
    WithdrawalError, WithdrawalJson,
};
#[cfg(all(test, feature = "test-utils"))]
mod withdraw_budget_tests;
pub use lifetime::{
    __path_extend_mitigation, ExtendMitigationRequest, ExtendMitigationResponse, extend_mitigation,
};

mod accounts;
pub use accounts::{
    __path_change_password, __path_create_operator, __path_delete_operator, __path_get_me,
    __path_get_notification_preferences, __path_list_operators, __path_login, __path_logout,
    __path_update_notification_preferences, ChangePasswordRequest, CreateOperatorRequest,
    LoginRequest, LoginResponse, OperatorInfo, OperatorListResponse, change_password,
    create_operator, delete_operator, get_me, get_notification_preferences, list_operators, login,
    logout, update_notification_preferences,
};

mod configuration;
pub use configuration::{
    __path_get_alerting_config, __path_get_config_inventory, __path_get_config_playbooks,
    __path_get_config_settings, __path_get_correlation_config, __path_reload_config,
    __path_test_alerting, __path_update_alerting_config, __path_update_correlation_config,
    __path_update_playbooks, AlertingUpdate, ConfigAlertingResponse, ConfigCorrelationResponse,
    ConfigInventoryResponse, ConfigPlaybooksResponse, ConfigSettingsResponse, ReloadRequest,
    ReloadResponse, UpdateAlertingRequest, UpdateCorrelationRequest, UpdatePlaybooksRequest,
    get_alerting_config, get_config_inventory, get_config_playbooks, get_config_settings,
    get_correlation_config, reload_config, test_alerting, update_alerting_config,
    update_correlation_config, update_playbooks,
};
pub(crate) use configuration::{AlertingTestResponse, AlertingTestResult, AlertingTestStatus};

mod observations;
pub use observations::{
    __path_generate_incident_report, __path_get_ip_history, __path_get_stats,
    __path_get_timeseries, __path_list_audit, __path_list_pops, AuditListResponse,
    IncidentReportQuery, IpHistoryResponse, TimeseriesQuery, TimeseriesResponse,
    generate_incident_report, get_ip_history, get_stats, get_timeseries, list_audit, list_pops,
    metrics,
};

mod safelist;
pub use safelist::{
    __path_add_safelist, __path_list_safelist, __path_remove_safelist, AddSafelistRequest,
    AddSafelistResponse, add_safelist, list_safelist, remove_safelist,
};

mod automation;
pub use automation::{
    __path_get_automation, __path_pause_automation, __path_resume_automation,
    __path_review_automation, AutomationChangeResponse, AutomationReview, AutomationState,
    AutomationStatus, LocalDrain, PauseAutomationRequest, ResumeAutomationRequest,
    ReviewMitigation, UnprotectedAttack, get_automation, pause_automation, resume_automation,
    review_automation,
};

mod signals;
pub use signals::{
    __path_get_corroborator_activity, __path_get_signal_group, __path_ingest_alertmanager,
    __path_ingest_corroborator, __path_ingest_fastnetmon, __path_ingest_webhook,
    __path_list_cached_corroborators_handler, __path_list_signal_groups, AlertmanagerAlert,
    AlertmanagerAlertResult, AlertmanagerWebhookPayload, AlertmanagerWebhookResponse,
    CachedCorroboratorBySource, CachedCorroboratorsQuery, CachedCorroboratorsResponse,
    CorroboratorActivityEntry, CorroboratorActivityQuery, CorroboratorActivityResponse,
    CorroboratorInput, CorroboratorResponse, FastNetMonAttackDetails, FastNetMonPayload,
    ListSignalGroupsQuery, SignalGroupDetailResponse, SignalGroupsListResponse, WebhookEventResult,
    WebhookResponse, get_corroborator_activity, get_signal_group, ingest_alertmanager,
    ingest_corroborator, ingest_fastnetmon, ingest_webhook, list_cached_corroborators_handler,
    list_signal_groups,
};

mod doctor;
pub(crate) mod event_preview;
mod observe;
pub(crate) use doctor::{__path_doctor, doctor, doctor_deadline};
pub(crate) use observe::Observer;
#[cfg(all(test, feature = "test-utils"))]
pub(crate) use observe::drain as drain_observations;
pub use observe::{
    __path_list_observed_rules, __path_observed_totals, list_observed_rules, observed_totals,
    run_observer,
};
use observe::{Evidence, Extension, ObservedBan, Observing};

mod outgoing;
pub use outgoing::{__path_outgoing_report, outgoing_report};

mod rates;
pub(crate) use rates::{__path_attack_rates, ChartWindow, RateCache, attack_rates};

mod health;
pub(crate) mod heartbeat;
pub use health::{
    __path_health, __path_health_detail, __path_health_peers, __path_ready, ComponentHealth,
    DaemonHealthObservation, DaemonHealthStatus, HealthResponse, OperationsHealth,
    OperationsReason, OperationsStatus, PeerSessionEntry, PeerSessionsResponse, PeerSessionsStatus,
    PublicHealthResponse, ReadinessResponse, ReadinessStatus, RouterSessionsStatus, SchemaHealth,
    SpeakerHealth, WithdrawalBacklogHealth, health, health_detail, health_peers, ready,
};

mod manual_flowspec;
mod vpn_flowspec;
pub use manual_flowspec::{
    __path_preview_manual_flowspec, FlowSpecAdmissionCandidate, FlowSpecAdmissionCheck,
    FlowSpecAdmissionOutcome, FlowSpecAdmissionPreview, FlowSpecDestinationKind,
    FlowSpecSpeakerState, preview_manual_flowspec,
};
pub use vpn_flowspec::*;

mod sso_accounts;
pub use sso_accounts::SsoAccountListResponse;
pub(crate) use sso_accounts::{
    __path_delete_sso_account, __path_list_sso_accounts, delete_sso_account, list_sso_accounts,
};

mod tokens;
pub use tokens::{
    __path_create_token, __path_list_tokens, __path_revoke_token, __path_rotate_token,
    CreatedToken, TokenListResponse, create_token, list_tokens, revoke_token, rotate_token,
};

mod speaker;
pub use speaker::{
    __path_list_speaker_routes, FlowSpecObservationScope, SpeakerRoutesResponse,
    list_speaker_routes,
};

use crate::api::error::{Json, Path, Query};
use axum::{extract::State, http::StatusCode, response::IntoResponse};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::AppState;
use crate::config::EventScope;
use crate::db::{ListCursor, ListParams, MitigationListParams, MitigationSort};
use crate::domain::{
    ActionParams, ActionType, AdmissionCorrelation, AttackCoverage, AttackEvent, AttackEventInput,
    AttackView, Checks, DecisionVersion, EventOutcome, EventOutcomeRecord, FlowSpecAction,
    FragmentMatch, MatchCriteria, Mitigation, MitigationIntent, MitigationRoute, MitigationStatus,
    PacketLengthRange, PolicyDecisionRecord, PolicySelection, PortCoverage, SessionRead,
    StoredPolicyDecision, TcpFlagsMatch, UpstreamState, find_mitigation_owner, mitigation_rule,
};
use crate::error::{
    ApiErrorCode, ConflictCause, ForbiddenCause, GuardrailError, PrefixdError, UnauthorizedCause,
};
use crate::fence::Turn;
use crate::guardrails::Guardrails;
use crate::observability::CreationActor;
use crate::policy::PolicyEngine;

use super::auth::{AuthPrincipal, require_auth, require_role};

fn encode_list_cursor(timestamp: Timestamp, id: Uuid, prefix: &str) -> String {
    let position = format!("{}\n{}", crate::time::rfc3339(timestamp), id);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(position.as_bytes()))
}

fn decode_list_cursor(value: &str, prefix: &str) -> Option<ListCursor> {
    if value.len() > 128 || !value.is_ascii() {
        return None;
    }
    let encoded = value.strip_prefix(prefix)?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let decoded = std::str::from_utf8(&bytes).ok()?;
    let (timestamp, id) = decoded.split_once('\n')?;
    Some(ListCursor {
        timestamp: crate::time::parse_rfc3339(timestamp)?,
        id: id.parse().ok()?,
    })
}

/// A cursor continues only the order it came from.
fn mitigation_cursor_prefix(sort: MitigationSort) -> &'static str {
    match sort {
        MitigationSort::CreatedAt => "m1.",
        MitigationSort::ExpiresAt => "mx1.",
    }
}

// Response types

/// Outcome of this creation request, not persisted speaker or router status.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnnouncementOutcome {
    /// Desired intent committed, but this request did not receive a successful speaker reply.
    Unconfirmed,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct EventResponse {
    /// Present only when this creation request committed intent without a successful speaker reply.
    /// Omission is not evidence of enforcement; this outcome is not persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcement_outcome: Option<AnnouncementOutcome>,
    /// Unique identifier for this event
    pub event_id: Uuid,
    /// External event ID from the detector
    pub external_event_id: Option<String>,
    /// Processing status, including `attack_already_ended` for a late ban.
    pub status: String,
    /// Why an attack already ended, unmet thresholds for `awaiting_corroboration`, `already covered` for
    /// `covered`, or for an `extended` ban that only renewed another playbook's rule while its own playbook waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The first mitigation this request created, extended or withdrew, or that covers it, if any.
    pub mitigation_id: Option<Uuid>,
    /// Every mitigation this request created, extended or withdrew, or that covers it, in admission
    /// order; the first equals `mitigation_id` (ADR 028).
    pub mitigation_ids: Vec<Uuid>,
    /// Mitigations an unban left as they were: another open attack still needs
    /// them, or the report that changed them last has no stored end. Omitted when
    /// there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept_mitigation_ids: Vec<Uuid>,
    /// Outcome of each rule policy produced for a ban, in admission order.
    /// Omitted when no rule was evaluated.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<EventRuleOutcome>,
    /// Partial destination coverage, ports omitted by policy, an unconfirmed
    /// admission, or rules a pause that began during the event refused. Resend
    /// advice applies only to unconfirmed rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl EventResponse {
    fn new(
        event_id: Uuid,
        external_event_id: Option<String>,
        status: &str,
        mitigation_id: Option<Uuid>,
    ) -> Self {
        Self {
            announcement_outcome: None,
            event_id,
            external_event_id,
            status: status.to_string(),
            reason: None,
            mitigation_id,
            mitigation_ids: mitigation_id.into_iter().collect(),
            kept_mitigation_ids: Vec::new(),
            rules: Vec::new(),
            warning: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleOutcome {
    Created,
    Extended,
    /// A live blackhole with transit providers covers the address already. The
    /// ban changed nothing about it, also not its end.
    Covered,
    Rejected,
}

/// What one rule of an event's response became. Rules are admitted one by one.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct EventRuleOutcome {
    pub outcome: RuleOutcome,
    /// Stable identity and canonical scope, including for refused rules.
    pub scope_hash: String,
    pub scope: MatchCriteria,
    pub action_type: ActionType,
    /// Actual police rate, including the original rate of an extended rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
    /// The exhausted quota, when this rule was refused by an active quota.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_type: Option<String>,
    /// The created, extended or covering mitigation; absent when rejected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitigation_id: Option<Uuid>,
    /// Stable refusal cause, only for rejected rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ApiErrorCode>,
    /// Reason for refusal, `already covered`, or a change of playbook on extension.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Present only when this rule's intent was committed without a successful speaker reply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcement_outcome: Option<AnnouncementOutcome>,
}

/// Correlation context attached to a mitigation that was created via the
/// correlation engine's corroboration logic.
///
/// The list endpoint provides a lightweight summary with only the core fields
/// (signal_group_id, derived_confidence, source_count, corroboration_met).
/// For a recorded admission decision, the detail endpoint adds the recorded
/// contributing_sources and explanation. For a legacy row without one, it adds
/// the group's current contributing_sources and omits explanation.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct CorrelationContext {
    /// Signal group ID that triggered this mitigation
    pub signal_group_id: Uuid,
    /// Derived confidence (weighted average of contributing events)
    pub derived_confidence: f32,
    /// Number of distinct detection sources
    pub source_count: i32,
    /// Whether corroboration threshold was met
    pub corroboration_met: bool,
    /// List of contributing detection sources (populated on detail endpoint only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contributing_sources: Option<Vec<String>>,
    /// Human-readable explanation recorded at admission (detail endpoint only;
    /// omitted for legacy rows without a recorded decision)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
}

impl CorrelationContext {
    fn at_admission(snapshot: &AdmissionCorrelation, detail: bool) -> Option<Self> {
        let AdmissionCorrelation::Recorded {
            signal_group_id,
            derived_confidence,
            source_count,
            contributing_sources,
            explanation,
            ..
        } = snapshot
        else {
            return None;
        };
        Some(Self {
            signal_group_id: *signal_group_id,
            derived_confidence: *derived_confidence,
            source_count: *source_count,
            corroboration_met: true,
            contributing_sources: detail.then(|| contributing_sources.clone()),
            explanation: detail.then(|| explanation.clone()),
        })
    }
}

/// The original detector decision, even after an extension or withdrawal.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PolicyDecisionResponse {
    Recorded(Box<RecordedPolicyDecision>),
    /// Stored by a newer controller or damaged. Lifecycle never depends on it.
    Unreadable,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct RecordedPolicyDecision {
    pub version: DecisionVersion,
    pub selection: PolicySelection,
    /// Compact explanation based only on the captured selection.
    pub reason: String,
    /// Detail only. Disabled is distinct from an unavailable decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation: Option<AdmissionCorrelation>,
}

impl PolicyDecisionResponse {
    fn summary(stored: &StoredPolicyDecision) -> Self {
        let Some(record) = stored.record() else {
            return Self::Unreadable;
        };
        let selection = &record.selection;
        let reason = match selection.fallback_reason {
            Some(why) => format!(
                "{} fell back to {}: {why}",
                selection.original_vector, selection.effective_vector
            ),
            None => format!(
                "{} matched playbook {}",
                selection.effective_vector, selection.playbook
            ),
        };
        Self::Recorded(Box::new(RecordedPolicyDecision {
            version: record.version,
            selection: selection.clone(),
            reason,
            correlation: None,
        }))
    }
}

/// A durable withdrawal request that has not completed yet. The request is
/// saved before the first speaker attempt; dry run, standby and rows of another
/// POP are not retried by this controller. Failed-attempt text is not persisted
/// in the ledger, so no `last_error` field is returned; its absence is not
/// proof that every attempt succeeded. The requester and reason need Operator.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct WithdrawalPendingResponse {
    /// When the operator, detector or scheduler first requested the deletion.
    pub requested_at: String,
    /// Immutable operation ID; the same ID survives every retry and restart.
    pub operation_id: Uuid,
    /// Who requested it (operator ID, detector source or `scheduler`); absent
    /// below the operator role.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// The reason recorded with the request; absent below the operator role.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl WithdrawalPendingResponse {
    fn for_principal(pending: &crate::db::PendingWithdrawal, include_details: bool) -> Self {
        Self {
            requested_at: crate::time::rfc3339(pending.requested_at),
            operation_id: pending.operation_id,
            actor: include_details.then(|| pending.actor.clone()),
            reason: include_details.then(|| pending.reason.clone()),
        }
    }
}

/// One shared list/detail shape for a checked pending-withdrawal ledger.
fn withdrawal_pending_field(
    pending: Option<&crate::db::PendingWithdrawal>,
    include_details: bool,
) -> Option<Option<WithdrawalPendingResponse>> {
    Some(pending.map(|pending| WithdrawalPendingResponse::for_principal(pending, include_details)))
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct MitigationResponse {
    /// Present only when this creation request committed intent without a successful speaker reply.
    /// Omission is not evidence of enforcement; this outcome is not persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcement_outcome: Option<AnnouncementOutcome>,
    /// Absent when the response did not read the withdrawal ledger (unknown),
    /// `null` when the ledger was read and nothing is pending for this row, or
    /// the durable withdrawal that is still pending completion. A failed ledger
    /// read is an error, never `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<WithdrawalPendingResponse>)]
    pub withdrawal_pending: Option<Option<WithdrawalPendingResponse>>,
    /// Unique mitigation identifier
    pub mitigation_id: Uuid,
    /// Current status: active, expired or withdrawn for rows this version
    /// creates. Stored legacy rows may still return pending, escalated or
    /// rejected; live intent is active and escalated.
    #[schema(value_type = crate::domain::MitigationStatus)]
    pub status: String,
    /// Customer ID from inventory
    pub customer_id: Option<String>,
    /// Service ID from inventory
    pub service_id: Option<String>,
    /// POP where mitigation is active
    pub pop: String,
    /// Victim IP address being protected
    pub victim_ip: String,
    /// Attack vector type
    pub vector: String,
    /// Action type (discard, police, mark for VPN destination rules, blackhole)
    #[schema(value_type = ActionType)]
    pub action_type: String,
    /// Rate limit in bps (for police action)
    pub rate_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    /// Resolved VPN scope snapshot; absent for global rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_scope: Option<crate::domain::VpnScopeSnapshot>,
    /// Destination prefix (CIDR), empty for a source-only VPN rule.
    pub dst_prefix: String,
    /// Source network (same-family CIDR), or null when not matched
    pub src_prefix: Option<String>,
    /// IP protocol number (6=TCP, 17=UDP, 1=ICMP)
    pub protocol: Option<u8>,
    /// Destination ports
    pub dst_ports: Vec<u16>,
    /// UDP source ports (ADR 028), sorted and deduplicated; empty when not matched
    #[schema(example = json!([123, 389]))]
    pub src_ports: Vec<u16>,
    /// `non_first` when the rule matches non-first IP fragments; otherwise null
    pub fragment: Option<FragmentMatch>,
    /// Inclusive total IP packet length range; otherwise null
    pub packet_length: Option<PacketLengthRange>,
    /// TCP flags (RFC 8955 type 9); otherwise null
    #[schema(example = json!({"set": ["syn"], "not_set": ["ack"]}))]
    pub tcp_flags: Option<TcpFlagsMatch>,
    /// When the mitigation was created
    pub created_at: String,
    /// When the mitigation was last updated
    pub updated_at: String,
    /// When the mitigation expires
    pub expires_at: String,
    /// When the mitigation was withdrawn (if applicable)
    pub withdrawn_at: Option<String>,
    /// ID of the event that triggered this mitigation
    pub triggering_event_id: Uuid,
    /// Most recent event associated with this mitigation
    pub last_event_id: Uuid,
    /// Scope hash for deduplication
    pub scope_hash: String,
    /// Current lifecycle reason. Below Operator, empty for operator or unverified withdrawals.
    pub reason: String,
    /// Omitted for manual and pre-migration mitigations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<Box<PolicyDecisionResponse>>,
    /// When the mitigation was acknowledged by an operator
    pub acknowledged_at: Option<String>,
    /// Operator who acknowledged the mitigation
    pub acknowledged_by: Option<String>,
    /// Operation mode that admitted this mitigation: `dry-run` or `enforced`.
    /// `null` when the row predates origin tracking; never infer enforcement from it.
    #[schema(value_type = Option<crate::config::OperationMode>, example = "dry-run")]
    pub origin_mode: Option<String>,
    /// Deadline before which a detector unban is deferred (ADR 036): the hold
    /// from the latest ban, or `expires_at` when that is earlier. It can rise
    /// with `expires_at`. `null` when the hold is off for that ban.
    pub unban_hold_until: Option<String>,
    /// The unban deferred while the hold is open; `null` on a terminal row.
    pub deferred_by: Option<DeferredUnbanResponse>,
    /// Correlation context (present when mitigation was created via
    /// corroboration from the signal correlation engine)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation: Option<CorrelationContext>,
    /// The route a blackhole was admitted with; absent for FlowSpec. A blackhole
    /// drops all traffic to the victim. This is the saved intent, not router state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blackhole: Option<BlackholeRouteResponse>,
    /// Transit providers of a blackhole; absent for a local one. The creation
    /// answer and the detail endpoint also list configured providers that were
    /// not selected. A selection is saved intent, not proof of delivery.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<UpstreamResponse>,
    /// Detail endpoint only, on active mitigations excluding those recorded as dry-run.
    /// Per-peer export dispositions from the last reconciliation pass. `committed` means the
    /// route is in that peer's Adj-RIB-Out, not that a router installed or
    /// enforces it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_evidence: Option<crate::domain::BlackholeExportEvidence>,
    /// Detail endpoint only, on the same mitigations. What the latest router reports
    /// say, one entry per peer that the rule is exported to. A matching entry on a
    /// router does not prove that it drops traffic. Empty while a withdrawal is pending,
    /// in dry run, on a standby and without a current export read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_evidence: Option<Vec<crate::domain::router_report::RouterEvidence>>,
}

/// The detector unban held inside the ban's hold (ADR 036). The operation ID
/// is fixed from the moment the withdrawal was decided.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct DeferredUnbanResponse {
    pub operation_id: Uuid,
    pub event_id: Uuid,
    pub source: String,
    pub deferred_at: String,
}

/// One transit provider of a blackhole (ADR 029).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct UpstreamResponse {
    #[schema(example = "transit-a")]
    pub name: String,
    pub selected: bool,
    /// How far the route got by the last reconciliation pass. Only on a live
    /// enforced rule, in its detail, its create answer and its created message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<UpstreamState>,
    /// Text that belongs to `state`, or what to check after the rule ended.
    /// Absent, like `state`, in the list and the IP history.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "Drop not confirmed.")]
    pub warning: Option<String>,
}

fn blackhole_scope_warning(settings: &crate::config::Settings) -> Option<&'static str> {
    (!settings.bgp.default_scope.is_global()).then_some(
        "This blackhole goes into the global routing table and may not stop traffic in a VRF unless the router imports the route into that VRF.",
    )
}

/// Next hop and communities frozen into a blackhole at admission (ADR 027).
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct BlackholeRouteResponse {
    /// Manual creation only, when automatic FlowSpec uses a VPN scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<&'static str>,
    /// Discard next hop, in the victim's address family.
    #[schema(example = "192.0.2.66")]
    pub next_hop: String,
    /// Standard communities as `ASN:value`, always including BLACKHOLE `65535:666`.
    #[schema(example = json!(["65535:666"]))]
    pub communities: Vec<String>,
    /// Large communities as `global:local1:local2`.
    pub large_communities: Vec<String>,
}

impl BlackholeRouteResponse {
    fn new(
        rule: &crate::domain::BlackholeRule,
        upstreams: Option<&crate::domain::UpstreamIntent>,
    ) -> Self {
        Self {
            warning: None,
            next_hop: rule.next_hop.to_string(),
            communities: rule
                .communities
                .iter()
                .map(|community| format!("{}:{}", community >> 16, community & 0xFFFF))
                .collect(),
            large_communities: crate::domain::public_large_communities(
                &rule.large_communities,
                upstreams,
            ),
        }
    }
}

impl MitigationResponse {
    /// What is known about each selected provider, and for a live blackhole of this
    /// POP also the configured providers that it left out: this controller does not
    /// know those of another POP, or of the past. Reads the last pass, never the speaker.
    async fn show_upstreams(&mut self, row: &Mitigation, state: &AppState) {
        let Some(stored) = &row.upstreams else {
            return;
        };
        if !row.is_active() {
            for line in &mut self.upstreams {
                line.warning = crate::domain::withdrawn_warning(stored, &line.name);
            }
            return;
        }
        if row.pop != state.settings.pop {
            return;
        }
        let config = &state.settings.blackhole;
        for upstream in &config.upstreams {
            if !self.upstreams.iter().any(|line| line.name == upstream.name) {
                self.upstreams.push(UpstreamResponse {
                    name: upstream.name.clone(),
                    selected: false,
                    state: None,
                    warning: None,
                });
            }
        }
        self.upstreams.sort_by(|a, b| a.name.cmp(&b.name));
        if row.is_dry_run_origin() {
            return;
        }
        // Wait first: what the fence says must not be old in the answer.
        let owned = (state.inventory.read().await)
            .lookup_ip(&row.victim_ip)
            .is_some();
        let (active, evidence) = state.fence.with_observation_epoch(|epoch| {
            let evidence = state.export_evidence.get(row.mitigation_id, epoch);
            (epoch.is_some(), evidence)
        });
        let checks = match (active, state.is_dry_run()) {
            (false, _) => Checks::Standby,
            (true, true) => Checks::DryRun,
            (true, false) => Checks::Every(state.settings.timers.reconciliation_interval_seconds),
        };
        let victim = row.victim_ip.parse::<std::net::IpAddr>().ok();
        for line in &mut self.upstreams {
            let selected = (stored.providers.iter()).find(|provider| provider.name == line.name);
            let Some(provider) = selected else {
                line.state = Some(UpstreamState::NotSelected);
                line.warning = Some("The attack can still fill this link.".into());
                continue;
            };
            let (known, text) =
                crate::domain::upstream_line(provider, row, config, evidence.as_ref(), checks);
            let accepted = (config.upstreams.iter())
                .find(|upstream| upstream.name == line.name)
                .is_none_or(|upstream| {
                    victim.is_some_and(|victim| {
                        upstream.prefixes.iter().any(|net| net.contains(&victim))
                    })
                });
            let lost = [
                (!owned).then_some("The address is no longer in the inventory."),
                (!accepted).then_some("The address is no longer in the prefixes of this provider."),
            ];
            let mut texts: Vec<_> = text.into_iter().collect();
            texts.extend(lost.into_iter().flatten().map(String::from));
            if !owned || !accepted {
                texts.push("The blackhole stays until its end; withdraw it if it is wrong.".into());
            }
            line.state = Some(known);
            line.warning = (!texts.is_empty()).then(|| texts.join(" "));
        }
    }
}

/// Shared frames have no principal. Only a role check or positive evidence
/// from the ledger can release a withdrawn row's replacement reason.
#[derive(Default)]
struct WithdrawalVisibility {
    operator: bool,
    automatic: Vec<Uuid>,
}

impl WithdrawalVisibility {
    async fn load<'a>(
        state: &AppState,
        principal: &AuthPrincipal,
        rows: impl Iterator<Item = &'a Mitigation>,
    ) -> Self {
        let operator = principal.has_role(crate::domain::OperatorRole::Operator);
        let mut automatic = Vec::new();
        if !operator {
            let ids: Vec<_> = rows
                .filter(|m| m.status == MitigationStatus::Withdrawn)
                .map(|m| m.mitigation_id)
                .collect();
            if !ids.is_empty() {
                match state.repo.automatic_withdrawals(&ids).await {
                    Ok(mut found) => {
                        found.sort_unstable();
                        automatic = found;
                    }
                    Err(error) => log_server_error(
                        &error,
                        "withdrawal origin unavailable; hiding withdrawn reasons",
                    ),
                }
            }
        }
        Self {
            operator,
            automatic,
        }
    }

    fn reason<'a>(&self, m: &'a Mitigation) -> Option<&'a str> {
        (self.operator
            || m.status != MitigationStatus::Withdrawn
            || self.automatic.binary_search(&m.mitigation_id).is_ok())
        .then_some(&m.reason)
    }
}

impl From<&Mitigation> for MitigationResponse {
    fn from(m: &Mitigation) -> Self {
        Self::visible(m, &WithdrawalVisibility::default())
    }
}

impl MitigationResponse {
    fn for_operator(m: &Mitigation) -> Self {
        Self::visible(
            m,
            &WithdrawalVisibility {
                operator: true,
                automatic: Vec::new(),
            },
        )
    }

    fn visible(m: &Mitigation, visibility: &WithdrawalVisibility) -> Self {
        Self {
            announcement_outcome: None,
            withdrawal_pending: None,
            mitigation_id: m.mitigation_id,
            status: m.status.to_string(),
            customer_id: m.customer_id.clone(),
            service_id: m.service_id.clone(),
            pop: m.pop.clone(),
            victim_ip: m.victim_ip.clone(),
            vector: m.vector.to_string(),
            action_type: m.action_type.to_string(),
            rate_bps: m.action_params.rate_bps,
            dscp: m.action_params.dscp,
            vpn_scope: m.match_criteria.scope.clone(),
            dst_prefix: m.match_criteria.dst_prefix.clone(),
            src_prefix: m.match_criteria.src_prefix.clone(),
            protocol: m.match_criteria.protocol,
            dst_ports: m.match_criteria.dst_ports.clone(),
            src_ports: crate::domain::canonical_ports(&m.match_criteria.src_ports),
            fragment: m.match_criteria.fragment,
            packet_length: m.match_criteria.packet_length,
            tcp_flags: m.match_criteria.tcp_flags.clone(),
            created_at: crate::time::rfc3339(m.created_at),
            updated_at: crate::time::rfc3339(m.updated_at),
            expires_at: crate::time::rfc3339(m.expires_at),
            withdrawn_at: m.withdrawn_at.map(crate::time::rfc3339),
            triggering_event_id: m.triggering_event_id,
            last_event_id: m.last_event_id,
            scope_hash: m.scope_hash.clone(),
            reason: visibility.reason(m).unwrap_or_default().to_owned(),
            policy_decision: m
                .policy_decision
                .as_ref()
                .map(PolicyDecisionResponse::summary)
                .map(Box::new),
            acknowledged_at: m.acknowledged_at.map(crate::time::rfc3339),
            acknowledged_by: m.acknowledged_by.clone(),
            origin_mode: m.origin_mode.map(|mode| mode.as_str().to_owned()),
            unban_hold_until: m.effective_unban_hold_until().map(crate::time::rfc3339),
            deferred_by: m
                .is_active()
                .then_some(m.deferred_by.as_ref())
                .flatten()
                .map(|d| DeferredUnbanResponse {
                    operation_id: d.operation_id,
                    event_id: d.event_id,
                    source: d.source.clone(),
                    deferred_at: crate::time::rfc3339(d.deferred_at),
                }),
            correlation: m
                .policy_record()
                .and_then(|d| CorrelationContext::at_admission(&d.correlation, false)),
            blackhole: m
                .action_params
                .blackhole
                .as_ref()
                .map(|rule| BlackholeRouteResponse::new(rule, m.upstreams.as_ref())),
            upstreams: (m.upstreams.iter())
                .flat_map(|stored| &stored.providers)
                .map(|provider| UpstreamResponse {
                    name: provider.name.clone(),
                    selected: true,
                    state: None,
                    warning: None,
                })
                .collect(),
            export_evidence: None,
            router_evidence: None,
        }
    }
}

/// Maximum page size for list endpoints
const MAX_PAGE_LIMIT: u32 = 1000;

#[derive(Serialize, ToSchema)]
pub struct MitigationsListResponse {
    /// List of mitigations in this page
    mitigations: Vec<MitigationResponse>,
    /// Number of mitigations returned in this page
    count: usize,
    /// Cursor for the next page (null if no more pages)
    next_cursor: Option<String>,
    /// Whether there are more pages
    has_more: bool,
}

/// An event and the attack it opened (ADR 045).
#[derive(Serialize, ToSchema)]
pub struct ListedEvent {
    #[serde(flatten)]
    event: AttackEvent,
    /// The POP whose controller received the event. Null for events stored
    /// before prefixd recorded it.
    #[schema(required = true)]
    pop: Option<String>,
    /// Null for an event that opened no attack at this controller's POP, and
    /// for a ban that is still being answered.
    #[schema(required = true)]
    attack: Option<AttackView<crate::domain::AttackRule>>,
}

#[derive(Serialize, ToSchema)]
pub struct DetailedEvent {
    #[serde(flatten)]
    event: AttackEvent,
    /// The POP whose controller received the event. Null for events stored
    /// before prefixd recorded it.
    #[schema(required = true)]
    pop: Option<String>,
    #[schema(required = true)]
    attack: Option<AttackView<DetailedRule>>,
}

#[derive(Serialize, ToSchema)]
pub struct DetailedRule {
    #[serde(flatten)]
    rule: crate::domain::AttackRule,
    automatic_stop_at: jiff::Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    renewal_blocked_reason: Option<crate::domain::RenewalBlockedReason>,
}

#[derive(Serialize, ToSchema)]
pub struct EventsListResponse {
    /// List of events in this page
    events: Vec<ListedEvent>,
    /// Number of events returned in this page
    count: usize,
    /// Cursor for the next page (null if no more pages)
    next_cursor: Option<String>,
    /// Whether there are more pages
    has_more: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponse {
    /// Stable machine-readable error code
    code: ApiErrorCode,
    /// Human-readable error message
    error: String,
    /// Optional bounded context for the error
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
    /// Retry after seconds (for rate limiting)
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u32>,
    /// Stored result of a duplicate ban; IDs prove local intent, not enforcement.
    #[serde(skip_serializing_if = "Option::is_none")]
    event_outcome: Option<EventOutcomeRecord>,
}

impl ErrorResponse {
    pub(crate) fn new(code: ApiErrorCode, error: impl Into<String>) -> Self {
        Self {
            code,
            error: error.into(),
            details: None,
            retry_after_seconds: None,
            event_outcome: None,
        }
    }

    pub(crate) fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub(crate) fn with_retry_after_seconds(mut self, retry_after_seconds: u32) -> Self {
        self.retry_after_seconds = Some(retry_after_seconds);
        self
    }

    pub(crate) fn with_event_outcome(mut self, event_outcome: EventOutcomeRecord) -> Self {
        self.event_outcome = Some(event_outcome);
        self
    }

    pub(crate) fn from_error(error: &PrefixdError) -> Self {
        let mut body = Self::new(error.code(), error.public_message());
        if let PrefixdError::DuplicateEvent { outcome, .. } = error {
            body = body.with_event_outcome((**outcome).clone());
        }
        if let PrefixdError::RateLimited {
            retry_after_seconds,
        } = error
        {
            body = body.with_retry_after_seconds(*retry_after_seconds);
        }
        if let PrefixdError::RefusedAndRenewed { renewed, .. } = error {
            body = body.with_details(serde_json::json!({ "renewed": renewed }));
        }
        if let PrefixdError::UntestedProviders(providers) = error {
            body = body.with_details(serde_json::json!({ "providers": providers }));
        }
        body
    }
}

// Request types

#[derive(Deserialize)]
pub struct LimitQuery {
    limit: Option<u32>,
}

#[derive(Deserialize)]
pub struct ListEventsQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    start: Option<String>,
    end: Option<String>,
    q: Option<String>,
    source: Option<String>,
    vector: Option<String>,
    outcome: Option<String>,
    attack: Option<String>,
    mitigation_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ListMitigationsQuery {
    status: Option<String>,
    customer_id: Option<String>,
    q: Option<String>,
    /// Filter by victim IP address
    victim_ip: Option<String>,
    /// Exact POP filter; omission and literal "all" list every POP.
    pop: Option<String>,
    /// Filter by acknowledged status (true/false)
    acknowledged: Option<bool>,
    /// `created_at` (newest first, the default) or `expires_at` (next to expire first).
    sort: Option<String>,
    #[serde(default = "default_limit")]
    limit: u32,
    cursor: Option<String>,
    start: Option<String>,
    end: Option<String>,
}

fn default_limit() -> u32 {
    100
}

type DateRange = (Option<Timestamp>, Option<Timestamp>);

fn parse_date_range(start: Option<&str>, end: Option<&str>) -> crate::error::Result<DateRange> {
    let parse = |value: Option<&str>, name: &str| {
        value
            .map(|value| {
                crate::time::parse_rfc3339(value).ok_or_else(|| {
                    PrefixdError::InvalidRequest(format!(
                        "invalid {name} filter; expected an RFC3339 timestamp"
                    ))
                })
            })
            .transpose()
    };
    Ok((parse(start, "start")?, parse(end, "end")?))
}

fn clamp_limit(limit: u32) -> u32 {
    limit.min(MAX_PAGE_LIMIT)
}

use crate::domain::{MAX_STRING_LEN, MAX_USERNAME_LEN, refuse_nul, validate_string_len};

/// A withdrawal records why the operator acted, so its reason must contain
/// text and fit the shared text limits before the lifecycle lock is taken.
fn validate_withdrawal_reason(reason: &str) -> std::result::Result<(), WithdrawalError> {
    if validate_string_len(reason, "reason", MAX_STRING_LEN).is_err() {
        return Err(if reason.contains('\0') {
            WithdrawalError::reason_nul()
        } else {
            WithdrawalError::reason()
        });
    }
    if reason.trim().is_empty() {
        return Err(WithdrawalError::reason());
    }
    Ok(())
}

fn validate_ip(ip: &str) -> Result<IpAddr, PrefixdError> {
    ip.parse::<IpAddr>()
        .map_err(|_| PrefixdError::InvalidRequest("victim_ip: invalid IP address".into()))
}

fn validate_event_destination(value: &str) -> Result<ipnet::IpNet, PrefixdError> {
    let destination = crate::domain::parse_flowspec_destination(value)
        .map_err(|error| PrefixdError::InvalidPrefix(error.to_string()))?;
    // A detector's mapped host is its IPv4 address; a mapped prefix would be
    // an IPv6 rule that matches no IPv4 traffic, so it is refused.
    if destination.prefix_len() != destination.max_prefix_len() {
        crate::domain::refuse_ipv4_mapped(&destination).map_err(PrefixdError::InvalidPrefix)?;
    }
    Ok(destination)
}

/// Detector metadata cannot select a routing scope; other legacy metadata remains accepted.
pub struct DetectorEventRequest(AttackEventInput);

impl<'de> serde::Deserialize<'de> for DetectorEventRequest {
    /// Decodes straight from the body, so an error keeps its path for
    /// `decode_failure`; a scope key is refused as soon as it is read. Callers
    /// decode with `decode_unique`, which first refuses a duplicate member at
    /// any depth.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{DeserializeSeed, Error, IntoDeserializer, MapAccess, Visitor};

        struct ScopeGuard<A>(A);
        impl<'de, A: MapAccess<'de>> MapAccess<'de> for ScopeGuard<A> {
            type Error = A::Error;
            fn next_key_seed<K: DeserializeSeed<'de>>(
                &mut self,
                seed: K,
            ) -> Result<Option<K::Value>, A::Error> {
                let Some(key) = self.0.next_key::<String>()? else {
                    return Ok(None);
                };
                if [
                    "scope",
                    "vpn_scope",
                    "vrf",
                    "rd",
                    "route_targets",
                    "afi_safi",
                    "default_scope",
                ]
                .contains(&key.as_str())
                {
                    return Err(A::Error::custom(crate::api::error::DETECTOR_SCOPE_REFUSED));
                }
                seed.deserialize(key.into_deserializer()).map(Some)
            }
            fn next_value_seed<V: DeserializeSeed<'de>>(
                &mut self,
                seed: V,
            ) -> Result<V::Value, A::Error> {
                self.0.next_value_seed(seed)
            }
        }

        struct Event;
        impl<'de> Visitor<'de> for Event {
            type Value = AttackEventInput;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a detector event object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<AttackEventInput, A::Error> {
                AttackEventInput::deserialize(serde::de::value::MapAccessDeserializer::new(
                    ScopeGuard(map),
                ))
            }
        }

        deserializer.deserialize_map(Event).map(Self)
    }
}

fn reject_internal_vpn_field<'de, D: serde::Deserializer<'de>, T>(_: D) -> Result<T, D::Error> {
    Err(serde::de::Error::custom(
        crate::api::error::VPN_SELECTOR_REFUSED,
    ))
}

#[derive(Deserialize, ToSchema)]
#[allow(
    dead_code,
    reason = "Selector stubs reject during deserialization and are never read"
)]
pub struct CreateMitigationRequest {
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    vpn_scope: Option<String>,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    scope: Option<String>,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    vrf: Option<String>,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    rd: Option<String>,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    route_targets: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    afi_safi: Option<String>,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    default_scope: Option<String>,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    source_only: bool,
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "reject_internal_vpn_field"
    )]
    #[schema(ignore)]
    source_only_confirmed: bool,
    #[serde(default)]
    #[allow(
        dead_code,
        reason = "Caller-supplied actor is ignored; request authentication determines the actor"
    )]
    operator_id: String,
    /// Why the mitigation is created, at most 1,024 UTF-8 bytes without NUL
    reason: String,
    /// Destination address or exact network CIDR for discard/police. Non-host
    /// networks need relaxed destination prefix bounds and unambiguous inventory
    /// ownership of the entire network. Host bits are rejected, never cleared.
    /// Blackhole remains a bare host address only.
    victim_ip: String,
    /// IP protocol: udp, tcp, icmp (IPv4 protocol 1), icmpv6 (IPv6 protocol 58), or any.
    /// An empty string also selects any protocol. ICMP selectors must match the victim's address family.
    /// Required for discard, police and mark; omit for blackhole.
    #[schema(example = "icmpv6")]
    #[serde(default)]
    protocol: Option<String>,
    /// Sorted and deduplicated before applying `guardrails.max_ports`. Refused with
    /// protocol `icmp` or `icmpv6`, which have no ports.
    #[serde(default)]
    dst_ports: Vec<u16>,
    /// Source CIDR in the victim's address family. Requires
    /// `guardrails.allow_src_prefix_match`; host bits are cleared. Discard/police only.
    #[serde(default)]
    src_prefix: Option<String>,
    /// UDP source ports (ADR 028), stored sorted and deduplicated; empty means absent.
    /// Needs protocol `udp`, never shares a rule with `fragment`, and is capped by
    /// `guardrails.max_ports` separately from `dst_ports`. Discard and police only.
    #[schema(example = json!([123, 389]))]
    #[serde(default)]
    src_ports: Vec<u16>,
    /// `non_first` matches non-first IP fragments (IsF). Needs protocol `udp`, no
    /// `src_ports`, and `guardrails.allow_fragment_match`. Discard and police only.
    #[serde(default)]
    fragment: Option<FragmentMatch>,
    /// Inclusive total IP packet length. Needs `src_ports`, a `min` above the IP plus
    /// UDP header (28 for IPv4, 48 for IPv6), `min <= max`, and
    /// `guardrails.allow_packet_length_match`. Discard and police only.
    #[serde(default)]
    packet_length: Option<PacketLengthRange>,
    /// TCP flags (RFC 8955 type 9): every `set` flag is set and every `not_set`
    /// flag is clear. Needs protocol `tcp`, at least one flag, no flag in both
    /// lists, and `guardrails.allow_tcp_flags_match`. Discard, police and VPN mark.
    #[schema(example = json!({"set": ["syn", "ack"]}))]
    #[serde(default)]
    tcp_flags: Option<TcpFlagsMatch>,
    /// discard, police, mark (VPN destination only), or blackhole. A blackhole drops all traffic to the victim
    /// and requires the Admin role, a nonempty reason and `confirm_victim_ip`.
    #[schema(value_type = ActionType)]
    action: String,
    /// Blackhole only: must exactly equal `victim_ip`, or the request returns 400.
    #[serde(default)]
    confirm_victim_ip: Option<String>,
    /// Positive bit rate exactly representable as an f32 bytes/second traffic rate for police.
    /// Must be omitted or null for discard.
    #[serde(default)]
    rate_bps: Option<u64>,
    /// Exact packet DSCP, required only for manual VPN destination action `mark`.
    #[serde(default)]
    #[schema(minimum = 0, maximum = 63)]
    dscp: Option<u8>,
    ttl_seconds: u32,
    /// Optional ceiling for this creation's expiry; later detector extensions are separate.
    #[serde(default)]
    expires_at_cap: Option<Timestamp>,
    /// Blackhole only: names from `blackhole.upstreams`. The edge router passes
    /// the route to these transit providers, and the address is offline for
    /// everyone behind them. At most one hour. Empty keeps the blackhole local.
    #[schema(example = json!(["transit-a"]))]
    #[serde(default)]
    upstreams: Vec<String>,
    /// Exactly the selected providers without a recorded test for the victim's
    /// address family. Anything else returns 400
    /// `untested_provider_confirmation_required` with `details.providers`.
    #[serde(default)]
    confirm_untested_providers: Vec<String>,
    /// Fields this controller does not know. A blackhole refuses them, so that a
    /// misspelled `upstreams` cannot make a local one.
    #[serde(flatten)]
    #[schema(ignore)]
    unknown: std::collections::BTreeMap<String, serde::de::IgnoredAny>,
}
#[derive(Deserialize, ToSchema)]
pub struct WithdrawRequest {
    /// Legacy field, ignored: the authenticated principal is recorded as the actor
    #[serde(default)]
    #[allow(
        dead_code,
        reason = "Caller-supplied actor is ignored; request authentication determines the actor"
    )]
    operator_id: String,
    /// Why the mitigation is withdrawn: nonblank, at most 1,024 UTF-8 bytes
    /// without NUL; retained with the withdrawal intent and audit entry
    reason: String,
}
// Handlers

/// The fixed log classification of a submitted event action; never the value.
fn action_class(action: &str) -> &'static str {
    match action {
        "ban" => "ban",
        "unban" => "unban",
        _ => "unknown",
    }
}

/// Ingest an attack event from a detector
#[utoipa::path(
    post,
    path = "/v1/events",
    tag = "events",
    request_body = AttackEventInput,
    responses(
        (status = 202, description = "Event processed. awaiting_corroboration includes a reason and creates or extends no mitigation. extended includes one when the event only renewed an earned rule while its playbook waits", body = EventResponse),
        (status = 400, description = "Invalid input, including non-finite or out-of-range confidence"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "The credential is not bound to the body `source`: an ingest token bound to another source, an Operator or a Viewer"),
        (status = 409, description = "Duplicate event"),
        (status = 422, description = "Guardrail rejection. `details.renewed` names a smaller rule that was renewed instead of expiring", body = ErrorResponse),
        (status = 500, description = "An unexpected server error, such as a stored row that cannot be decoded"),
        (status = 503, description = "The database or local blackhole inventory is unavailable (storage_unavailable), admission changed (ban_admission_changed), the controller is in standby or draining, or an unban is incomplete. Resend the same event ID"),
    )
)]
pub async fn ingest_event(
    State(state): State<Arc<AppState>>,
    crate::api::auth::IngestPrincipal(principal): crate::api::auth::IngestPrincipal,
    crate::api::error::UniqueJson(DetectorEventRequest(input)): crate::api::error::UniqueJson<
        DetectorEventRequest,
    >,
) -> impl IntoResponse {
    crate::api::auth::require_ingest(&principal).map_err(AppError)?;
    validate_string_len(&input.source, "source", MAX_STRING_LEN).map_err(AppError)?;
    let grant = crate::api::auth::authorize_ingest(&principal, &input.source).map_err(AppError)?;

    // Validate input
    validate_event_destination(&input.victim_ip).map_err(AppError)?;
    validate_string_len(&input.victim_ip, "victim_ip", 64).map_err(AppError)?;

    // Reject before branching so a corroborating source cannot use unban here either (ADR 021).
    reject_corroborating_source(
        &*state.correlation_config.read().await,
        grant.source(),
        &input.action,
    )?;

    // Branch on action type
    match input.action.as_str() {
        "unban" => handle_unban(state, &grant, input).await,
        "ban" => handle_ban(state, &grant, input).await,
        unknown => {
            tracing::warn!(action = %action_class(unknown), "unknown action type");
            Err(AppError(PrefixdError::InvalidRequest(
                "unknown action; expected 'ban' or 'unban'".into(),
            )))
        }
    }
}

/// Pure local preparation: capability metadata and injection-owner configuration only.
/// No writer method or speaker RPC is called here.
fn flowspec_rule_for_admission(
    state: &AppState,
    mitigation: &mut Mitigation,
) -> crate::error::Result<crate::domain::FlowSpecRule> {
    // Leased FlowSpec (ADR 027): new enforced rules are recorded under the
    // controller's owner and added only through AddLeasedFlowSpec.
    if !state.is_dry_run()
        && mitigation.action_type != ActionType::Blackhole
        && state
            .settings
            .bgp
            .rustbgpd
            .as_ref()
            .is_some_and(|config| config.leased_flowspec)
    {
        mitigation.action_params.injection_owner = state
            .lease
            .as_ref()
            .ok_or_else(|| {
                PrefixdError::Config(
                    "bgp.rustbgpd.leased_flowspec needs the controller's injection lease".into(),
                )
            })?
            .owner()
            .into();
    }
    // Fail closed before persistence: only a FlowSpec rule can be announced here,
    // and only with components the selected speaker encodes, in dry-run too.
    let rule = mitigation_rule(mitigation)?;
    state.announcer.match_support().require(&rule.nlri)?;
    Ok(rule)
}

/// Only speaker dispatch stops. Admission, including its final outcome write,
/// still runs in priority order under the same lifecycle guard.
#[derive(Default)]
struct EventAdds {
    end: Option<tokio::time::Instant>,
}

impl EventAdds {
    fn next_deadline(&mut self) -> Option<tokio::time::Instant> {
        let now = tokio::time::Instant::now();
        let end = *self
            .end
            .get_or_insert(now + std::time::Duration::from_secs(6));
        (now < end).then_some(end.min(now + crate::bgp::GUARDED_RPC_DEADLINE))
    }
}

/// Caller holds the lifecycle mutex; commit desired state before any speaker mutation.
/// The announcement makes one bounded attempt: a wedged speaker returns an
/// unconfirmed outcome that reconciliation repairs from the persisted intent.
/// Losing `turn` is `Standby` only until that intent commits; afterwards it is
/// an unconfirmed outcome too, and nothing more is sent or retired.
async fn persist_new_mitigation(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    mitigation: &mut Mitigation,
    actor: &CreationActor,
    turn: &Turn,
    saved_error: Option<fn(Uuid) -> PrefixdError>,
    mut adds: Option<&mut EventAdds>,
) -> crate::error::Result<Option<AnnouncementOutcome>> {
    let rule = flowspec_rule_for_admission(state, mitigation)?;
    turn.ensure()?;
    state
        .announcer
        .register_scope(rule.nlri.scope.as_ref())
        .map_err(|error| turn.refuse(error))?;
    let mut quotas = state.settings.quotas.clone();
    if mitigation.match_criteria.dst_prefix.is_empty() {
        let policy = crate::guardrails::source_only_policy(state, &mitigation.match_criteria)?;
        quotas.source_only_limit = Some(policy.max_source_only_active);
    }
    turn.ensure()?;
    mitigation.activate_at(state.clock.now());
    mitigation.origin_mode = Some(state.settings.mode);
    repo.admit_mitigation(
        mitigation,
        &quotas,
        &state.settings.blackhole,
        actor,
        Some(turn.held()),
    )
    .await
    .map_err(|error| turn.refuse(error))
    .inspect_err(|error| {
        let reason = match error {
            PrefixdError::GuardrailViolation(GuardrailError::QuotaExceeded { .. }) => {
                "QuotaExceeded"
            }
            PrefixdError::GuardrailViolation(GuardrailError::NewMitigationRateExceeded {
                ..
            }) => "NewMitigationRateExceeded",
            _ => return,
        };
        crate::observability::metrics::GUARDRAIL_REJECTIONS
            .with_label_values(&[reason])
            .inc();
        tracing::warn!(error = %error, pop = %mitigation.pop, reason,
                "admission rejected new mitigation");
    })?;
    // A post-commit refusal (InjectionOwnerMismatch) leaves this raised bound in
    // the keeper until the next read; it is bounded by this row's TTL and never
    // re-adds anything.
    if let Some(lease) = state.lease.as_deref() {
        lease.observe_leased_write(mitigation);
    }
    if state.is_dry_run() {
        return Ok(None);
    }
    let start = std::time::Instant::now();
    // The speaker checks again before each attempt. This one names the reason.
    if mitigation.expires_at <= state.clock.now() {
        tracing::warn!(mitigation_id = %mitigation.mitigation_id,
            "mitigation expired during persistence; announcement skipped");
        return Ok(Some(AnnouncementOutcome::Unconfirmed));
    }
    let mut auth = crate::bgp::AddAuth::new(turn, mitigation.expires_at, state.clock.as_ref());
    if let Some(window) = adds.as_deref_mut() {
        let Some(end) = window.next_deadline() else {
            tracing::warn!(mitigation_id = %mitigation.mitigation_id,
                "no add sent: event speaker window closed; reconciliation will install the rule if still needed");
            return Ok(Some(AnnouncementOutcome::Unconfirmed));
        };
        auth = auth.with_cutoff(end);
    }
    match crate::domain::announce_flowspec(
        state.announcer.as_ref(),
        &rule,
        state.lease.as_deref(),
        crate::bgp::RetryPolicy::Bounded,
        auth,
    )
    .await
    {
        Ok(()) => {}
        // Another owner, or none, holds the key and the daemon changed nothing.
        // As for blackholes (ADR 027): retire the new row locally with an audit
        // entry and no delete, since a delete under this row's owner would be
        // refused for as long as the other rule exists.
        Err(PrefixdError::InjectionOwnerMismatch { reason, .. }) => {
            tracing::warn!(mitigation_id = %mitigation.mitigation_id, reason = reason.as_str(),
                "untracked local rule at the FlowSpec key; retiring the new row");
            let retired = async {
                let binding = state.verified_speaker_binding()?;
                let request = crate::domain::request_withdrawal_at(
                    repo,
                    mitigation,
                    false,
                    "system",
                    "admission",
                    format!("{} ({reason})", crate::guardrails::UNTRACKED_AT_ADMISSION),
                    false,
                    binding,
                    state.clock.now(),
                    Some(turn.held()),
                )
                .await?;
                crate::domain::complete_local_withdrawal(repo, &request, binding, Some(turn.held()))
                    .await
            }
            .await;
            match retired {
                Ok(_) => {}
                Err(error) => match turn.refuse(error) {
                    // The row is committed. It is still active, or the
                    // controller that took over settles its retirement.
                    PrefixdError::Standby | PrefixdError::FenceLost => {
                        return Ok(Some(AnnouncementOutcome::Unconfirmed));
                    }
                    error => {
                        if let Some(saved_error) = saved_error {
                            tracing::warn!(mitigation_id = %mitigation.mitigation_id, error = %error,
                                "local FlowSpec retirement after admission failed");
                            return Err(saved_error(mitigation.mitigation_id));
                        }
                        return Err(error);
                    }
                },
            }
            return Err(PrefixdError::RetiredAtAdmission(format!(
                "untracked local FlowSpec rule for {} ({reason}); nothing was added",
                rule.nlri.dst_prefix
            )));
        }
        Err(error) => {
            if let (Some(window), PrefixdError::BgpAddTimeout(_)) = (adds, &error) {
                window.end = Some(tokio::time::Instant::now());
            }
            tracing::warn!(mitigation_id = %mitigation.mitigation_id, error = %error,
                "mitigation intent retained after unconfirmed BGP announcement");
            return Ok(Some(AnnouncementOutcome::Unconfirmed));
        }
    }
    let backend = crate::observability::metrics::backend_label(state.announcer.backend());
    crate::observability::metrics::ANNOUNCEMENTS_TOTAL
        .with_label_values(&[backend, "announced"])
        .inc();
    crate::observability::metrics::ANNOUNCEMENTS_LATENCY
        .with_label_values(&[backend])
        .observe(start.elapsed().as_secs_f64());
    Ok(None)
}

/// Every admitted new mitigation, detector or manual, counts toward the creation
/// metric, broadcasts `MitigationCreated` and sends the `mitigation.created`
/// alert, in dry-run too. Extensions and refused admissions do not call this.
/// A controller whose turn ended publishes nothing.
async fn publish_mitigation_created(
    state: &AppState,
    mitigation: &Mitigation,
    actor: &CreationActor,
    response: MitigationResponse,
    turn: &Turn,
) {
    if turn.ensure().is_err() {
        return;
    }
    crate::observability::metrics::MITIGATIONS_CREATED
        .with_label_values(&[&mitigation.action_type.to_string(), &state.settings.pop])
        .inc();
    let _ = state
        .ws_broadcast
        .send(crate::ws::WsMessage::MitigationCreated {
            mitigation: response,
        });
    let alerting = state.alerting.read().await;
    if turn.ensure().is_ok() {
        alerting.notify(crate::alerting::Alert::mitigation_created(
            mitigation, actor,
        ));
    }
}

fn withdrawal_repo(state: &AppState) -> crate::error::Result<Arc<dyn crate::db::RepositoryTrait>> {
    // An unsaved request needs an operator retry. Once saved, reconciliation
    // can finish it, so reserve the last second for completion.
    state.repo.clone().for_lifecycle(crate::db::DbBudget::new(
        None,
        std::time::Duration::from_secs(1),
    ))
}

/// Caller holds the lifecycle mutex. Make one bounded delete attempt for a
/// recorded withdrawal intent and announce the outcome. A failure leaves the
/// intent pending for reconciliation. A completion that committed stands even if
/// `turn` ended right after it, but then another controller announces it.
async fn complete_withdrawal(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    request: &crate::domain::WithdrawalRequest,
    turn: &Turn,
    sessions: &crate::domain::SessionRead<'_>,
) -> crate::error::Result<Mitigation> {
    let binding = state.verified_speaker_binding()?;
    let mitigation = crate::domain::finish_withdrawal_request(
        repo,
        state.announcer.as_ref(),
        state.is_dry_run(),
        request,
        binding,
        crate::bgp::RetryPolicy::Bounded,
        state.clock.as_ref(),
        turn,
        Some(sessions),
    )
    .await?;
    if turn.ensure().is_err() {
        return Ok(mitigation);
    }
    let message = if request.is_expiry() {
        crate::observability::metrics::MITIGATIONS_EXPIRED
            .with_label_values(&[&mitigation.action_type.to_string(), &mitigation.pop])
            .inc();
        crate::ws::WsMessage::MitigationExpired {
            mitigation_id: mitigation.mitigation_id.to_string(),
        }
    } else {
        crate::observability::metrics::MITIGATIONS_WITHDRAWN
            .with_label_values(&[
                mitigation.action_type.to_string().as_str(),
                mitigation.pop.as_str(),
                request.withdrawn_metric_reason(),
            ])
            .inc();
        crate::ws::WsMessage::MitigationWithdrawn {
            mitigation_id: mitigation.mitigation_id.to_string(),
        }
    };
    let _ = state.ws_broadcast.send(message);
    let alerting = state.alerting.read().await;
    if turn.ensure().is_ok() {
        alerting.notify(crate::alerting::Alert::mitigation_ended(
            &mitigation,
            request,
        ));
    }
    drop(alerting);
    Ok(mitigation)
}

/// A detector unban withdraws the live mitigations for its victim on this POP
/// that the grant's source created (ADR 034, 2026-11-16 amendment). The victim
/// is compared in canonical form, and a vector other than `unknown` narrows
/// the set. Mitigations other sources created and manual mitigations are
/// never touched, and nothing to withdraw is the definitive
/// `no_active_mitigation`, so a detector needs no state to pair its unban.
///
/// The unban is stored with its replay record, this POP and the selected
/// targets, atomically with all immutable withdrawal intents before any RPC;
/// if that write fails the answer is a 503 and nothing is touched. An unban whose event ID the source
/// already sent on this POP reuses that record and never selects again: a
/// resend after a 503 or a dropped request completes the original set, and a
/// replayed unban cannot withdraw a mitigation a later ban created. A resend
/// that names another victim is a 409.
pub(crate) async fn handle_unban(
    state: Arc<AppState>,
    grant: &crate::api::auth::SourceGrant,
    input: AttackEventInput,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    let turn = state.fence.begin_turn().map_err(AppError)?;
    handle_unban_with_selection(
        state,
        grant,
        input,
        UnbanSelection::Victim,
        turn,
        tokio::time::Instant::now(),
    )
    .await
}

pub(crate) enum UnbanSelection {
    Victim,
    /// Resolve only the exact episode that last changed a rule, optionally
    /// closing earlier firings of the same Alertmanager/Grafana fingerprint.
    Episode(Option<crate::domain::AlertFingerprintEnd>),
}

/// `turn` began before the caller's first read for this unban. Losing the fence
/// after that refuses the plan, even when this controller holds it again.
pub(crate) async fn handle_unban_with_selection(
    state: Arc<AppState>,
    grant: &crate::api::auth::SourceGrant,
    mut input: AttackEventInput,
    selection: UnbanSelection,
    turn: Turn,
    start: tokio::time::Instant,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    input.source = grant.source().to_string();
    // Every unban path (single, batch, signal adapters) routes through here.
    let deadline = start + UNBAN_REQUEST_TIMEOUT;
    let lookup = start + UNBAN_STORAGE_TIMEOUT;
    let input = input.validated().map_err(AppError)?;
    reject_corroborating_source(
        &*tokio::time::timeout_at(lookup, state.correlation_config.read())
            .await
            .map_err(|_| AppError(PrefixdError::UnbanStorageUnavailable))?,
        &input.source,
        &input.action,
    )?;
    validate_event_destination(&input.victim_ip).map_err(AppError)?;
    let victim = crate::domain::canonical_destination(&input.victim_ip)
        .map_err(|error| AppError(PrefixdError::InvalidPrefix(error.to_string())))?;

    let (episode, fingerprint_end) = match selection {
        UnbanSelection::Victim => (false, None),
        UnbanSelection::Episode(fingerprint_end) => (true, fingerprint_end),
    };
    // A controller that lost the fence decides nothing, not even a refusal.
    let failed = |error| {
        let error = turn.ensure().err().unwrap_or(error);
        unban_storage_error(grant, error)
    };
    // Queueing and selection spend the same five seconds as saving the plan.
    let mitigation_guard =
        tokio::time::timeout_at(lookup, state.mitigation_lock.clone().lock_owned())
            .await
            .map_err(|_| failed(PrefixdError::DatabaseBudgetExceeded))?;
    turn.ensure().map_err(AppError)?;
    state.verified_speaker_binding().map_err(AppError)?;
    let replay = bounded_unban_reads(&state, lookup, |repo| {
        let (state, victim, id) = (&state, &victim, input.event_id.as_deref());
        async move {
            if let Some(id) = id.filter(|id| !id.is_empty())
                && let Some(original) = repo
                    .find_unban_replay(&state.settings.pop, grant.source(), id)
                    .await?
            {
                return read_unban_replay(state, repo.as_ref(), victim, original)
                    .await
                    .map(Some);
            }
            if episode {
                let id = id.ok_or_else(|| {
                    PrefixdError::InvalidRequest("an episode unban requires an event ID".into())
                })?;
                // This waits for the COMMIT of the ban that the unban ends.
                repo.find_ban_event_by_external_id(grant.source(), id)
                    .await?;
            }
            Ok(None)
        }
    })
    .await
    .map_err(failed)?;
    if let Some(replay) = replay {
        drop(mitigation_guard);
        return answer_unban_replay(&state, replay, &turn, deadline).await;
    }
    // Every live rule the source created for the victim: one ban can create
    // several (ADR 028), and a re-ban extends rather than adds. A real vector
    // narrows the unban to that attack, so a resolved alert for one vector
    // leaves the source's other mitigations for the victim. `unknown` keeps the
    // whole victim, as the FastNetMon unbans, which carry no reliable attack
    // details, need.
    let vector = input.vector;
    let outgoing = !episode && input.direction == Some(crate::domain::Direction::Outgoing);
    let mut event = AttackEvent::from_input(input);
    event.ingested_at = state.clock.now();
    // Everything above only reads and stays cancellable. From here the decision,
    // its commit and the renewal bound it lowers belong to a task that also owns
    // the lifecycle guard: a client that disconnects cannot release the lock or
    // skip the bound after PostgreSQL commits. Each delete takes its own turn.
    let commit = {
        let (event, turn, grant) = (event.clone(), turn.clone(), grant.clone());
        let ends = crate::domain::ObservedUnban {
            pop: state.settings.pop.clone(),
            source: event.source.clone(),
            victim_ip: event.victim_ip.clone(),
            vector,
            episode: event.external_event_id.clone().filter(|_| episode),
            fingerprint_end,
            outgoing,
            at: event.ingested_at,
        };
        move |state: Arc<AppState>| async move {
            let terms = crate::domain::UnbanTerms {
                ends,
                actor_type: grant.actor_type().as_str(),
                actor: grant.actor_id(),
                speaker_delete_required: !state.is_dry_run(),
                binding: state.verified_speaker_binding()?,
                attacks: Some((&state.settings, &state.correlation_config)),
                clock: &*state.clock,
                deadline: lookup,
            };
            let outcome = commit_unban_plan(&state, &event, &terms, &turn).await?;
            // Here, so a client that disconnects cannot lose the mark. A replay
            // is not `Committed`, and an unknown COMMIT returned above.
            if matches!(outcome, crate::domain::UnbanPlanOutcome::Committed(_)) {
                state.observer.queue_unban(turn, || terms.ends);
            }
            drop(mitigation_guard);
            Ok(outcome)
        }
    };
    let outcome = crate::api::detached(&state, commit).await.map_err(failed)?;
    let commit = match outcome {
        crate::domain::UnbanPlanOutcome::Committed(commit) => commit,
        // Another controller recorded the same event after the lookup above.
        // Answer from the stored decision.
        crate::domain::UnbanPlanOutcome::AlreadyRecorded(original) => {
            let replay_deadline =
                (tokio::time::Instant::now() + UNBAN_STORAGE_TIMEOUT).min(deadline);
            let guard = tokio::time::timeout_at(replay_deadline, state.mitigation_lock.lock())
                .await
                .map_err(|_| failed(PrefixdError::DatabaseBudgetExceeded))?;
            let replay =
                bounded_unban_reads(&state, replay_deadline, |repo| {
                    let (state, event) = (&state, &event);
                    async move {
                        read_unban_replay(state, repo.as_ref(), &event.victim_ip, original).await
                    }
                })
                .await
                .map_err(failed)?;
            drop(guard);
            return answer_unban_replay(&state, replay, &turn, deadline).await;
        }
    };
    let sets = UnbanSets {
        deferred: !commit.deferred_ids.is_empty(),
        ids: commit.targets,
        kept: commit.kept_ids,
    };
    let failure = complete_unban_targets(
        &state,
        event.event_id,
        &sets,
        commit.requests,
        commit.refusal,
        &turn,
        deadline,
    )
    .await
    .map_err(AppError)?;
    if let Some(error) = failure {
        if let Some(entry) = build_refusal_audit(grant, &event, &error, None, true) {
            write_refusal_audits(
                &state,
                event.event_id,
                &[entry],
                &turn,
                unban_end_deadline(deadline),
            )
            .await;
        }
        // The audit write can wait too.
        turn.ensure().map_err(AppError)?;
        return Err(AppError(error));
    }
    Ok(sets.answer(event.event_id, event.external_event_id))
}

/// What one unban did with the rules it found.
struct UnbanSets {
    /// Every rule it withdrew or deferred, in selection order.
    ids: Vec<Uuid>,
    /// Whether one of them is deferred.
    deferred: bool,
    /// The rules it left as they were.
    kept: Vec<Uuid>,
}

impl UnbanSets {
    fn outcome(&self) -> EventOutcome {
        if self.deferred {
            EventOutcome::UnbanDeferred
        } else if !self.ids.is_empty() {
            EventOutcome::Withdrawn
        } else if !self.kept.is_empty() {
            EventOutcome::RuleKept
        } else {
            EventOutcome::NoActiveMitigation
        }
    }

    fn answer(
        self,
        event_id: Uuid,
        external_event_id: Option<String>,
    ) -> (StatusCode, Json<EventResponse>) {
        let mut response = EventResponse::new(
            event_id,
            external_event_id,
            self.outcome().as_str(),
            self.ids.first().copied(),
        );
        response.mitigation_ids = self.ids;
        response.kept_mitigation_ids = self.kept;
        (StatusCode::ACCEPTED, Json(response))
    }
}

/// A failed read is not an empty one: the sender retries the 503. Refusals and
/// standby keep their own answer.
fn unban_storage_error(grant: &crate::api::auth::SourceGrant, error: PrefixdError) -> AppError {
    if error.status_code().is_client_error()
        || matches!(error, PrefixdError::Standby | PrefixdError::FenceLost)
    {
        return AppError(error);
    }
    tracing::warn!(%error, source = %grant.source(), "detector unban storage access failed");
    AppError(PrefixdError::UnbanStorageUnavailable)
}

/// Run an unban's read-only work against the deadline-bounded repository view.
async fn bounded_unban_reads<T, F>(
    state: &AppState,
    deadline: tokio::time::Instant,
    reads: impl FnOnce(Arc<dyn crate::db::RepositoryTrait>) -> F,
) -> crate::error::Result<T>
where
    F: Future<Output = crate::error::Result<T>>,
{
    let repo = state.repo.clone().for_bounded_reads(deadline)?;
    tokio::time::timeout_at(deadline, reads(repo))
        .await
        .unwrap_or_else(|_| {
            Err(PrefixdError::Internal(
                "detector unban reads timed out".into(),
            ))
        })
}

/// A stored unban and the withdrawals it still has to finish.
struct UnbanReplayPlan {
    original: crate::db::UnbanReplay,
    requests: Vec<crate::domain::WithdrawalRequest>,
    any_deferred: bool,
}

/// What a resend or replay of a stored unban still has to do. It reads only the
/// stored sets, never timestamps, the event outcome or the settings of today.
async fn read_unban_replay(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    victim: &str,
    original: crate::db::UnbanReplay,
) -> crate::error::Result<UnbanReplayPlan> {
    let pop = state.settings.pop.as_str();
    let canonical = |victim: &str| crate::domain::canonical_destination(victim).ok();
    if canonical(&original.victim_ip).is_none_or(|stored| canonical(victim) != Some(stored)) {
        return Err(PrefixdError::conflict(
            ConflictCause::UnbanState,
            format!(
                "unban event ID {:?} was already sent for another victim",
                original.external_event_id.as_deref().unwrap_or_default()
            ),
        ));
    }
    let pending = repo.pending_withdrawals(Some(pop)).await?;
    if original.kept_ids.is_some() {
        // Decided once and for all (ADR 045 §6): neither the rules of today nor
        // another withdrawal of one of them changes the answer. A target that was
        // withdrawn at once has one request ever. One that was deferred can be
        // reclaimed and withdrawn again, so only its own operation is retried.
        let at_once =
            |id: &Uuid| original.target_ids.contains(id) && !original.deferred_ids.contains(id);
        let requests = pending.into_iter().filter(|request| {
            at_once(&request.mitigation_id)
                || (original.deferred_operation_ids).contains(&request.operation_id)
        });
        return Ok(UnbanReplayPlan {
            requests: requests.collect(),
            any_deferred: !original.deferred_ids.is_empty(),
            original,
        });
    }
    // Decided before that, or with `reports_end` off everywhere (ADR 036 §4).
    let mut requests = Vec::new();
    let mut any_deferred = false;
    for id in &original.target_ids {
        let mitigation = repo.get_mitigation(*id).await?.ok_or_else(|| {
            PrefixdError::conflict(ConflictCause::UnbanState, "unban target no longer exists")
        })?;
        if mitigation.pop != pop {
            return Err(PrefixdError::conflict(
                ConflictCause::WrongPop,
                "unban target belongs to another POP",
            ));
        }
        if !mitigation.is_active() {
            continue;
        }
        if let Some(request) = pending.iter().find(|request| request.mitigation_id == *id) {
            requests.push(request.clone());
        } else if !original.deferred_ids.contains(id) {
            // This event withdrew the target at once, or predates the stored
            // deferral set. A later unban's deferral is not its answer.
            return Err(PrefixdError::conflict(
                ConflictCause::UnbanState,
                "unban target has no recorded withdrawal intent; operator review is required",
            ));
        } else if mitigation.deferred_by.is_some() {
            any_deferred = true;
        }
        // Otherwise a re-ban or operator extension reclaimed it; skip it.
    }
    Ok(UnbanReplayPlan {
        original,
        requests,
        any_deferred,
    })
}

async fn answer_unban_replay(
    state: &Arc<AppState>,
    replay: UnbanReplayPlan,
    turn: &Turn,
    deadline: tokio::time::Instant,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    let UnbanReplayPlan {
        original,
        requests,
        any_deferred,
    } = replay;
    let sets = UnbanSets {
        ids: original.target_ids,
        deferred: any_deferred,
        kept: original.kept_ids.unwrap_or_default(),
    };
    let failure = complete_unban_targets(
        state,
        original.event_id,
        &sets,
        requests,
        None,
        turn,
        deadline,
    )
    .await
    .map_err(AppError)?;
    if let Some(error) = failure {
        return Err(AppError(error));
    }
    Ok(sets.answer(original.event_id, original.external_event_id))
}

/// One budget for planning, including the original uncertain-COMMIT boundary.
const UNBAN_STORAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Lookup plus one full withdrawal (5 s database + 3 s speaker). The plan
/// transaction and the request's wait share it. The bundled sender waits 15 s.
const UNBAN_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(13);

/// End work (event outcome, then any refusal audit) is reserved inside the
/// request deadline before starting a new target. If the last delete finishes
/// after the deadline, that work is bounded by a short grace that keeps the
/// whole answer below 14 s.
const UNBAN_END_RESERVE: std::time::Duration = std::time::Duration::from_secs(2);
const UNBAN_END_GRACE: std::time::Duration = std::time::Duration::from_millis(900);

fn unban_end_deadline(deadline: tokio::time::Instant) -> tokio::time::Instant {
    if tokio::time::Instant::now() < deadline {
        deadline
    } else {
        deadline + UNBAN_END_GRACE
    }
}

/// Decide and commit one unban, then publish the lease bound its deferrals lower.
/// The caller runs this detached and holds the lifecycle mutex throughout.
///
/// A failure before COMMIT was sent stored nothing, so the bound stays. After
/// that an error or timeout can hide a COMMIT that PostgreSQL applied, or still
/// applies after the mutex is released, where the row locks order it against
/// later writers. The keeper then assumes every deferral landed, until the next
/// successful inventory read replaces the bound.
async fn commit_unban_plan(
    state: &AppState,
    event: &AttackEvent,
    terms: &crate::domain::UnbanTerms<'_>,
    turn: &Turn,
) -> crate::error::Result<crate::domain::UnbanPlanOutcome> {
    use crate::domain::UnbanPlanOutcome;
    let pop = terms.ends.pop.as_str();
    let (fence, epoch) = turn.held();
    let guard = crate::domain::UnbanCommitGuard::new(fence, epoch);
    let result = tokio::time::timeout_at(
        terms.deadline,
        state.repo.begin_unban_plan(event, terms, Some(&guard)),
    )
    .await
    .unwrap_or_else(|_| {
        Err(PrefixdError::Internal(
            "detector unban commit timed out".into(),
        ))
    });
    if let Some(lease) = state.lease.as_deref()
        && let Some(active) = guard.sent()
    {
        let lowered = |rule: &Mitigation| {
            (rule.deferred_by.as_ref()).is_some_and(|by| by.event_id == event.event_id)
                && crate::domain::leased_by(rule, lease.owner())
        };
        if active.iter().any(lowered) {
            lease.observe_deferred_expiry(crate::domain::leased_expiry(active, lease.owner()));
        }
    }
    let outcome = result?;
    if let UnbanPlanOutcome::Committed(commit) = &outcome {
        for row in &commit.updated {
            let _ = state
                .ws_broadcast
                .send(crate::ws::WsMessage::MitigationUpdated {
                    mitigation: MitigationResponse::from(row),
                });
            crate::observability::metrics::UNBANS_DEFERRED
                .with_label_values(&[pop])
                .inc();
        }
    }
    Ok(outcome)
}

/// All intents and the replay record are committed. Stop after one failed
/// bounded delete; reconciliation and resends use the same persisted requests.
///
/// `Standby` when `turn` has ended: what is left, and the event's write-once
/// outcome, belong to the controller that holds the fence now.
async fn complete_unban_targets(
    state: &Arc<AppState>,
    event_id: Uuid,
    sets: &UnbanSets,
    requests: Vec<crate::domain::WithdrawalRequest>,
    refusal: Option<PrefixdError>,
    turn: &Turn,
    deadline: tokio::time::Instant,
) -> crate::error::Result<Option<PrefixdError>> {
    use tokio::time::{Instant, timeout_at};

    let total = requests.len();
    let mut failure = None;
    let deadline_failure = |completed: usize| {
        PrefixdError::WithdrawalIncomplete(format!(
            "{completed} of {total} deletes completed; the rest are pending: unban deadline elapsed"
        ))
    };
    let start_by = deadline - UNBAN_END_RESERVE;
    for (completed, request) in requests.into_iter().enumerate() {
        turn.ensure()?;
        // Queueing for this turn must leave the end reserve intact. A ready
        // lock can win timeout_at even when the waiter wakes past the cutoff.
        let Ok(guard) = timeout_at(start_by, state.mitigation_lock.clone().lock_owned()).await
        else {
            failure = Some(deadline_failure(completed));
            break;
        };
        turn.ensure()?;
        if Instant::now() > start_by {
            failure = Some(deadline_failure(completed));
            break;
        }
        let mitigation_id = request.mitigation_id;
        let attempt = async {
            let repo = withdrawal_repo(state)?;
            let turn = turn.clone();
            // The HTTP waiter can time out, but must not cancel a delete or
            // COMMIT. The running operation keeps its own full database budget;
            // only this operation owns the guard, never the next one.
            crate::api::detached(state, move |state| async move {
                let _guard = guard;
                let sessions = SessionRead::new(&state.settings.blackhole);
                complete_withdrawal(&state, repo.as_ref(), &request, &turn, &sessions).await
            })
            .await
        };
        match timeout_at(deadline, attempt).await {
            Err(_) => {
                tracing::warn!(%event_id, %mitigation_id, "detector unban deadline elapsed");
                failure = Some(deadline_failure(completed));
                break;
            }
            Ok(Err(PrefixdError::Conflict { message, .. }))
                if message == crate::domain::WITHDRAWAL_NO_LONGER_PENDING =>
            {
                // Reconciliation or a resend finished this operation between turns.
            }
            Ok(Ok(mitigation)) => {
                tracing::info!(mitigation_id = %mitigation.mitigation_id,
                    victim_ip = %mitigation.victim_ip, "withdrew mitigation via detector unban");
            }
            Ok(Err(error)) => {
                tracing::warn!(%mitigation_id, %error,
                    "detector unban delete failed; it and the rest stay pending");
                failure = Some(PrefixdError::WithdrawalIncomplete(format!(
                    "{completed} of {total} deletes completed; the rest are pending: {}",
                    error.public_message()
                )));
                break;
            }
        }
    }
    turn.ensure()?;
    let failure = failure.or(refusal);
    let ids = sets.ids.clone();
    let record = match &failure {
        Some(error) => EventOutcomeRecord::from_error(error, ids),
        None => EventOutcomeRecord::new(sets.outcome(), None, ids),
    };
    // Write-once: a resend fills an outcome the first attempt never wrote.
    let end_deadline = unban_end_deadline(deadline);
    if timeout_at(
        end_deadline.min(Instant::now() + UNBAN_STORAGE_TIMEOUT),
        record_event_outcome(state.repo.as_ref(), event_id, &record, turn),
    )
    .await
    .is_err()
    {
        tracing::error!(%event_id, outcome = record.outcome.as_str(),
            "event outcome recording deadline elapsed; admission evidence is retained");
    }
    turn.ensure()?;
    Ok(failure)
}

/// A `mode: corroborating` source must never create a mitigation by itself (ADR 021).
fn reject_corroborating_source(
    config: &crate::correlation::CorrelationConfig,
    source: &str,
    action: &str,
) -> Result<(), AppError> {
    if config.source_mode(source) != crate::correlation::SourceMode::Corroborating {
        return Ok(());
    }
    tracing::warn!(
        source = %source,
        action = %action_class(action),
        "rejected /v1/events from corroborating-only source"
    );
    Err(AppError(PrefixdError::InvalidRequest(format!(
        "source '{}' is configured as mode=corroborating and cannot post to /v1/events. Use POST /v1/signals/corroborator instead.",
        source
    ))))
}

/// Why a ban on a blackhole with transit providers changed nothing (ADR 029).
const ALREADY_COVERED: &str = "already covered";

/// One limit for all the refusal audits of a ban, written after it releases the
/// lifecycle mutex.
const REFUSAL_AUDIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Playbooks and correlation settings that were in force together.
type BanPolicy = (
    crate::config::Playbooks,
    crate::correlation::CorrelationConfig,
);

/// A retry must fit the entire selected step once, before any write (ADR 045 §4).
#[derive(Clone, Copy, Default)]
enum AdmissionAge {
    #[default]
    Untracked,
    Fresh(Timestamp),
    Retry(Timestamp),
}

impl AdmissionAge {
    fn check_step<M: std::borrow::Borrow<Mitigation>>(
        self,
        state: &AppState,
        decision: &crate::policy::PolicyDecision,
        owners: &[crate::error::Result<Option<M>>],
        now: Timestamp,
    ) -> crate::error::Result<()> {
        if let Self::Retry(_) = self {
            for (selected, owner) in decision.intents.iter().zip(owners) {
                let Ok(owner) = owner else { continue };
                let intent = &selected.intent;
                let action = owner
                    .as_ref()
                    .map_or(intent.action_type, |rule| rule.borrow().action_type);
                self.deadline(
                    state,
                    action,
                    now + jiff::SignedDuration::from_secs(intent.ttl_seconds.into()),
                )?;
            }
        }
        Ok(())
    }

    // Only writes of the checked step may spend processing time. An optional
    // renewal under a different playbook must still fit its own full TTL.
    fn checked_step(self) -> Self {
        match self {
            Self::Retry(received) => Self::Fresh(received),
            other => other,
        }
    }

    fn deadline(
        self,
        state: &AppState,
        action: ActionType,
        proposed: Timestamp,
    ) -> crate::error::Result<Timestamp> {
        let received = match self {
            Self::Untracked => return Ok(proposed),
            Self::Fresh(at) | Self::Retry(at) => at,
        };
        let ages = state.settings.timers.open_attack_max_age_seconds;
        let max_seconds = match action {
            ActionType::Police => ages.police,
            ActionType::Discard => ages.discard,
            ActionType::Blackhole | ActionType::Mark => return Ok(proposed),
        };
        let stop = received
            .checked_add(jiff::SignedDuration::from_secs(max_seconds.into()))
            .unwrap_or(Timestamp::MAX);
        if proposed > stop && matches!(self, Self::Retry(_)) {
            return Err(PrefixdError::GuardrailViolation(
                GuardrailError::AttackAgeExceeded {
                    action: action.as_str(),
                    max_seconds,
                },
            ));
        }
        Ok(proposed.min(stop))
    }

    fn apply(
        self,
        state: &AppState,
        rule: &mut Mitigation,
        ttl: u32,
        now: Timestamp,
        previous: Option<Timestamp>,
    ) -> crate::error::Result<()> {
        if matches!(self, Self::Untracked) {
            return Ok(());
        }
        let proposed = now + jiff::SignedDuration::from_secs(ttl.into());
        let deadline = self.deadline(state, rule.action_type, proposed)?;
        // A longer deadline from another holder stands.
        rule.expires_at = previous.map_or(deadline, |old| old.max(deadline));
        Ok(())
    }
}

/// What a ban did, for recording its outcome after any return.
#[derive(Default)]
struct BanTrace {
    age: AdmissionAge,
    event: Option<AttackEvent>,
    wait_until: Option<tokio::time::Instant>,
    waiting_for_withdrawal: bool,
    stored: bool,
    /// The guardrail label of a detector prefix refusal before storage.
    refusal: Option<String>,
    /// The first rule whose new row was committed and then retired locally,
    /// because the speaker refused its add.
    retired: Option<String>,
    /// Decides the whole ban, read once.
    policy: Option<Arc<BanPolicy>>,
    /// The pause state this ban was decided under.
    automation_revision: i64,
    /// A rule met a refusal that [`PrefixdError::spares_smaller_rule`] denies,
    /// also when another rule's refusal is the answer.
    renewal_denied: bool,
    /// The event was committed as `paused`; its answer stands like a committed
    /// mitigation's, and nothing writes another outcome.
    paused: bool,
    /// Set when a playbook observes and policy applies to the event.
    observing: Option<Observing>,
    outcome: Option<EventOutcomeRecord>,
    /// Rules of this ban that were refused, whatever the reason.
    rules_refused: u16,
    /// Written together after the lifecycle mutex is released.
    refusal_audits: Vec<crate::observability::AuditEntry>,
}

/// Handle ban action - create or extend mitigation, then record the outcome
/// of a stored event and audit any refusal.
pub(crate) async fn handle_ban(
    state: Arc<AppState>,
    grant: &crate::api::auth::SourceGrant,
    input: AttackEventInput,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    handle_ban_with_adapter(state, grant, input, BanMapping::Direct, &mut None).await
}

/// Scoring inputs captured before waiting for the lifecycle lock.
enum BanMapping<'a> {
    Direct,
    // The original action, before partial_block and alert become ban.
    FastNetMon(&'a str),
    Webhook(
        &'a crate::correlation::WebhookAdapter,
        &'a crate::correlation::CompiledAdapter,
    ),
}

impl BanMapping<'_> {
    fn matches(
        &self,
        config: &crate::correlation::CorrelationConfig,
        event: &AttackEvent,
        retry: bool,
    ) -> bool {
        match self {
            Self::Direct => true,
            // A retry uses the stored score, not the resend's mapping. The
            // original adapter settings are not persisted with the event.
            _ if retry => false,
            Self::FastNetMon(action) => {
                event.confidence == Some(config.source_action_confidence(&event.source, action))
            }
            Self::Webhook(original, _) => config.webhook_adapters.iter().any(|current| {
                current.name == original.name
                    && current.confidence_inputs() == original.confidence_inputs()
            }),
        }
    }
}

async fn handle_ban_with_adapter(
    state: Arc<AppState>,
    grant: &crate::api::auth::SourceGrant,
    mut input: AttackEventInput,
    adapter: BanMapping<'_>,
    wait_until: &mut Option<tokio::time::Instant>,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    input.source = grant.source().to_string();
    // One turn for every rule of this event, begun before its first read.
    let turn = state.fence.begin_turn().map_err(AppError)?;
    let mut mitigation_guard = state.mitigation_lock.lock().await;
    turn.ensure().map_err(AppError)?;
    let mut input = AttackEvent::from_input(input.validated().map_err(AppError)?);
    let mut delay = std::time::Duration::from_millis(25);
    let (repo, mut trace, result) = loop {
        let repo = state
            .repo
            .clone()
            .for_lifecycle(crate::db::DbBudget::new(
                None,
                std::time::Duration::from_secs(1),
            ))
            .map_err(AppError)?;
        let mut trace = BanTrace {
            wait_until: *wait_until,
            ..Default::default()
        };
        let result = admit_ban(
            state.clone(),
            repo.as_ref(),
            grant,
            input,
            &adapter,
            &mut trace,
            &turn,
        )
        .await
        .map_err(|AppError(error)| AppError(ban_storage_error(error)));
        if !trace.waiting_for_withdrawal {
            break (repo, trace, result);
        }
        // A withdrawal needs this lock. Discard this read-only decision and
        // repeat dedup too: another sender may admit the event in the gap.
        input = trace.event.take().expect("pending owner has an event");
        drop(trace);
        drop(mitigation_guard);
        // Only the first pending owner starts the request's shared wait.
        let now = tokio::time::Instant::now();
        let deadline = *wait_until.get_or_insert_with(|| now + std::time::Duration::from_secs(3));
        tokio::time::sleep_until(deadline.min(now + delay)).await;
        delay = (delay * 2).min(std::time::Duration::from_millis(250));
        mitigation_guard = state.mitigation_lock.lock().await;
        turn.ensure().map_err(AppError)?;
    };
    let (Some(event), Some(policy)) = (&trace.event, &trace.policy) else {
        return result;
    };
    let error = result.as_ref().err().map(|AppError(error)| error);
    // Still under the lifecycle lock and inside the ban's database budget. The
    // refusal stands whatever happens here.
    let mut renewed = None;
    let mut unconfirmed = None;
    if let Some(error) = error
        && error.spares_smaller_rule()
        && !trace.renewal_denied
    {
        let actor = grant.creation_actor(trace.automation_revision);
        match renew_after_refusal(
            &state,
            repo.as_ref(),
            event,
            trace.age,
            policy,
            &actor,
            &turn,
        )
        .await
        {
            Ok(Some((rule, extension))) => {
                renewed = Some(rule);
                if let Some(observing) = &mut trace.observing {
                    observing.extended.push(extension);
                }
            }
            Ok(None) => {}
            Err(PrefixdError::ExtensionCommitUnknown(id)) => {
                tracing::warn!(event_id = %event.event_id, mitigation_id = %id,
                    "the renewal of a rule after a refused ban is unconfirmed");
                unconfirmed = Some(id);
            }
            Err(error) => {
                log_database_error(&error, "renewal after a refused ban");
                tracing::warn!(event_id = %event.event_id, error = %error.public_message(),
                    "no rule was renewed after a refused ban");
            }
        }
    }
    let mut record = match (trace.outcome.take(), error) {
        (Some(record), _) => Some(record),
        (None, Some(error)) => Some(EventOutcomeRecord::from_error(error, Vec::new())),
        (None, None) => None,
    };
    // Queued under the lifecycle lock, so queue order is decision order. A
    // paused ban, and a server error the detector sends again, decided nothing.
    if let (Some(observing), Some(record)) = (trace.observing.take(), &record)
        && !trace.paused
        && error.is_none_or(|error| !error.status_code().is_server_error())
    {
        let ban = ObservedBan {
            age: trace.age,
            event: observe::without_payload(event),
            // A prefix refusal keeps its own label, whatever its error.
            outcome: if trace.refusal.is_some() && record.outcome == EventOutcome::Failed {
                EventOutcome::GuardrailRejected
            } else {
                record.outcome
            },
            // With the rule kept after the refusal of a larger playbook's.
            mitigation_ids: (record.outcome_mitigation_ids.iter().copied())
                .chain(
                    renewed
                        .as_ref()
                        .and_then(|rule| rule["mitigation_id"].as_str()?.parse::<Uuid>().ok()),
                )
                .collect(),
            observing,
        };
        state.observer.queue_ban(turn.clone(), ban);
    }
    let mut notify_not_owned = false;
    if trace.stored {
        if let Some(record) = &mut record {
            record.rules_refused = trace.rules_refused;
            if let Some(reason) = &mut record.outcome_reason {
                if let Some(rule) = &renewed {
                    let id = rule["mitigation_id"].as_str().unwrap_or_default();
                    reason.push_str(&format!("; renewed {id} instead"));
                } else if let Some(id) = unconfirmed {
                    reason.push_str(&format!("; the renewal of {id} is unconfirmed"));
                }
            }
            if record_event_outcome(repo.as_ref(), event.event_id, record, &turn).await
                && record.outcome == EventOutcome::NotOwned
            {
                crate::observability::metrics::count_not_owned(&event.source);
                notify_not_owned = true;
            }
        }
    }
    drop(mitigation_guard);
    if notify_not_owned {
        state.alerting.read().await.notify_not_owned(event);
    }
    // A refusal before storage leaves no event row, so the detector may retry
    // the same event ID (ADR 033); the audit entry is its only record.
    if let Some(error) = error
        && let Some(mut entry) =
            build_refusal_audit(grant, event, error, trace.refusal.as_deref(), trace.stored)
    {
        if let Some(rule) = &renewed {
            entry.details["renewed"] = rule.clone();
        } else if let Some(id) = unconfirmed {
            entry.details["renewal_unconfirmed"] = serde_json::json!(id);
        }
        trace.refusal_audits.push(entry);
    }
    write_refusal_audits(
        &state,
        event.event_id,
        &trace.refusal_audits,
        &turn,
        tokio::time::Instant::now() + REFUSAL_AUDIT_TIMEOUT,
    )
    .await;
    // A committed mitigation, also one already retired, and a committed paused
    // event keep their answer whatever happens to the fence. A refusal, or a
    // decision to do nothing, read in a turn that ended is not this controller's
    // to give: the detector resends it to the active one.
    let undecided = match &result {
        Ok((_, Json(response))) => {
            response.mitigation_ids.is_empty()
                && !trace.paused
                && !matches!(
                    response.status.as_str(),
                    "outgoing_only" | "attack_already_ended"
                )
        }
        Err(AppError(error)) => {
            trace.retired.is_none()
                && (EventOutcome::of_refusal(error).is_some() || trace.refusal.is_some())
        }
    };
    if undecided {
        turn.ensure().map_err(AppError)?;
    }
    result.map_err(|AppError(error)| {
        AppError(match renewed {
            Some(renewed) => PrefixdError::RefusedAndRenewed {
                refusal: Box::new(error),
                renewed,
            },
            None => error,
        })
    })
}

fn ban_storage_error(error: PrefixdError) -> PrefixdError {
    storage_error(error, "detector ban")
}

/// Transient storage failures use 503 on ban and operator withdrawal. A row
/// that could not be decoded will not decode on retry.
pub(crate) fn storage_error(error: PrefixdError, context: &'static str) -> PrefixdError {
    log_database_error(&error, context);
    match error {
        PrefixdError::Database(sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. }) => {
            PrefixdError::Internal("a stored row could not be decoded; see controller logs".into())
        }
        PrefixdError::Database(_)
        | PrefixdError::ExtensionCommitUnknown(_)
        | PrefixdError::DatabaseBudgetExceeded => PrefixdError::StorageUnavailable,
        error => error,
    }
}

/// Classify each rejected chunk once, before ranking an all-failed request.
/// Only partial admissions also need per-chunk text for the detector.
fn destination_coverage(
    rules: &[EventRuleOutcome],
    errors: &[PrefixdError],
    reported: &[u16],
    omitted: Vec<u16>,
    admitted: bool,
) -> (Option<Box<PortCoverage>>, Option<String>) {
    use std::fmt::Write;

    if !rules.iter().any(|rule| !rule.scope.dst_ports.is_empty()) {
        return (None, None);
    }
    let mut gaps = Box::new(PortCoverage {
        omitted,
        port_zero_reported: reported.contains(&0),
        ..Default::default()
    });
    if errors.is_empty() && gaps.omitted.is_empty() && !gaps.port_zero_reported {
        return (Some(gaps), None);
    }
    let mut notice = admitted.then(|| String::from("destination ports: "));
    let mut refusals = errors.iter();
    for (index, rule) in rules.iter().enumerate() {
        let ports = &rule.scope.dst_ports;
        let status = match rule.outcome {
            RuleOutcome::Created => "created",
            RuleOutcome::Extended => "extended",
            RuleOutcome::Covered => "covered",
            RuleOutcome::Rejected => {
                let error = refusals.next().expect("one error per rejected rule");
                if error.status_code().is_server_error() {
                    gaps.unknown.extend_from_slice(ports);
                    // Preserve the detector warning and stored reason text.
                    "unconfirmed"
                } else {
                    gaps.refused.extend_from_slice(ports);
                    if matches!(error, PrefixdError::AutomationPaused) {
                        "paused"
                    } else {
                        "refused"
                    }
                }
            }
        };
        if let Some(text) = &mut notice {
            if index != 0 {
                text.push_str(", ");
            }
            write!(text, "{status} {ports:?}").expect("writing to a String cannot fail");
        }
    }
    if gaps.port_zero_reported
        && let Some(text) = &mut notice
    {
        if !text.ends_with(": ") {
            text.push_str("; ");
        }
        text.push_str(PORT_ZERO_NOTICE);
    }
    // Chunks contain distinct ports, at most eight across both lists. Move
    // each first report into place without changing the canonical warning.
    for group in [&mut gaps.refused, &mut gaps.unknown] {
        let mut remaining = group.as_mut_slice();
        for port in reported {
            if remaining.len() < 2 {
                break;
            }
            if let Some(index) = remaining.iter().position(|p| p == port) {
                remaining.swap(0, index);
                remaining = &mut remaining[1..];
            }
        }
    }
    (Some(gaps), notice)
}

const PORT_ZERO_NOTICE: &str = "Port 0 was reported (fragments or unknown ports); destination-port rules do not cover non-first fragments";

fn append_port_zero_gap(reason: &mut String, port_zero_reported: bool) {
    if port_zero_reported {
        if !reason.is_empty() {
            reason.push_str("; ");
        }
        reason.push_str(PORT_ZERO_NOTICE);
    }
}

fn append_omitted_ports(reason: &mut String, omitted: &[u16]) {
    use std::fmt::Write;

    if !omitted.is_empty() {
        write!(
            reason,
            "; destination ports omitted by policy (first {} distinct eligible ports only): {omitted:?}",
            crate::policy::MAX_DETECTOR_DESTINATIONS
        )
        .expect("writing to a String cannot fail");
    }
}

/// A resend cannot repair an unreadable row. Other server errors,
/// including new codes, request a retry.
fn retry_ingest(code: ApiErrorCode) -> bool {
    code.status().is_server_error() && code != ApiErrorCode::InternalError
}

/// The error a ban without an admitted rule answers: the first one that a resend
/// can overcome, then the first server error, then the first refusal.
fn ban_failure_rank(error: &PrefixdError) -> u8 {
    let code = error.code();
    if retry_ingest(code) {
        0
    } else if code.status().is_server_error() {
        1
    } else {
        2
    }
}

/// The audit entry for a guardrail or conflict refusal of a detector event;
/// other errors are not refusals. `label` is a detector prefix refusal's
/// guardrail reason.
fn build_refusal_audit(
    grant: &crate::api::auth::SourceGrant,
    event: &AttackEvent,
    error: &PrefixdError,
    label: Option<&str>,
    stored: bool,
) -> Option<crate::observability::AuditEntry> {
    let outcome = EventOutcome::of_refusal(error)
        .or(label.is_some().then_some(EventOutcome::GuardrailRejected))?;
    let guardrail = label.map_or_else(
        || match error {
            PrefixdError::GuardrailViolation(_) => guardrail_reason(error),
            PrefixdError::UnsupportedFlowSpecScope { .. } => "UnsupportedFlowSpecScope".into(),
            _ => "Conflict".into(),
        },
        str::to_string,
    );
    Some(crate::observability::AuditEntry::guardrail_rejected(
        event,
        (grant.actor_type(), grant.actor_id()),
        outcome.as_str(),
        &guardrail,
        &error.public_message(),
        stored,
    ))
}

/// Best effort, after the lifecycle mutex is released. No entry waits past
/// the one shared limit, not even for its COMMIT, so an entry reported here may
/// still have landed. A controller whose turn ended writes nothing.
async fn write_refusal_audits(
    state: &AppState,
    event_id: Uuid,
    entries: &[crate::observability::AuditEntry],
    turn: &Turn,
    deadline: tokio::time::Instant,
) {
    if entries.is_empty() || turn.ensure().is_err() {
        return;
    }
    let started = tokio::time::Instant::now();
    let deadline = deadline.min(started + REFUSAL_AUDIT_TIMEOUT);
    let mut written = 0;
    let write = async {
        let repo = state.repo.clone().for_lifecycle(crate::db::DbBudget::new(
            Some(started..deadline),
            std::time::Duration::ZERO,
        ))?;
        let mut failed = None;
        for entry in entries {
            turn.ensure()?;
            match repo.insert_audit(entry).await {
                Ok(()) => written += 1,
                Err(error) => failed = Some(error),
            }
        }
        failed.map_or(Ok(()), Err)
    };
    let error = match tokio::time::timeout_at(deadline, write).await {
        Ok(Ok(())) => return,
        Ok(Err(error)) => error.to_string(),
        Err(_) => "deadline elapsed during commit".to_string(),
    };
    tracing::warn!(%event_id, written, unconfirmed = entries.len() - written, %error,
        "refusal audit entries not confirmed");
}

/// Best effort: a failure is logged. Preparation uses the turn's finishing
/// reserve; COMMIT is never wrapped in a timeout (ADR 038). A controller whose
/// turn ended writes nothing; its caller checks the turn itself before answering.
async fn record_event_outcome(
    repo: &dyn crate::db::RepositoryTrait,
    event_id: Uuid,
    record: &EventOutcomeRecord,
    turn: &Turn,
) -> bool {
    if turn.ensure().is_err() {
        return false;
    }
    if let Err(error) = repo
        .record_event_outcome(event_id, record, Some(turn.held()))
        .await
    {
        tracing::error!(
            %event_id,
            outcome = record.outcome.as_str(),
            %error,
            "failed to record event outcome"
        );
        return false;
    }
    true
}

/// Commit this ban as `paused` and answer it. A failure leaves the answer
/// retryable: the event is never reported paused before its row is.
async fn finish_paused_ban(
    repo: &dyn crate::db::RepositoryTrait,
    event: &AttackEvent,
    trace: &mut BanTrace,
    turn: &Turn,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    repo.store_paused_ban(event, trace.stored, Some(turn.held()))
        .await
        .map_err(AppError)?;
    trace.paused = true;
    if !trace.stored {
        trace.stored = true;
        crate::observability::metrics::EVENTS_INGESTED
            .with_label_values(&[&event.source, &event.attack_vector().to_string()])
            .inc();
    }
    tracing::info!(event_id = %event.event_id, source = %event.source,
        "ban recorded as paused; automatic mitigations are paused at this POP");
    Ok((
        StatusCode::ACCEPTED,
        Json(EventResponse::new(
            event.event_id,
            event.external_event_id.clone(),
            "paused",
            None,
        )),
    ))
}

fn recorded_ban_answer(event: AttackEvent) -> (StatusCode, Json<EventResponse>) {
    let mut response = EventResponse::new(
        event.event_id,
        event.external_event_id,
        event.outcome.outcome.as_str(),
        None,
    );
    response.reason = event.outcome.outcome_reason;
    (StatusCode::ACCEPTED, Json(response))
}

async fn admit_ban(
    state: Arc<AppState>,
    repo: &dyn crate::db::RepositoryTrait,
    grant: &crate::api::auth::SourceGrant,
    input: AttackEvent,
    adapter: &BanMapping<'_>,
    trace: &mut BanTrace,
    turn: &Turn,
) -> Result<(StatusCode, Json<EventResponse>), AppError> {
    // Every ban path (single, batch, signal adapters) routes through here.
    // One policy snapshot per acquisition, including a recheck after a withdrawal.
    // Both guards at once, in the order reload takes them.
    let (snapshot, observers) = {
        let playbooks = state.playbooks.read().await;
        let correlation = state.correlation_config.read().await;
        // Observing playbooks do not exist for a ban: they never select, renew a
        // rule, also after a refusal, name a signal group or pass one (ADR 044).
        // The full list is kept only to record what they would have done.
        (
            Arc::new((playbooks.value.clone().enforced(), correlation.clone())),
            state.observer.reserve(&playbooks),
        )
    };
    trace.policy = Some(snapshot.clone());
    let (playbooks, correlation_config) = &*snapshot;
    reject_corroborating_source(correlation_config, &input.source, &input.action)?;
    state.verified_speaker_binding().map_err(AppError)?;
    // The pause state comes with the dedup lookup (ADR 039). An error here is
    // unknown, so nothing is stored and the detector resends.
    let mut input = input;
    let tracked = correlation_config.reports_end(&input.source)
        && input
            .external_event_id
            .as_deref()
            .is_some_and(|id| !id.is_empty());
    input.ingested_at = if tracked {
        state.clock.now()
    } else {
        Timestamp::now()
    };
    input.ban_admission_pop = Some(state.settings.pop.clone());
    let crate::db::BanAdmission {
        control: automation,
        previous,
        end,
        outgoing,
    } = repo
        .begin_ban_admission(&state.settings.pop, &input)
        .await
        .map_err(AppError)?;
    let retry = previous.is_some();
    let mut event = if let Some(event) = previous {
        if event
            .ban_admission_pop
            .as_deref()
            .is_some_and(|pop| pop != state.settings.pop)
        {
            return Err(AppError(PrefixdError::conflict(
                ConflictCause::WrongPop,
                "ban event belongs to another POP; retry on its original POP or use a new event ID for a separate admission",
            )));
        }
        if matches!(
            event.outcome.outcome,
            EventOutcome::OutgoingOnly | EventOutcome::AttackAlreadyEnded
        ) {
            return Ok(recorded_ban_answer(event));
        }
        if !event.recoverable() {
            crate::observability::metrics::EVENTS_REJECTED
                .with_label_values(&[input.source.as_str(), "duplicate"])
                .inc();
            return Err(AppError(PrefixdError::DuplicateEvent {
                detector_source: input.source.clone(),
                external_id: event.external_event_id.clone().unwrap_or_default(),
                outcome: Box::new(event.outcome),
            }));
        }
        if event.ban_admission_pop.is_none() {
            return Err(AppError(PrefixdError::conflict(
                ConflictCause::BanAdmissionUnknown,
                "historical ban admission outcome is unknown; inspect the event and mitigations before authorizing a new event ID",
            )));
        }
        // A retry cannot replace the original request's destination or policy inputs.
        trace.stored = true;
        event
    } else {
        let mut event = input;
        event.attack_mode = None;
        // ADR 045: without an ID, a replay could open the same attack forever.
        // An outgoing-only report and a paused ban below open none.
        if tracked {
            event.attack_mode = Some(state.settings.mode);
        }
        event
    };
    if tracked && event.attack_mode.is_some() {
        trace.age = if retry {
            AdmissionAge::Retry(event.ingested_at)
        } else {
            AdmissionAge::Fresh(event.ingested_at)
        };
    }
    trace.event = Some(event.clone());
    trace.automation_revision = automation.revision;

    let destination = validate_event_destination(&event.victim_ip).map_err(AppError)?;
    // Before the pause and every refusal, so that the row and the audit entry
    // name the customer of the first report (ADR 050). An inventory error stops
    // only a ban that goes on; a resend keeps the stored customer.
    let owner = crate::policy::resolve_inventory(
        &*state.inventory.read().await,
        &destination,
        &event.victim_ip,
    );
    if !retry {
        // Overwrites an earlier look at this report before a withdrawal wait.
        event.customer_id = match &owner {
            Ok((Some(context), _)) => Some(context.customer_id.clone()),
            _ => None,
        };
        if let Some(refused) = &mut trace.event {
            refused.customer_id = event.customer_id.clone();
        }
    }
    if automation.paused {
        if state.is_shutting_down() {
            return Err(AppError(PrefixdError::ShuttingDown));
        }
        return finish_paused_ban(repo, &event, trace, turn).await;
    }
    let is_prefix = EventScope::for_destination(&destination) == EventScope::Prefix;
    // Every prefix refusal before persistence is logged and counted like the
    // host path's guardrail refusals.
    let refusal = &mut trace.refusal;
    let mut refuse = |error: PrefixdError, reason: Option<&str>| {
        // Neither counted nor given by a controller whose turn ended. Every
        // error here is a refusal, also one that `Turn::refuse` would keep.
        match turn.ensure() {
            Err(ended) => AppError(ended),
            Ok(()) => refuse_prefix_event(&event.source, &event.victim_ip, error, reason, refusal),
        }
    };
    if is_prefix {
        crate::guardrails::check_detector_prefix(&state.settings.guardrails, &event.source)
            .map_err(|error| refuse(error, None))?;
    }
    let (context, is_owned) = owner.map_err(AppError)?;
    if is_prefix && !is_owned {
        return Err(refuse(
            PrefixdError::InvalidRequest(format!(
                "destination prefix {destination} must fit within one inventory customer prefix without conflicting ownership"
            )),
            Some("PrefixOwnership"),
        ));
    }
    if let Some(end) = end {
        if state.is_shutting_down() {
            return Err(AppError(PrefixdError::ShuttingDown));
        }
        event.already_ended();
        let unban = match end {
            crate::db::DetectorEnd::Paired(id) => Some(id),
            crate::db::DetectorEnd::Recorded => None,
        };
        let audit = crate::observability::AuditEntry::attack_already_ended(
            &event,
            (grant.actor_type(), grant.actor_id()),
            unban,
        );
        // Only this transaction may finalize the original row, including on error.
        trace.stored = false;
        repo.store_ended_ban(&event, retry, &audit, Some(turn.held()))
            .await
            .map_err(AppError)?;
        crate::observability::metrics::ATTACK_ALREADY_ENDED.inc();
        if !retry {
            crate::observability::metrics::EVENTS_INGESTED
                .with_label_values(&[&event.source, &event.vector])
                .inc();
        }
        return Ok(recorded_ban_answer(event));
    }
    trace.observing = observers.filter(|_| is_owned).and_then(|reserved| {
        let now = state.clock.now();
        Observing::begin(reserved, &event, context.as_ref(), correlation_config, now)
    });
    if let Some(reason) = outgoing {
        if state.is_shutting_down() {
            return Err(AppError(PrefixdError::ShuttingDown));
        }
        event.outcome = EventOutcomeRecord::new(EventOutcome::OutgoingOnly, Some(reason), vec![]);
        event.attack_mode = None;
        repo.insert_event_fenced(&event, Some(turn.held()))
            .await
            .map_err(AppError)?;
        crate::observability::metrics::OUTGOING_ONLY.inc();
        crate::observability::metrics::EVENTS_INGESTED
            .with_label_values(&[&event.source, &event.vector])
            .inc();
        state
            .alerting
            .read()
            .await
            .notify(crate::alerting::Alert::outgoing_only(
                &event,
                event.outcome.outcome_reason.as_deref().unwrap(),
            ));
        // The insert already committed the final outcome. Only observation remains.
        trace.outcome = Some(EventOutcomeRecord::new(
            EventOutcome::OutgoingOnly,
            None,
            vec![],
        ));
        return Ok(recorded_ban_answer(event));
    }
    let policy = PolicyEngine::for_detector(playbooks.clone(), &state.settings);
    // Up to the owner reads below, every refusal comes from what was read so far.
    turn.ensure().map_err(AppError)?;
    let mut decision = match policy.evaluate(&event, context.as_ref()) {
        Err(
            error @ PrefixdError::GuardrailViolation(
                GuardrailError::NoAllowedPorts
                | GuardrailError::TooManyPorts { .. }
                | GuardrailError::DestinationPortsRequired
                | GuardrailError::InvalidAction(_),
            ),
        ) => {
            crate::observability::metrics::EVENTS_REJECTED
                .with_label_values(&[event.source.as_str(), "guardrail"])
                .inc();
            let reason = match &error {
                PrefixdError::GuardrailViolation(GuardrailError::NoAllowedPorts) => {
                    "NoAllowedPorts"
                }
                PrefixdError::GuardrailViolation(GuardrailError::DestinationPortsRequired) => {
                    "DestinationPortsRequired"
                }
                PrefixdError::GuardrailViolation(GuardrailError::TooManyPorts { .. }) => {
                    "TooManyPorts"
                }
                _ => "InvalidAction",
            };
            crate::observability::metrics::GUARDRAIL_REJECTIONS
                .with_label_values(&[reason])
                .inc();
            tracing::warn!(error = %error, "policy rejected mitigation");
            return Err(AppError(error));
        }
        result => result,
    };
    if is_prefix
        && decision.as_ref().is_ok_and(|decision| {
            decision
                .intents
                .iter()
                .any(|selected| selected.intent.action_type == ActionType::Blackhole)
        })
    {
        return Err(refuse(
            PrefixdError::GuardrailViolation(GuardrailError::PrefixBlackholeNotAllowed),
            None,
        ));
    }
    let default_scope =
        crate::policy::apply_default_scope(&state.settings, &event, decision.as_mut().ok())
            .map_err(AppError)?;
    // Only allowlisted detectors reach a blackhole, whether it creates or extends (ADR 027).
    if let Ok(decision) = &decision
        && decision
            .intents
            .iter()
            .any(|selected| selected.intent.action_type == ActionType::Blackhole)
        && let Err(error) =
            crate::guardrails::check_detector_source(&state.settings.blackhole, &event.source)
    {
        crate::observability::metrics::EVENTS_REJECTED
            .with_label_values(&[event.source.as_str(), "guardrail"])
            .inc();
        crate::observability::metrics::GUARDRAIL_REJECTIONS
            .with_label_values(&["BlackholeSourceNotAllowed"])
            .inc();
        tracing::warn!(error = %error, "blackhole playbook refused for this source");
        return Err(AppError(error));
    }
    // Owners are checked per rule. When every rule is refused here, nothing is
    // stored, so the same detector event remains retryable.
    let mut owners = Vec::new();
    if let Ok(decision) = &decision {
        for selected in &decision.intents {
            let owner = rule_owner(&state, repo, &selected.intent).await;
            // Give a queued withdrawal a turn before storage or correlation.
            // After the wait, admit free siblings and report missing rules.
            if matches!(owner, Err(PrefixdError::BanAdmissionChanged))
                && trace
                    .wait_until
                    .is_none_or(|end| tokio::time::Instant::now() < end)
            {
                turn.ensure().map_err(AppError)?;
                trace.waiting_for_withdrawal = true;
                return Err(AppError(PrefixdError::BanAdmissionChanged));
            }
            owners.push(owner.map_err(ban_storage_error));
        }
        if owners.iter().all(Result::is_err) {
            // Every refusal has to qualify, not only the one that is answered.
            let mut refused = owners.iter().filter_map(|owner| owner.as_ref().err());
            trace.renewal_denied = refused.any(|error| !error.spares_smaller_rule());
            // With no admitted rule, a transient refusal must remain retryable.
            if let Some(error) = owners
                .drain(..)
                .filter_map(Result::err)
                .min_by_key(ban_failure_rank)
            {
                return Err(AppError(error));
            }
        }
        if is_owned && matches!(trace.age, AdmissionAge::Retry(_)) {
            let now = state.clock.now();
            if let Some(observing) = &mut trace.observing {
                observing.age_check_at = now;
            }
            if let Err(error) = trace.age.check_step(&state, decision, &owners, now) {
                crate::observability::metrics::GUARDRAIL_REJECTIONS
                    .with_label_values(&["AttackAgeExceeded"])
                    .inc();
                return Err(AppError(turn.refuse(error)));
            }
        }
    }

    let guardrails = Guardrails::with_timers(
        state.settings.guardrails.clone(),
        state.settings.quotas.clone(),
        &state.settings.timers,
    );
    let mut prefix_safelisted: Option<bool> = None;
    if is_prefix && let Ok(decision) = &decision {
        let safelisted = repo
            .is_safelisted(&event.victim_ip)
            .await
            .map_err(AppError)?;
        // Quotas refuse the whole event only when it extends nothing; otherwise
        // admission refuses each new rule on its own, so a full budget cannot
        // block the extension of a sibling rule (ADR 033 amendment).
        let extends = owners.iter().any(|owner| matches!(owner, Ok(Some(_))));
        for (selected, owner) in decision.intents.iter().zip(&owners) {
            let intent = &selected.intent;
            if intent.action_type == ActionType::Blackhole {
                continue;
            }
            if let Ok(Some(existing)) = owner {
                if existing.customer_id != intent.customer_id {
                    return Err(refuse(
                        PrefixdError::conflict(
                            ConflictCause::OwnershipChanged,
                            format!(
                                "prefix {} ownership changed before mitigation extension",
                                event.victim_ip
                            ),
                        ),
                        Some("PrefixOwnership"),
                    ));
                }
                guardrails
                    .validate_rule(intent, safelisted)
                    .map_err(|error| refuse(error, None))?;
                // Ownership is keyed by match, not action: never renew a saved
                // rule, such as a manual portless discard, that a detector
                // prefix event could not create.
                crate::guardrails::check_prefix_l4(existing.action_type, &existing.match_criteria)
                    .map_err(|error| refuse(error, None))?;
            } else if owner.is_ok() && extends {
                guardrails
                    .validate_rule(intent, safelisted)
                    .map_err(|error| refuse(error, None))?;
            } else if owner.is_ok() {
                guardrails
                    .validate(intent, repo, safelisted)
                    .await
                    .map_err(|error| refuse(error, None))?;
                guardrails
                    .validate_detector_prefix_quota(intent, repo)
                    .await
                    .map_err(|error| refuse(error, None))?;
            }
        }
        prefix_safelisted = Some(safelisted);
    }

    if !trace.stored {
        turn.ensure().map_err(AppError)?;
        repo.insert_event_fenced(&event, Some(turn.held()))
            .await
            .map_err(AppError)?;
        trace.stored = true;
        crate::observability::metrics::EVENTS_INGESTED
            .with_label_values(&[&event.source, &event.attack_vector().to_string()])
            .inc();
    }

    // Check if shutting down
    if state.is_shutting_down() {
        return Err(AppError(PrefixdError::ShuttingDown));
    }

    if !is_owned {
        tracing::warn!(victim_ip = %event.victim_ip, "event for unowned IP, skipping mitigation");
        trace.outcome = Some(EventOutcomeRecord::new(
            EventOutcome::NotOwned,
            Some("destination is not in the inventory".into()),
            Vec::new(),
        ));
        return Ok((
            StatusCode::ACCEPTED,
            Json(EventResponse::new(
                event.event_id,
                event.external_event_id.clone(),
                "accepted_no_mitigation",
                None,
            )),
        ));
    }

    // ── Correlation step ───────────────────────────────────────────────
    // If correlation.enabled, find/create a signal group and add the event.

    // The gate belongs to the playbook policy selected, after any fallback, so
    // the thresholds and the action always come from the same entry.
    let event_ports = event.top_dst_ports();
    let selected_name = decision
        .as_ref()
        .ok()
        .and_then(|decision| decision.intents.first())
        .map(|selected| selected.selection.playbook.as_str());
    let matching_playbook = selected_name.and_then(|name| {
        playbooks
            .playbooks
            .iter()
            .find(|playbook| playbook.name == name)
    });
    let playbook_override = matching_playbook.and_then(|p| p.correlation.as_ref());

    let mut admission_correlation = AdmissionCorrelation::Disabled;

    if correlation_config.enabled {
        use crate::correlation::CorrelationEngine;

        let vector_str = event.vector.clone();

        // Build primary dimensions from settings + inventory context
        let mut new_group = CorrelationEngine::create_group(
            &event.victim_ip,
            &vector_str,
            correlation_config.window_seconds,
        );
        new_group
            .primary_dimensions
            .add_pop(state.settings.pop.clone());
        if let Some(ctx) = context.as_ref() {
            new_group
                .primary_dimensions
                .add_customer(ctx.customer_id.clone());
            if let Some(sid) = ctx.service_id.as_ref() {
                new_group.primary_dimensions.add_service(sid.clone());
            }
            if let Some(interface) = ctx.interface.as_ref() {
                new_group
                    .primary_dimensions
                    .add_interface(interface.clone());
            }
        }
        // Remember the resolved playbook on the group so the corroborator
        // path (PR B) can re-resolve the override at recompute time.
        new_group.playbook_name = matching_playbook.map(|p| p.name.clone());
        turn.ensure().map_err(AppError)?;
        let group = repo
            .insert_signal_group(&new_group, Some(turn.held()))
            .await
            .map_err(AppError)?;

        // If we joined an existing group, union its stored dimensions with
        // this event's so that future corroborators can match on any primary
        // event's dimensions, not just the first one's.
        let mut group = group;
        let mut dims_changed = false;
        if let Some(ctx) = context.as_ref() {
            let before = group.primary_dimensions.clone();
            group
                .primary_dimensions
                .add_customer(ctx.customer_id.clone());
            if let Some(sid) = ctx.service_id.as_ref() {
                group.primary_dimensions.add_service(sid.clone());
            }
            if let Some(interface) = ctx.interface.as_ref() {
                group.primary_dimensions.add_interface(interface.clone());
            }
            group.primary_dimensions.add_pop(state.settings.pop.clone());
            dims_changed = before != group.primary_dimensions;
        }
        // Backfill playbook_name on existing groups created before PR B (or
        // before any primary event resolved a playbook). A group that already
        // passed stays unnamed: naming it would hand this playbook that pass.
        // update_signal_group applies the same rule to the stored row.
        let playbook_changed = group.playbook_name.is_none()
            && !group.corroboration_met
            && matching_playbook.is_some();
        if playbook_changed {
            group.playbook_name = matching_playbook.map(|p| p.name.clone());
        }
        let half_life = correlation_config.effective_decay_half_life(playbook_override);
        if dims_changed || playbook_changed {
            turn.ensure().map_err(AppError)?;
            repo.update_signal_group(
                &group,
                crate::db::GroupRefresh::Members(half_life),
                Some(turn.held()),
            )
            .await
            .map_err(AppError)?;
        }

        let is_new_group = group.group_id == new_group.group_id;
        if is_new_group {
            crate::observability::metrics::SIGNAL_GROUPS_TOTAL
                .with_label_values(&["open", &vector_str])
                .inc();
        }

        // Add event to the group
        let source_weight = correlation_config.source_weight(&event.source);
        turn.ensure().map_err(AppError)?;
        let _ = repo
            .add_event_to_group(
                group.group_id,
                event.event_id,
                source_weight,
                Some(turn.held()),
            )
            .await
            .map_err(AppError)?;

        // Drain any cached corroborating signals whose dimensions match this
        // event's dimensions and vector. Attach them all to the group and
        // record the back-references in one transaction (ADR 038).
        let matches = unattached_corroborators(
            &state,
            repo,
            &event,
            context.as_ref(),
            correlation_config,
            Some(group.group_id),
        )
        .await
        .map_err(AppError)?;
        if !matches.is_empty() {
            turn.ensure().map_err(AppError)?;
            let attached = repo
                .attach_corroborators_to_group(group.group_id, &matches, Some(turn.held()))
                .await
                .map_err(AppError)?;
            for source in attached {
                crate::observability::metrics::CORROBORATOR_ATTACHED_TOTAL
                    .with_label_values(&[&source])
                    .inc();
            }
        }

        // Recompute derived confidence from all events in group
        let group_events = repo
            .list_signal_group_events(group.group_id)
            .await
            .map_err(AppError)?;

        let confidence_triples: Arc<Vec<crate::correlation::ConfidenceTriple>> = Arc::new(
            group_events
                .iter()
                .map(|ge| (ge.confidence, ge.source_weight, ge.ingested_at))
                .collect(),
        );
        let gate_at = jiff::Timestamp::now();
        let derived_confidence = CorrelationEngine::compute_derived_confidence_decayed(
            &confidence_triples,
            gate_at,
            half_life,
        );

        let source_names: Vec<String> = group_events
            .iter()
            .filter_map(|ge| ge.source.clone())
            .collect();
        let source_count = CorrelationEngine::count_distinct_sources(&source_names);
        if let Some(observing) = &mut trace.observing {
            observing.evidence = Some(Evidence::new(&confidence_triples, source_count, gate_at));
        }

        // Only the group's own policy can reuse or replace its pass (ADR 022).
        let fingerprint = (group.playbook_name.as_deref() == selected_name)
            .then(|| crate::correlation::pass_fingerprint(correlation_config, matching_playbook));
        let sticky = fingerprint
            .as_ref()
            .is_some_and(|key| group.passed_under(key));
        let corroboration_met = sticky
            || CorrelationEngine::check_corroboration(
                source_count,
                derived_confidence,
                correlation_config,
                playbook_override,
            );

        // Update group in DB
        let mut updated_group = group.clone();
        updated_group.derived_confidence = derived_confidence;
        updated_group.source_count = source_count;
        turn.ensure().map_err(AppError)?;
        if let Some(key) = fingerprint.filter(|_| {
            corroboration_met && !sticky && adapter.matches(correlation_config, &event, retry)
        }) {
            // A pause that committed since the first read keeps the group open.
            let gate = crate::domain::AutomationGate {
                pop: &state.settings.pop,
                revision: Some(automation.revision),
            };
            match repo
                .corroborate_signal_group(
                    &updated_group,
                    half_life,
                    &key,
                    &[gate],
                    false,
                    Some(turn.held()),
                )
                .await
            {
                Err(PrefixdError::AutomationPaused) => {
                    return finish_paused_ban(repo, &event, trace, turn).await;
                }
                result => result.map_err(AppError)?,
            }
        } else {
            repo.update_signal_group(
                &updated_group,
                crate::db::GroupRefresh::Members(half_life),
                Some(turn.held()),
            )
            .await
            .map_err(AppError)?;
        }

        // Record correlation metrics
        crate::observability::metrics::CORRELATION_CONFIDENCE
            .with_label_values(&[&vector_str])
            .observe(derived_confidence as f64);

        if !corroboration_met {
            // Retries must describe the stored event, even if the resend changed.
            let score = if event.confidence.is_some() {
                ConfidenceInput::Present
            } else if let BanMapping::Webhook(_, mapping) = adapter
                && event
                    .raw_details
                    .as_ref()
                    .and_then(|node| mapping.confidence_value(node).ok().flatten())
                    .is_some_and(|value| !value.is_null())
            {
                ConfidenceInput::Unusable
            } else {
                ConfidenceInput::Missing
            };
            let reason = corroboration_reason(
                score,
                derived_confidence,
                correlation_config.effective_confidence_threshold(playbook_override),
                source_count as u32,
                correlation_config.effective_min_sources(playbook_override),
            );
            // Without a size floor, no smaller size selects another playbook.
            let sized = playbooks.playbooks.iter().any(|playbook| {
                let wanted = &playbook.match_criteria;
                wanted.min_pps.or(wanted.min_bps).is_some()
            });
            if sized
                && !is_prefix
                && let Some(waiting) = selected_name
                && owners.iter().all(Result::is_ok)
            {
                let select = |copy: &AttackEvent| {
                    select_one(&policy, copy, context.as_ref(), &default_scope)
                };
                // The waiting playbook just failed and gets no second reading.
                let passes = |playbook: &crate::config::Playbook| {
                    playbook.name != waiting
                        && passes_fresh(
                            correlation_config,
                            playbook,
                            source_count,
                            &confidence_triples,
                            Timestamp::now(),
                        )
                };
                let actor = grant.creation_actor(automation.revision);
                let candidates = live_rules(&state, repo, &event)
                    .await
                    .map_err(|error| AppError(turn.refuse(error)))?;
                match renew_earned_rule(
                    &state,
                    repo,
                    &event,
                    trace.age,
                    playbooks,
                    candidates,
                    select,
                    Some(passes),
                    Some(event.event_id),
                    &guardrails,
                    &actor,
                    turn,
                )
                .await
                {
                    Ok(Some((rule, extension, earned, omitted))) => {
                        if let Some(observing) = &mut trace.observing {
                            observing.extended.push(extension);
                        }
                        let unmet = reason.trim_start_matches("No mitigation: ");
                        let reason = format!(
                            "playbook {} is waiting for corroboration: {unmet} Renewed {} under playbook {}.",
                            waiting.escape_debug(),
                            rule.mitigation_id,
                            earned.escape_debug()
                        );
                        return Ok(finish_renewed_ban(
                            &state, &event, &rule, reason, omitted, trace,
                        ));
                    }
                    Ok(None) => {}
                    Err(PrefixdError::AutomationPaused) => {
                        return finish_paused_ban(repo, &event, trace, turn).await;
                    }
                    Err(error) => return Err(AppError(turn.refuse(error))),
                }
            }
            tracing::info!(
                group_id = %group.group_id,
                source_count = source_count,
                derived_confidence = derived_confidence,
                "signal recorded, corroboration not met — no mitigation"
            );
            let outcome = EventOutcome::AwaitingCorroboration;
            let mut response = EventResponse::new(
                event.event_id,
                event.external_event_id.clone(),
                outcome.as_str(),
                None,
            );
            response.reason = Some(reason.clone());
            trace.outcome = Some(EventOutcomeRecord::new(outcome, Some(reason), Vec::new()));
            return Ok((StatusCode::ACCEPTED, Json(response)));
        }

        // Corroboration met — proceed to create mitigation
        crate::observability::metrics::CORROBORATION_MET_TOTAL
            .with_label_values(&[&vector_str])
            .inc();
        crate::observability::metrics::SIGNAL_GROUP_SOURCES
            .with_label_values(&[&vector_str])
            .observe(source_count as f64);

        // The record is copied into every rule, so it names a bounded number
        // of sources, first seen first.
        let unique_sources: Vec<String> = {
            let mut seen = std::collections::HashSet::new();
            source_names
                .into_iter()
                .filter(|s| seen.insert(s.clone()))
                .take(crate::domain::MAX_RECORDED_SOURCES)
                .collect()
        };

        // One entry per source, its strongest event, so a chatty detector
        // cannot crowd the others out of the explanation.
        let mut contributions: Vec<crate::correlation::SourceContribution> = Vec::new();
        let mut by_source = std::collections::HashMap::new();
        for ge in &group_events {
            let conf = ge.confidence.unwrap_or(0.0);
            let contribution = crate::correlation::SourceContribution {
                source: ge.source.clone().unwrap_or_default(),
                confidence: conf,
                weight: ge.source_weight,
                weighted_confidence: conf * ge.source_weight,
            };
            match by_source.entry(contribution.source.clone()) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(contributions.len());
                    contributions.push(contribution);
                }
                std::collections::hash_map::Entry::Occupied(slot) => {
                    let kept = &mut contributions[*slot.get()];
                    if contribution.weighted_confidence > kept.weighted_confidence {
                        *kept = contribution;
                    }
                }
            }
        }

        // This event passed, whether or not its pass is the group's.
        updated_group.corroboration_met = true;
        let explanation = CorrelationEngine::compute_explanation(
            &updated_group,
            contributions,
            correlation_config,
            playbook_override,
        );

        admission_correlation = AdmissionCorrelation::Recorded {
            signal_group_id: group.group_id,
            min_sources: correlation_config.effective_min_sources(playbook_override),
            confidence_threshold: correlation_config
                .effective_confidence_threshold(playbook_override),
            derived_confidence,
            source_count,
            contributing_sources: unique_sources,
            explanation: explanation.explanation,
            // Named only when the override sets a threshold; a decay-only
            // or empty override leaves both gate thresholds global.
            gate_playbook: playbook_override
                .filter(|o| o.min_sources.is_some() || o.confidence_threshold.is_some())
                .and(matching_playbook)
                .map(|playbook| playbook.name.clone()),
        };

        tracing::info!(
            group_id = %group.group_id,
            source_count = source_count,
            derived_confidence = derived_confidence,
            "corroboration met, creating mitigation"
        );
    }

    // ── Policy evaluation ──────────────────────────────────────────────

    let decision = match decision {
        Ok(decision) => decision,
        Err(e) => {
            tracing::warn!(error = %e, "policy evaluation failed");
            // The 202 `accepted_no_playbook` response predates outcomes and is
            // kept; the recorded outcome says what actually happened.
            if matches!(e, PrefixdError::NoPlaybookFound(_)) {
                trace.outcome = Some(EventOutcomeRecord::new(
                    EventOutcome::NoPlaybook,
                    Some(e.public_message()),
                    Vec::new(),
                ));
            } else {
                trace.outcome = Some(EventOutcomeRecord::from_error(&e, Vec::new()));
                if let Some(entry) = build_refusal_audit(grant, &event, &e, None, true) {
                    trace.refusal_audits.push(entry);
                }
            }
            return Ok((
                StatusCode::ACCEPTED,
                Json(EventResponse::new(
                    event.event_id,
                    event.external_event_id.clone(),
                    "accepted_no_playbook",
                    None,
                )),
            ));
        }
    };

    let is_safelisted = match prefix_safelisted {
        Some(value) => value,
        None => repo
            .is_safelisted(&event.victim_ip)
            .await
            .map_err(AppError)?,
    };
    let actor = grant.creation_actor(automation.revision);

    // Each rule is admitted on its own, in policy priority order (ADR 028): every
    // admitted rule is narrower than the all-UDP alternative and stands alone.
    let mut rules = Vec::with_capacity(decision.intents.len());
    let mut errors = Vec::new();
    let mut created_any = false;
    let mut extended_any = false;
    let mut adds = EventAdds::default();
    let write_age = trace.age.checked_step();
    if let Some(observing) = &mut trace.observing {
        observing.at = state.clock.now();
    }
    for (selected, owner) in decision.intents.into_iter().zip(owners) {
        let crate::policy::SelectedIntent { intent, selection } = selected;
        let scope = intent.match_criteria.clone();
        let scope_hash = scope.scope_hash_for(intent.action_type);
        let action_type = intent.action_type;
        let extending = matches!(owner, Ok(Some(_)));
        let admitted = async {
            turn.ensure()?;
            if let Some(mut existing) = owner? {
                let expected = existing.clone();
                if is_prefix {
                    if existing.customer_id != intent.customer_id {
                        return Err(PrefixdError::conflict(
                            ConflictCause::OwnershipChanged,
                            "prefix ownership changed before mitigation extension",
                        ));
                    }
                    guardrails.validate_rule(&intent, is_safelisted)?;
                } else if is_safelisted {
                    return Err(crate::domain::extension_safelisted(
                        &intent.match_criteria.dst_prefix,
                    ));
                }
                if existing.covers_ban(state.clock.now())? {
                    turn.ensure()?;
                    tracing::info!(
                        mitigation_id = %existing.mitigation_id,
                        "a blackhole with providers already covers this ban; unchanged"
                    );
                    return Ok(EventRuleOutcome {
                        outcome: RuleOutcome::Covered,
                        scope_hash: scope_hash.clone(),
                        scope: scope.clone(),
                        action_type: existing.action_type,
                        rate_bps: None,
                        quota_type: None,
                        mitigation_id: Some(existing.mitigation_id),
                        code: None,
                        reason: Some(ALREADY_COVERED.into()),
                        announcement_outcome: None,
                    });
                }
                extend_detector_rule(
                    &state,
                    &mut existing,
                    &intent,
                    event.event_id,
                    state.clock.now(),
                    write_age,
                )?;
                existing.deferred_by = None;
                if let Some(observing) = &mut trace.observing {
                    // Also right when the write fails: it undoes only what is stored.
                    observing.extended.push(Extension::of(&expected, &existing));
                }
                repo.extend_mitigation_for_event(
                    &expected,
                    &existing,
                    None,
                    &actor,
                    Some(turn.held()),
                )
                .await?;
                observe_extension(&state, &existing, turn);
                tracing::info!(
                    mitigation_id = %existing.mitigation_id,
                    "extended existing mitigation TTL"
                );
                return Ok(EventRuleOutcome {
                    outcome: RuleOutcome::Extended,
                    scope_hash: scope_hash.clone(),
                    scope: scope.clone(),
                    action_type: existing.action_type,
                    rate_bps: existing.action_params.rate_bps,
                    quota_type: None,
                    mitigation_id: Some(existing.mitigation_id),
                    code: None,
                    reason: existing
                        .policy_record()
                        .filter(|original| original.selection.playbook != selection.playbook)
                        .map(|original| {
                            format!(
                                "extended an owner admitted by playbook {}; this event selected {}",
                                original.selection.playbook.escape_debug(),
                                selection.playbook.escape_debug()
                            )
                        }),
                    announcement_outcome: None,
                });
            }

            let decision_record = || {
                Box::new(PolicyDecisionRecord {
                    version: DecisionVersion::V1,
                    selection,
                    correlation: admission_correlation.clone(),
                })
            };
            let (mitigation, announcement_outcome) = if intent.action_type == ActionType::Blackhole
            {
                admit_detector_blackhole(
                    &state,
                    repo,
                    intent,
                    &actor,
                    decision.vector,
                    decision_record(),
                    turn,
                )
                .await?
            } else {
                if let Err(error) = guardrails.validate(&intent, repo, is_safelisted).await {
                    // Nothing is committed for this rule yet.
                    turn.ensure()?;
                    if matches!(error, PrefixdError::GuardrailViolation(_)) {
                        let reason = guardrail_reason(&error);
                        crate::observability::metrics::GUARDRAIL_REJECTIONS
                            .with_label_values(&[&reason])
                            .inc();
                        tracing::warn!(error = %error, "guardrail rejected mitigation");
                    }
                    return Err(error);
                }

                let now = state.clock.now();
                let ttl = intent.ttl_seconds;
                let mut mitigation = Mitigation::from_intent_at(
                    intent,
                    event.victim_ip.clone(),
                    decision.vector,
                    now,
                );
                write_age.apply(&state, &mut mitigation, ttl, now, None)?;
                crate::guardrails::validate_total_lifetime(
                    mitigation.expires_at - mitigation.created_at,
                    state.settings.guardrails.max_lifetime_seconds,
                )?;
                mitigation.record_policy(decision_record());
                let announcement_outcome = persist_new_mitigation(
                    &state,
                    repo,
                    &mut mitigation,
                    &actor,
                    turn,
                    None,
                    Some(&mut adds),
                )
                .await?;
                (mitigation, announcement_outcome)
            };

            // Build response with optional correlation context
            let mut mit_response = MitigationResponse::from(&mitigation);
            mit_response.correlation =
                CorrelationContext::at_admission(&admission_correlation, true);
            publish_mitigation_created(&state, &mitigation, &actor, mit_response, turn).await;
            tracing::info!(
                mitigation_id = %mitigation.mitigation_id,
                victim_ip = %mitigation.victim_ip,
                action = %mitigation.action_type,
                signal_group_id = ?mitigation.signal_group_id,
                "created mitigation"
            );
            Ok(EventRuleOutcome {
                outcome: RuleOutcome::Created,
                scope_hash: scope_hash.clone(),
                scope: scope.clone(),
                action_type,
                rate_bps: mitigation.action_params.rate_bps,
                quota_type: None,
                mitigation_id: Some(mitigation.mitigation_id),
                code: None,
                reason: None,
                announcement_outcome,
            })
        }
        .await;
        match admitted {
            Ok(outcome) => {
                created_any |= matches!(outcome.outcome, RuleOutcome::Created);
                extended_any |= matches!(outcome.outcome, RuleOutcome::Extended);
                rules.push(outcome);
            }
            Err(error) => {
                let error = ban_storage_error(turn.refuse(error));
                trace.renewal_denied |= !error.spares_smaller_rule();
                if let PrefixdError::RetiredAtAdmission(message) = &error {
                    trace.retired.get_or_insert_with(|| message.clone());
                }
                let public_reason = error.public_message();
                if matches!(
                    error,
                    PrefixdError::GuardrailViolation(GuardrailError::LifetimeCapExceeded { .. })
                ) {
                    crate::observability::metrics::GUARDRAIL_REJECTIONS
                        .with_label_values(&["LifetimeCapExceeded"])
                        .inc();
                }
                // A new rule counts its own refusal.
                if let PrefixdError::GuardrailViolation(
                    violation @ GuardrailError::Safelisted { .. },
                ) = &error
                    && extending
                {
                    let reason = if action_type == ActionType::Blackhole {
                        blackhole_rejection_reason(violation).into()
                    } else {
                        guardrail_reason(&error)
                    };
                    crate::observability::metrics::GUARDRAIL_REJECTIONS
                        .with_label_values(&[&reason])
                        .inc();
                    tracing::warn!(error = %error, "guardrail rejected mitigation extension");
                }
                let quota_type =
                    if let PrefixdError::GuardrailViolation(GuardrailError::QuotaExceeded {
                        quota_type,
                        current,
                        max,
                    }) = &error
                    {
                        let rule_kind = if scope.fragment.is_some() {
                            "fragment"
                        } else if !scope.src_ports.is_empty() {
                            "source_ports"
                        } else {
                            "other"
                        };
                        let action_label = action_type.to_string();
                        crate::observability::metrics::EVENT_RULE_QUOTA_REJECTIONS
                            .with_label_values(&[
                                quota_type.as_str(),
                                rule_kind,
                                action_label.as_str(),
                            ])
                            .inc();
                        let entry = crate::observability::AuditEntry::new(
                            crate::observability::ActorType::Detector,
                            Some(event.source.clone()),
                            "reject_rule",
                            Some("event"),
                            Some(event.event_id.to_string()),
                            serde_json::json!({
                                "pop": state.settings.pop,
                                "scope_hash": scope_hash,
                                "scope": scope,
                                "action_type": action_type,
                                "quota_type": quota_type,
                                "current": current,
                                "max": max,
                                "reason": public_reason.clone(),
                            }),
                        );
                        trace.refusal_audits.push(entry);
                        Some(quota_type.clone())
                    } else {
                        None
                    };
                rules.push(EventRuleOutcome {
                    outcome: RuleOutcome::Rejected,
                    scope_hash,
                    scope,
                    action_type,
                    rate_bps: None,
                    quota_type,
                    mitigation_id: None,
                    code: Some(error.code()),
                    reason: Some(public_reason),
                    announcement_outcome: None,
                });
                errors.push(error);
            }
        }
    }

    // Policy makes at most a handful of rules.
    trace.rules_refused = errors.len() as u16;
    let mitigation_ids: Vec<Uuid> = rules.iter().filter_map(|rule| rule.mitigation_id).collect();
    let (port_coverage, coverage_notice) = destination_coverage(
        &rules,
        &errors,
        &event_ports,
        decision.omitted_dst_ports,
        !mitigation_ids.is_empty(),
    );
    if mitigation_ids.is_empty() {
        // A pause committed during this ban and it admitted nothing. Any server
        // error keeps the event retryable instead: the resend is stored as paused.
        if trace.retired.is_none()
            && errors
                .iter()
                .any(|error| matches!(error, PrefixdError::AutomationPaused))
            && !errors
                .iter()
                .any(|error| error.status_code().is_server_error())
        {
            return finish_paused_ban(repo, &event, trace, turn).await;
        }
        // A later transient failure cannot be hidden by a permanent first refusal.
        let error = errors
            .into_iter()
            .min_by_key(ban_failure_rank)
            .unwrap_or_else(|| PrefixdError::Internal("policy produced no rules".into()));
        // The turn ended, the pause state changed, or the selected row changed
        // before a later rule. Each would say that nothing was committed, or ask
        // for a resend, but the retired row already uses up the event ID.
        let error = match (error, &trace.retired) {
            (
                PrefixdError::Standby
                | PrefixdError::FenceLost
                | PrefixdError::AutomationPaused
                | PrefixdError::AutomationChanged
                | PrefixdError::BanAdmissionChanged,
                Some(message),
            ) => PrefixdError::RetiredAtAdmission(message.clone()),
            (error, _) => error,
        };
        if matches!(error, PrefixdError::GuardrailViolation(_)) {
            crate::observability::metrics::EVENTS_REJECTED
                .with_label_values(&[event.source.as_str(), "guardrail"])
                .inc();
        }
        if let Some(gaps) = port_coverage {
            let mut record = EventOutcomeRecord::from_error(&error, Vec::new());
            append_omitted_ports(record.outcome_reason.get_or_insert_default(), &gaps.omitted);
            append_port_zero_gap(
                record.outcome_reason.get_or_insert_default(),
                gaps.port_zero_reported,
            );
            record.port_coverage = Some(gaps);
            trace.outcome = Some(record);
        }
        return Err(AppError(error));
    }

    // Rules a pause refused after an earlier one committed. Not a failure, so
    // they get their own text (ADR 039 section 2).
    let is_paused = |error: &PrefixdError| matches!(error, PrefixdError::AutomationPaused);
    let paused = errors.iter().filter(|error| is_paused(error)).count();
    let first_reason = errors
        .iter()
        .find(|error| !is_paused(error))
        .and_then(|error| EventOutcomeRecord::from_error(error, Vec::new()).outcome_reason);
    // Only failures on this side. What a quota or guardrail refused is policy,
    // and nobody should create it by hand.
    let causes: Vec<String> = errors
        .iter()
        .filter(|error| error.status_code().is_server_error())
        .map(PrefixdError::public_message)
        .collect();
    let missing_rules = causes.len();
    let mut warning = if missing_rules > 0 {
        // An event without an ID has no duplicate, so its resend is admitted.
        let remedy = if event.external_event_id.is_some() {
            "the missing rules are not created by a resend of the same event; create them by hand or send a new event ID"
        } else {
            "create them by hand or send the event again"
        };
        // "Confirmed", because a rule whose COMMIT reply was lost may exist.
        let notice =
            format!("{missing_rules} rule(s) not confirmed as created or extended; {remedy}");
        tracing::warn!(
            event_id = %event.event_id,
            admitted_mitigation_ids = ?mitigation_ids,
            missing_rules,
            ?causes,
            "partial ban admission after a server error: {notice}"
        );
        Some(notice)
    } else {
        None
    };
    if paused > 0 {
        let remedy = if event.external_event_id.is_some() {
            "a resend of the same event does not create them; create them by hand, or send a new event ID after resume"
        } else {
            "create them by hand, or send the event again after resume"
        };
        let notice = format!(
            "{paused} rule(s) not created or extended because automatic mitigations were paused during this event; {remedy}"
        );
        tracing::info!(
            event_id = %event.event_id,
            admitted_mitigation_ids = ?mitigation_ids,
            "partial ban admission: {notice}"
        );
        warning = Some(match warning {
            Some(earlier) => format!("{earlier}; {notice}"),
            None => notice,
        });
    }
    if let (Some(mut coverage), Some(gaps)) = (coverage_notice, &port_coverage) {
        if let Some(notice) = warning {
            coverage.push_str("; ");
            coverage.push_str(&notice);
        }
        append_omitted_ports(&mut coverage, &gaps.omitted);
        warning = Some(coverage);
    }
    let mut outcome_reason = match (first_reason, &warning) {
        (Some(reason), Some(notice)) => Some(format!("{reason}; {notice}")),
        (reason, None) => reason,
        (None, notice) => notice.clone(),
    };

    for rule in &rules {
        if rule.outcome == RuleOutcome::Extended
            && let (Some(id), Some(reason)) = (rule.mitigation_id, &rule.reason)
        {
            use std::fmt::Write;
            let text = outcome_reason.get_or_insert_default();
            if !text.is_empty() {
                text.push_str("; ");
            }
            write!(text, "{id}: {reason}").unwrap();
        }
    }

    let mut record = EventOutcomeRecord::new(
        if state.is_dry_run() {
            EventOutcome::DryRun
        } else if created_any {
            EventOutcome::Mitigated
        } else if extended_any {
            EventOutcome::Extended
        } else {
            EventOutcome::Covered
        },
        outcome_reason,
        mitigation_ids.clone(),
    );
    record.port_coverage = port_coverage;
    trace.outcome = Some(record);

    if let (true, Some(group_id)) = (created_any, admission_correlation.signal_group_id()) {
        // A stale controller leaves the group open for the one that took over.
        if turn.ensure().is_ok() {
            match repo.get_signal_group(group_id).await {
                Ok(Some(mut group)) if turn.ensure().is_ok() => {
                    group.status = crate::correlation::SignalGroupStatus::Resolved;
                    if let Err(e) = repo
                        .update_signal_group(
                            &group,
                            crate::db::GroupRefresh::Members(0),
                            Some(turn.held()),
                        )
                        .await
                    {
                        tracing::warn!(error = %e, group_id = %group.group_id, "failed to mark signal group resolved");
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, %group_id, "failed to load signal group to mark resolved");
                }
            }
        }
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(EventResponse {
            announcement_outcome: rules.iter().find_map(|rule| rule.announcement_outcome),
            event_id: event.event_id,
            external_event_id: event.external_event_id.clone(),
            status: if created_any {
                "accepted"
            } else if extended_any {
                "extended"
            } else {
                "covered"
            }
            .to_string(),
            reason: (!created_any && !extended_any).then(|| ALREADY_COVERED.into()),
            mitigation_id: mitigation_ids.first().copied(),
            mitigation_ids,
            kept_mitigation_ids: Vec::new(),
            rules,
            warning,
        }),
    ))
}

/// Compute the same deadline for a live ban and an observing playbook.
/// A restart can leave a live rule under a playbook whose TTL now only warns.
fn extend_detector_rule(
    state: &AppState,
    rule: &mut Mitigation,
    intent: &MitigationIntent,
    event_id: Uuid,
    now: Timestamp,
    age: AdmissionAge,
) -> crate::error::Result<()> {
    if rule.action_type == ActionType::Blackhole {
        crate::guardrails::extend_blackhole(
            &state.settings.blackhole,
            rule,
            intent.ttl_seconds,
            event_id,
            now,
            intent.unban_hold_seconds,
        )?;
    } else {
        crate::guardrails::TtlBounds::from_timers(&state.settings.timers)
            .validate(intent.ttl_seconds)?;
        let previous = rule.expires_at;
        rule.extend_ttl(intent.ttl_seconds, event_id, now, intent.unban_hold_seconds);
        age.apply(state, rule, intent.ttl_seconds, now, Some(previous))?;
        if rule.expires_at > previous {
            crate::guardrails::validate_total_lifetime(
                rule.expires_at - rule.created_at,
                state.settings.guardrails.max_lifetime_seconds,
            )?;
        }
    }
    Ok(())
}

/// After an extension commits: raise the lease bound and tell the dashboard.
fn observe_extension(state: &AppState, extended: &Mitigation, turn: &Turn) {
    if let Some(lease) = state.lease.as_deref() {
        lease.observe_leased_write(extended);
    }
    if turn.ensure().is_ok() {
        let _ = state
            .ws_broadcast
            .send(crate::ws::WsMessage::MitigationUpdated {
                mitigation: MitigationResponse::from(extended),
            });
    }
}

/// Cached signals that a ban would add to its group: they match its dimensions
/// and vector and are not in `group` yet.
async fn unattached_corroborators(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    event: &AttackEvent,
    context: Option<&crate::config::IpContext>,
    config: &crate::correlation::CorrelationConfig,
    group: Option<Uuid>,
) -> crate::error::Result<Vec<crate::correlation::CorroboratingSignal>> {
    let mut dims = crate::correlation::EventDimensions::default();
    dims.add_pop(&state.settings.pop);
    if let Some(ctx) = context {
        dims.add_customer(ctx.customer_id.clone());
        if let Some(sid) = ctx.service_id.as_ref() {
            dims.add_service(sid.clone());
        }
        if let Some(interface) = ctx.interface.as_ref() {
            dims.add_interface(interface.clone());
        }
    }
    if dims.is_empty() {
        return Ok(Vec::new());
    }
    let mut matches = repo
        .find_matching_corroborators(&event.vector, &dims, Timestamp::now())
        .await?;
    matches.retain(|sig| {
        !group.is_some_and(|id| sig.attached_group_ids.contains(&id))
            && crate::correlation::CorrelationEngine::corroborator_matches_declared(
                sig,
                &event.vector,
                &dims,
                config.match_dimensions(&sig.source),
            )
    });
    Ok(matches)
}

/// Current policy for a copy of an event, when it is one rule.
fn select_one(
    policy: &PolicyEngine,
    copy: &AttackEvent,
    context: Option<&crate::config::IpContext>,
    scope: &Option<crate::domain::VpnScopeSnapshot>,
) -> Option<(crate::policy::SelectedIntent, Vec<u16>)> {
    let mut decision = policy.evaluate(copy, context).ok()?;
    let mut selected = decision.intents.pop()?;
    selected.intent.match_criteria.scope = scope.clone();
    let omitted = decision.omitted_dst_ports;
    decision.intents.is_empty().then_some((selected, omitted))
}

/// A playbook's own gate on this evidence: no sticky pass, nothing stored.
fn passes_fresh(
    config: &crate::correlation::CorrelationConfig,
    playbook: &crate::config::Playbook,
    source_count: i32,
    scores: &[crate::correlation::ConfidenceTriple],
    at: Timestamp,
) -> bool {
    use crate::correlation::CorrelationEngine;
    let gate = playbook.correlation.as_ref();
    let half_life = config.effective_decay_half_life(gate);
    let confidence = CorrelationEngine::compute_derived_confidence_decayed(scores, at, half_life);
    CorrelationEngine::check_corroboration(source_count, confidence, config, gate)
}

/// After a refusal of the rule this event selected: renew the smaller rule that
/// its source already has for the same attack, and describe it for the answer
/// and the audit. Reads the evidence a ban would have gathered, but stores no
/// event and touches no group. `None` wrote nothing.
async fn renew_after_refusal(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    event: &AttackEvent,
    age: AdmissionAge,
    (playbooks, correlation): &BanPolicy,
    actor: &crate::observability::CreationActor,
    turn: &Turn,
) -> crate::error::Result<Option<(serde_json::Value, Extension)>> {
    let destination = validate_event_destination(&event.victim_ip)?;
    if state.is_shutting_down() || EventScope::for_destination(&destination) == EventScope::Prefix {
        return Ok(None);
    }
    let candidates = live_rules(state, repo, event).await?;
    if candidates.is_empty() {
        return Ok(None);
    }
    let (context, _) = crate::policy::resolve_inventory(
        &*state.inventory.read().await,
        &destination,
        &event.victim_ip,
    )?;
    let policy = PolicyEngine::for_detector(playbooks.clone(), &state.settings);
    let scope = crate::policy::apply_default_scope(&state.settings, event, None)?;
    let mut sources = Vec::new();
    let mut scores = Vec::new();
    let mut cutoff = Timestamp::now();
    if correlation.enabled {
        // Signals first: one that joins the group meanwhile is then found twice,
        // never missed, and all of the evidence is from before the cutoff.
        let context = context.as_ref();
        let mut cached =
            unattached_corroborators(state, repo, event, context, correlation, None).await?;
        let group = repo
            .find_open_group(&event.victim_ip, &event.vector)
            .await?;
        let mut counted = std::collections::HashSet::new();
        if let Some(group) = &group {
            for found in repo.list_signal_group_events(group.group_id).await? {
                counted.insert(found.event_id);
                sources.extend(found.source);
                scores.push((found.confidence, found.source_weight, found.ingested_at));
            }
            // Once it was resolved or its window ended, a late member can still
            // join it, so the group has to be open after its members were read.
            let open = repo
                .find_open_group(&event.victim_ip, &event.vector)
                .await?;
            if open.is_none_or(|open| open.group_id != group.group_id) {
                return Ok(None);
            }
        }
        // By ID: a signal can lack the note that names its group, and a refusal
        // after correlation finds its event in the group already.
        cached.retain(|signal| !counted.contains(&signal.signal_id));
        cutoff = Timestamp::now();
        if cached.iter().any(|signal| signal.expires_at <= cutoff) {
            return Ok(None);
        }
        if !counted.contains(&event.event_id) {
            let weight = correlation.source_weight(&event.source);
            sources.push(event.source.clone());
            scores.push((event.confidence, weight, Some(event.ingested_at)));
        }
        for signal in cached {
            sources.push(signal.source);
            scores.push((signal.confidence, signal.weight, Some(signal.ingested_at)));
        }
    }
    let source_count = crate::correlation::CorrelationEngine::count_distinct_sources(&sources);
    let renewed = renew_earned_rule(
        state,
        repo,
        event,
        age,
        playbooks,
        candidates,
        |copy: &AttackEvent| select_one(&policy, copy, context.as_ref(), &scope),
        correlation
            .enabled
            .then_some(|playbook: &crate::config::Playbook| {
                passes_fresh(correlation, playbook, source_count, &scores, cutoff)
            }),
        None,
        &Guardrails::with_timers(
            state.settings.guardrails.clone(),
            state.settings.quotas.clone(),
            &state.settings.timers,
        ),
        actor,
        turn,
    )
    .await?;
    Ok(renewed.map(|(rule, extension, playbook, _)| {
        let answer = serde_json::json!({
            "mitigation_id": rule.mitigation_id,
            "action_type": rule.action_type,
            "rate_bps": rule.action_params.rate_bps,
            "expires_at": crate::time::rfc3339(rule.expires_at),
            "playbook": playbook,
        });
        (answer, extension)
    }))
}

/// The rules an event's source has for its victim, only while resolving the
/// rule's last event would still end it. Otherwise no alert owns the rule, and
/// renewals could outlive every alert. That is a matter of events and unbans, so
/// it holds with correlation off too.
async fn live_rules(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    event: &AttackEvent,
) -> crate::error::Result<Vec<Mitigation>> {
    repo.list_live_by_victim_and_source(
        &event.victim_ip,
        &state.settings.pop,
        &event.source,
        crate::db::LiveRules::Resolvable,
    )
    .await
}

/// While the selected playbook waits for corroboration or after its rule was
/// refused, renew at most one live police rule that this source created for the
/// same attack, if current policy would extend it for the same report with only
/// a smaller size. Never creates a rule. `passes` is the earning playbook's own
/// gate, `None` with correlation off: then no gate had to be passed either.
/// `waiting` is the stored event to link to the rule. `None` wrote nothing; the
/// extension has the rule's times before and after, the name is the playbook that earned
/// the rule, and the ports are the ones it omitted.
#[allow(
    clippy::too_many_arguments,
    reason = "private helper sharing admit_ban's resolved inputs"
)]
async fn renew_earned_rule(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    event: &AttackEvent,
    age: AdmissionAge,
    playbooks: &crate::config::Playbooks,
    candidates: Vec<Mitigation>,
    select: impl Fn(&AttackEvent) -> Option<(crate::policy::SelectedIntent, Vec<u16>)>,
    passes: Option<impl Fn(&crate::config::Playbook) -> bool>,
    waiting: Option<Uuid>,
    guardrails: &Guardrails,
    actor: &crate::observability::CreationActor,
    turn: &Turn,
) -> crate::error::Result<Option<(Mitigation, Extension, String, Vec<u16>)>> {
    let now = state.clock.now();
    let renewable = |rule: &Mitigation| {
        let record = rule.policy_record()?;
        // A retry may arrive after its rule ended: never renew a successor.
        if (passes.is_some() && record.correlation.signal_group_id().is_none())
            || record.selection.original_vector != event.attack_vector()
            || rule.deferred_by.is_some()
            || rule.expires_at <= now
            || rule.created_at > event.ingested_at
            || rule.is_dry_run_origin() != state.is_dry_run()
        {
            return None;
        }
        let earned = playbooks
            .playbooks
            .iter()
            .find(|playbook| playbook.name == record.selection.playbook)?;
        // The smallest sizes that still reach the floors, or zero without one.
        // Sizes only drop, so a copy that selects this playbook proves that the
        // event itself matches it. A size that was not sent stays absent.
        let lower = |actual: Option<i64>, floor: Option<u64>| {
            Some(actual?.min(i64::try_from(floor.unwrap_or(0)).ok()?))
        };
        let mut smaller = event.clone();
        smaller.pps = lower(event.pps, earned.match_criteria.min_pps);
        smaller.bps = lower(event.bps, earned.match_criteria.min_bps);
        let (crate::policy::SelectedIntent { intent, selection }, omitted) = select(&smaller)?;
        (selection.playbook == earned.name
            && selection.rule_index.is_none()
            && selection.effective_vector == rule.vector
            && intent.action_type == ActionType::Police
            && rule.action_type == intent.action_type
            && rule.action_params.rate_bps == intent.action_params.rate_bps
            && rule.action_params.dscp == intent.action_params.dscp
            && rule.match_criteria == intent.match_criteria
            && rule.customer_id == intent.customer_id
            && rule.service_id == intent.service_id
            && passes.as_ref().is_none_or(|passes| passes(earned)))
        .then(|| (intent, earned.name.clone(), omitted))
    };
    let Some((rule, (intent, earned, omitted))) = candidates
        .into_iter()
        .find_map(|rule| renewable(&rule).map(|found| (rule, found)))
    else {
        return Ok(None);
    };
    // Reconciliation does not withdraw host FlowSpec for a safelisted
    // destination, so an entry must stop the renewal here.
    let safelisted = repo.is_safelisted(&event.victim_ip).await?;
    if guardrails.validate_rule(&intent, safelisted).is_err() {
        return Ok(None);
    }
    match rule_owner(state, repo, &intent).await {
        Ok(Some(owner)) if owner == rule => {}
        // `BanAdmissionChanged` is a pending withdrawal here, not a lost race.
        Ok(_) | Err(PrefixdError::BanAdmissionChanged) => return Ok(None),
        Err(error) if error.status_code().is_server_error() => return Err(error),
        Err(_) => return Ok(None),
    }
    // The row keeps its last event, so a waiting alert never takes over the
    // episode whose resolution withdraws this rule.
    let mut renewed = rule.clone();
    let now = state.clock.now();
    renewed.extend_ttl(
        intent.ttl_seconds,
        rule.last_event_id,
        now,
        intent.unban_hold_seconds,
    );
    // This TTL belongs to a different playbook. Skipping its optional
    // renewal must not replace the selected playbook's answer.
    match age.apply(
        state,
        &mut renewed,
        intent.ttl_seconds,
        now,
        Some(rule.expires_at),
    ) {
        Err(PrefixdError::GuardrailViolation(GuardrailError::AttackAgeExceeded { .. })) => {
            crate::observability::metrics::GUARDRAIL_REJECTIONS
                .with_label_values(&["AttackAgeExceeded"])
                .inc();
            return Ok(None);
        }
        result => result?,
    }
    if renewed.expires_at > rule.expires_at
        && crate::guardrails::validate_total_lifetime(
            renewed.expires_at - renewed.created_at,
            state.settings.guardrails.max_lifetime_seconds,
        )
        .is_err()
    {
        return Ok(None);
    }
    turn.ensure()?;
    // Always an ID, so the write checks expiry, safelist and deferral again under
    // the row lock. A refused event is not linked to the rule it did not get.
    let linked = Some(waiting.unwrap_or(rule.last_event_id));
    repo.extend_mitigation_for_event(&rule, &renewed, linked, actor, Some(turn.held()))
        .await?;
    observe_extension(state, &renewed, turn);
    tracing::info!(
        mitigation_id = %renewed.mitigation_id,
        playbook = %earned,
        event_id = %event.event_id,
        expires_at = %renewed.expires_at,
        refused = waiting.is_none(),
        "renewed an earned rule while the selected playbook waits or was refused"
    );
    let extension = Extension::of(&rule, &renewed);
    Ok(Some((renewed, extension, earned, omitted)))
}

/// Answer and record a ban that only renewed an earned rule.
fn finish_renewed_ban(
    state: &AppState,
    event: &AttackEvent,
    rule: &Mitigation,
    reason: String,
    omitted: Vec<u16>,
    trace: &mut BanTrace,
) -> (StatusCode, Json<EventResponse>) {
    let outcome = if state.is_dry_run() {
        EventOutcome::DryRun
    } else {
        EventOutcome::Extended
    };
    let mut response = EventResponse::new(
        event.event_id,
        event.external_event_id.clone(),
        "extended",
        Some(rule.mitigation_id),
    );
    response.rules.push(EventRuleOutcome {
        outcome: RuleOutcome::Extended,
        scope_hash: rule.scope_hash.clone(),
        scope: rule.match_criteria.clone(),
        action_type: rule.action_type,
        rate_bps: rule.action_params.rate_bps,
        quota_type: None,
        mitigation_id: Some(rule.mitigation_id),
        code: None,
        reason: None,
        announcement_outcome: None,
    });
    let event_ports = event.top_dst_ports();
    let (coverage, notice) =
        destination_coverage(&response.rules, &[], &event_ports, omitted, true);
    let mut record =
        EventOutcomeRecord::new(outcome, Some(reason.clone()), vec![rule.mitigation_id]);
    if let (Some(mut notice), Some(gaps)) = (notice, &coverage) {
        append_omitted_ports(&mut notice, &gaps.omitted);
        record.outcome_reason = Some(format!("{reason} {notice}"));
        response.warning = Some(notice);
    }
    record.port_coverage = coverage;
    trace.outcome = Some(record);
    response.reason = Some(reason);
    (StatusCode::ACCEPTED, Json(response))
}

enum ConfidenceInput {
    Present,
    Missing,
    Unusable,
}

fn corroboration_reason(
    score: ConfidenceInput,
    confidence: f32,
    threshold: f32,
    sources: u32,
    min_sources: u32,
) -> String {
    use std::fmt::Write;

    let mut reason = String::from("No mitigation: ");
    match score {
        ConfidenceInput::Present => {}
        ConfidenceInput::Missing => reason.push_str("confidence not sent, counts as 0.0; "),
        ConfidenceInput::Unusable => {
            reason.push_str("mapped webhook score was unusable, counts as 0.0; ")
        }
    }
    let comparison = confidence.partial_cmp(&threshold);
    if comparison == Some(std::cmp::Ordering::Less) {
        // Fixed precision could print the same value on both sides of a near miss.
        write!(
            reason,
            "group confidence {confidence:?} is below the minimum {threshold:?}"
        )
        .expect("writing to a String cannot fail");
    } else if comparison.is_none() {
        // An unordered score fails the >= gate without being below the minimum.
        reason.push_str("group confidence could not be compared with the minimum");
    }
    if sources < min_sources {
        if matches!(comparison, None | Some(std::cmp::Ordering::Less)) {
            reason.push_str("; ");
        }
        let noun = if sources == 1 { "source" } else { "sources" };
        write!(reason, "{sources} distinct {noun}; minimum {min_sources}")
            .expect("writing to a String cannot fail");
    }
    reason.push('.');
    reason
}

/// The `prefixd_guardrail_rejections_total` reason for a guardrail error.
fn guardrail_reason(error: &PrefixdError) -> String {
    match error {
        PrefixdError::GuardrailViolation(g) => format!("{:?}", g)
            .split_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_string(),
        _ => "unknown".to_string(),
    }
}

/// Log and count a detector prefix event refused before persistence. Storage
/// failures pass through uncounted, as on the host path.
fn refuse_prefix_event(
    source: &str,
    destination: &str,
    error: PrefixdError,
    reason: Option<&str>,
    refusal: &mut Option<String>,
) -> AppError {
    let reason = match (reason, &error) {
        (Some(reason), _) => reason.to_string(),
        (None, PrefixdError::GuardrailViolation(_)) => guardrail_reason(&error),
        (None, _) => return AppError(error),
    };
    *refusal = Some(reason.clone());
    crate::observability::metrics::EVENTS_REJECTED
        .with_label_values(&[source, "guardrail"])
        .inc();
    crate::observability::metrics::GUARDRAIL_REJECTIONS
        .with_label_values(&[&reason])
        .inc();
    tracing::warn!(error = %error, source, destination, %reason, "detector prefix event refused");
    AppError(error)
}

fn detector_admission_error(error: PrefixdError) -> PrefixdError {
    match error {
        PrefixdError::PendingWithdrawal { .. } => PrefixdError::BanAdmissionChanged,
        other => other,
    }
}

/// The live mitigation a rule would extend, or why this rule cannot proceed.
async fn rule_owner(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    intent: &MitigationIntent,
) -> crate::error::Result<Option<Mitigation>> {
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
    .map_err(detector_admission_error)?;
    if let Some(owner) = &owner {
        check_rule_owner(state, owner)?;
    }
    Ok(owner)
}

/// Whether a detector may extend this live rule.
fn check_rule_owner(state: &AppState, owner: &Mitigation) -> crate::error::Result<()> {
    crate::guardrails::check_detector_extension_scope(owner)?;
    // Extending a simulation in enforced mode would leave the attack unmitigated.
    if owner.is_dry_run_origin() && !state.is_dry_run() {
        return Err(PrefixdError::conflict(
            ConflictCause::DryRunOwner,
            format!(
                "FlowSpec rule is owned by a dry-run simulation; retire it with {}",
                crate::domain::RETIRE_DRY_RUN_FLAG
            ),
        ));
    }
    if owner.action_type == ActionType::Mark {
        return Err(PrefixdError::conflict(
            ConflictCause::ManualMarking,
            "manual marking intent cannot be extended by a detector",
        ));
    }
    if owner.action_type != ActionType::Blackhole {
        (FlowSpecAction {
            dscp: owner.action_params.dscp,
            action_type: owner.action_type,
            rate_bps: owner.action_params.rate_bps,
        })
        .validate()
        .map_err(|error| PrefixdError::GuardrailViolation(GuardrailError::InvalidAction(error)))?;
    }
    Ok(())
}

/// List events
#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "events",
    params(
        ("q" = Option<String>, Query, description = "Literal case-insensitive substring of IP or event UUID; maximum 256 UTF-8 bytes, no NUL. Empty matches every row."),
        ("source" = Option<String>, Query, description = "Exact case-sensitive source, 1-256 UTF-8 bytes without NUL; omit for every source. All and all are literal identifiers."),
        ("vector" = Option<String>, Query, description = "Exact case-sensitive vector, 1-256 UTF-8 bytes without NUL; omit for every vector."),
        ("outcome" = Option<String>, Query, description = "Comma-separated exact outcomes: mitigated, extended, covered, dry_run, guardrail_rejected, safelisted, no_playbook, not_owned, outgoing_only, attack_already_ended, awaiting_corroboration, conflict, failed, withdrawn, unban_deferred, rule_kept, no_active_mitigation, paused, not_recorded; every token must be valid and nonempty"),
        ("attack" = Option<String>, Query, description = "Only open attacks at this controller's POP whose rules are in one of these comma-separated states: all, some, none, unknown; every token must be valid and nonempty. `none,unknown` lists the attacks without a certain rule"),
        ("mitigation_id" = Option<Uuid>, Query, description = "Only bans whose outcome_mitigation_ids contains this mitigation UUID; unbans, duplicates and refused bans never match. An unknown rule returns an empty list"),
        ("limit" = Option<u32>, Query, description = "Max results (default 100, max 1000)"),
        ("cursor" = Option<String>, Query, description = "Opaque e1 continuation from next_cursor (max 128 bytes); superseded timestamp-only cursors are rejected"),
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start; empty or malformed supplied values are invalid"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end; empty or malformed supplied values are invalid"),
    ),
    responses(
        (status = 200, description = "List of events", body = EventsListResponse),
        (status = 400, description = "Invalid search/source/vector/outcome/attack/mitigation_id/date filter or invalid/superseded event cursor", body = ErrorResponse)
    )
)]
pub async fn list_events(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(filters): Query<ListEventsQuery>,
) -> Result<axum::response::Response, StatusCode> {
    require_auth(&principal)?;

    if filters
        .q
        .as_ref()
        .is_some_and(|q| q.len() > 256 || q.contains('\0'))
    {
        return Ok(AppError(PrefixdError::InvalidRequest(
            "invalid event search; q must be at most 256 UTF-8 bytes without NUL".into(),
        ))
        .into_response());
    }
    for (name, value) in [("source", &filters.source), ("vector", &filters.vector)] {
        if value
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 256 || v.contains('\0'))
        {
            return Ok(AppError(PrefixdError::InvalidRequest(format!(
                "invalid event {name} filter; expected 1-256 UTF-8 bytes without NUL"
            )))
            .into_response());
        }
    }
    let outcomes = match filters
        .outcome
        .as_deref()
        .map(|value| {
            value
                .split(',')
                .map(str::parse)
                .collect::<std::result::Result<Vec<EventOutcome>, _>>()
        })
        .transpose()
    {
        Ok(outcomes) => outcomes,
        Err(()) => {
            return Ok(AppError(PrefixdError::InvalidRequest(format!(
                "invalid event outcome filter; expected comma-separated {}",
                EventOutcome::ALL.map(EventOutcome::as_str).join(", ")
            )))
            .into_response());
        }
    };
    let mitigation_id = match filters
        .mitigation_id
        .as_deref()
        .map(Uuid::parse_str)
        .transpose()
    {
        Ok(id) => id,
        Err(_) => {
            return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid event mitigation_id filter; expected a UUID".into(),
            ))
            .into_response());
        }
    };
    let coverages = match filters
        .attack
        .as_deref()
        .map(|value| {
            value
                .split(',')
                .map(str::parse)
                .collect::<std::result::Result<Vec<AttackCoverage>, _>>()
        })
        .transpose()
    {
        Ok(coverages) => coverages,
        Err(()) => {
            return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid attack filter; expected comma-separated all, some, none, unknown".into(),
            ))
            .into_response());
        }
    };
    let query = &filters;
    let limit = clamp_limit(query.limit.unwrap_or(100));
    let cursor = match query.cursor.as_deref() {
        None => None,
        Some(value) => match decode_list_cursor(value, "e1.") {
            Some(cursor) => Some(cursor),
            None => return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid event cursor; use next_cursor from a fresh event listing (e1, at most 128 bytes)".into(),
            )).into_response()),
        },
    };
    let (start, end) = match parse_date_range(query.start.as_deref(), query.end.as_deref()) {
        Ok(bounds) => bounds,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    let params = ListParams {
        limit: limit + 1,
        cursor,
        start,
        end,
    };

    // A filtered page shows the attacks as the filter saw them.
    let mut attacks = match &coverages {
        None => None,
        Some(wanted) => {
            let mut open = attack_views(&state, None).await.map_err(internal_error)?;
            open.retain(|_, view| view.coverage.is_some_and(|c| wanted.contains(&c)));
            Some(open)
        }
    };
    let mut events = state
        .repo
        .list_events_filtered(&crate::db::EventListParams {
            pagination: params,
            query: filters.q,
            source: filters.source,
            vector: filters.vector,
            outcomes,
            ids: attacks.as_ref().map(|open| open.keys().copied().collect()),
            mitigation_id,
        })
        .await
        .map_err(internal_error)?;

    let has_more = events.len() > limit as usize;
    if has_more {
        events.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        events
            .last()
            .map(|e| encode_list_cursor(e.ingested_at, e.event_id, "e1."))
    } else {
        None
    };
    if attacks.is_none() {
        let bans: Vec<Uuid> = events
            .iter()
            .filter(|event| event.action == "ban")
            .map(|event| event.event_id)
            .collect();
        attacks = Some(
            attack_views(&state, Some(&bans))
                .await
                .map_err(internal_error)?,
        );
    }
    let mut attacks = attacks.unwrap_or_default();
    let events: Vec<_> = events
        .into_iter()
        .map(|event| ListedEvent {
            attack: attacks.remove(&event.event_id),
            pop: event.ban_admission_pop.clone(),
            event,
        })
        .collect();
    let count = events.len();
    Ok(Json(EventsListResponse {
        events,
        count,
        next_cursor,
        has_more,
    })
    .into_response())
}

/// Get one event by its controller-assigned UUID.
#[utoipa::path(
    get, path = "/v1/events/{id}", tag = "events",
    params(("id" = Uuid, Path, description = "Event UUID, not the detector's external ID")),
    responses(
        (status = 200, description = "Event and local attack", body = DetailedEvent),
        (status = 404, description = "Event not found", body = ErrorResponse)
    )
)]
pub async fn get_event(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
) -> Result<Json<DetailedEvent>, AppError> {
    require_auth(&principal).map_err(|status| AppError(auth_status_error(status)))?;
    let event = state
        .repo
        .list_events_filtered(&crate::db::EventListParams {
            ids: Some(vec![id]),
            pagination: ListParams {
                limit: 1,
                ..Default::default()
            },
            ..Default::default()
        })
        .await?
        .pop()
        .ok_or_else(|| AppError(PrefixdError::NotFound("event not found".into())))?;
    for _ in 0..2 {
        let Some(view) = attack_views(&state, Some(&[id])).await?.remove(&id) else {
            return Ok(Json(DetailedEvent {
                pop: event.ban_admission_pop.clone(),
                event,
                attack: None,
            }));
        };
        let ids: Vec<_> = view.rules.iter().map(|r| r.mitigation_id).collect();
        let outlook = crate::scheduler::rule_outlook(&state, ids).await?;
        let rules = view
            .rules
            .into_iter()
            .map(|rule| {
                let decision = crate::scheduler::for_rule(&outlook, &rule)?.decision;
                Some(DetailedRule {
                    rule,
                    automatic_stop_at: decision.stop,
                    renewal_blocked_reason: decision.blocked,
                })
            })
            .collect::<Option<Vec<_>>>();
        // Only a changed link retries. Storage errors propagate directly.
        let Some(rules) = rules else { continue };
        let attack = Some(AttackView {
            state: view.state,
            coverage: view.coverage,
            rules_refused: view.rules_refused,
            rules_live: view.rules_live,
            rule_expires_at: view.rule_expires_at,
            rules,
            closes_at: view.closes_at,
            ended_at: view.ended_at,
            ended_by: view.ended_by,
        });
        return Ok(Json(DetailedEvent {
            pop: event.ban_admission_pop.clone(),
            event,
            attack,
        }));
    }
    Err(AppError(PrefixdError::StorageUnavailable))
}

/// The attacks that `events` opened, or with `None` every open one.
async fn attack_views(
    state: &AppState,
    events: Option<&[Uuid]>,
) -> crate::error::Result<std::collections::HashMap<Uuid, AttackView>> {
    if events.is_some_and(<[_]>::is_empty) {
        return Ok(Default::default());
    }
    let (rows, policy) = crate::scheduler::read_attacks(state, events).await?;
    let now = state.clock.now();
    let unanswered = state
        .observations
        .current(state.fence.epoch().ok())
        .unanswered_attacks;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let id = row.event_id;
            Some((id, AttackView::new(row, &policy, &unanswered, now)?))
        })
        .collect())
}

/// List mitigations with optional filters
#[utoipa::path(
    get,
    path = "/v1/mitigations",
    tag = "mitigations",
    params(
        ("status" = Option<String>, Query, description = "Comma-separated exact statuses: active, expired or withdrawn, the statuses this version stores. Legacy pending, escalated and rejected are accepted and match stored rows, but this version produces none of them; rejected is no longer produced since 0.20.0, and rows stored by 0.19 and earlier remain. `withdrawing` selects rows with a still-pending durable withdrawal request whatever their stored status. It is a union with stored statuses: `withdrawing` alone selects only pending rows, and `active,withdrawing` selects active rows or pending rows. Every token must be valid and nonempty"),
        ("customer_id" = Option<String>, Query, description = "Exact case-sensitive customer ID without NUL"),
        ("q" = Option<String>, Query, description = "Literal case-insensitive substring of target, vector, customer ID or mitigation UUID; maximum 256 UTF-8 bytes, no NUL. Empty matches every row."),
        ("victim_ip" = Option<String>, Query, description = "Filter by host IP or exact CIDR without NUL, compared in canonical form (any IPv6 spelling, IPv4-mapped hosts as IPv4); no containment matching. A value that is not an address is compared as sent"),
        ("pop" = Option<String>, Query, description = "Exact case-sensitive POP; omitted or literal 'all' lists every POP. Empty/NUL identifiers are invalid."),
        ("acknowledged" = Option<bool>, Query, description = "Filter by acknowledged status"),
        ("limit" = Option<u32>, Query, description = "Max results (default 100)"),
        ("sort" = Option<String>, Query, description = "created_at (default): newest first. expires_at: the next to expire first, with rules past their expiry before the others. Use it with a status filter for live rules, because ended rules keep their old expiry"),
        ("cursor" = Option<String>, Query, description = "Opaque m1 (sort=created_at) or mx1 (sort=expires_at) continuation from next_cursor (max 128 bytes); a cursor of the other order and superseded timestamp-only cursors are rejected"),
        ("start" = Option<String>, Query, description = "Inclusive RFC3339 start; empty or malformed supplied values are invalid"),
        ("end" = Option<String>, Query, description = "Exclusive RFC3339 end; empty or malformed supplied values are invalid"),
    ),
    responses(
        (status = 200, description = "List of mitigations", body = MitigationsListResponse),
        (status = 400, description = "Invalid customer/victim/date/status/POP/search filter, invalid sort or invalid/superseded mitigation cursor", body = ErrorResponse)
    )
)]
pub async fn list_mitigations(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(query): Query<ListMitigationsQuery>,
) -> Result<axum::response::Response, StatusCode> {
    require_auth(&principal)?;

    for (field, value) in [
        ("customer_id", query.customer_id.as_deref()),
        ("victim_ip", query.victim_ip.as_deref()),
    ] {
        if let Err(error) = refuse_nul(field, value) {
            return Ok(AppError(error).into_response());
        }
    }

    let mut withdrawing = false;
    let status_filter = match query
        .status
        .as_deref()
        .map(|value| -> std::result::Result<Vec<MitigationStatus>, String> {
            value.split(',').try_fold(Vec::new(), |mut statuses, token| {
                if token == "withdrawing" {
                    withdrawing = true;
                } else {
                    statuses.push(token.parse::<MitigationStatus>()?);
                }
                Ok(statuses)
            })
        })
        .transpose()
    {
        Ok(statuses) => statuses.filter(|statuses| !statuses.is_empty()),
        Err(_) => return Ok(AppError(PrefixdError::InvalidRequest(
            "invalid status filter; expected comma-separated active, expired or withdrawn (legacy pending, escalated and rejected are accepted), or withdrawing for a still-pending withdrawal".into(),
        )).into_response()),
    };

    let sort = match query.sort.as_deref() {
        None | Some("created_at") => MitigationSort::CreatedAt,
        Some("expires_at") => MitigationSort::ExpiresAt,
        Some(_) => {
            return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid sort; expected created_at or expires_at".into(),
            ))
            .into_response());
        }
    };
    let cursor_prefix = mitigation_cursor_prefix(sort);
    let limit = clamp_limit(query.limit);
    let cursor = match query.cursor.as_deref() {
        None => None,
        Some(value) => match decode_list_cursor(value, cursor_prefix) {
            Some(cursor) => Some(cursor),
            None => return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid mitigation cursor; use next_cursor from a fresh mitigation listing with the same sort (m1 or mx1, at most 128 bytes)".into(),
            )).into_response()),
        },
    };
    let pop = match query.pop.as_deref() {
        None | Some("all") => None,
        Some(value) if value.is_empty() || value.contains('\0') => {
            return Ok(AppError(PrefixdError::InvalidRequest(
                "invalid POP filter; use a nonempty identifier without NUL, or omit pop to list every POP".into(),
            )).into_response());
        }
        Some(value) => Some(value.to_owned()),
    };
    let (start, end) = match parse_date_range(query.start.as_deref(), query.end.as_deref()) {
        Ok(bounds) => bounds,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    if query
        .q
        .as_ref()
        .is_some_and(|q| q.len() > 256 || q.contains('\0'))
    {
        return Ok(AppError(PrefixdError::InvalidRequest(
            "invalid mitigation search; q must be at most 256 UTF-8 bytes without NUL".into(),
        ))
        .into_response());
    }
    // Stored victims are canonical. A value that is not an address, such as
    // `any` for source-only rules, is compared as sent.
    let victim_filter = query
        .victim_ip
        .map(|victim| crate::domain::canonical_destination(&victim).unwrap_or(victim));
    let params = MitigationListParams {
        pop,
        query: query.q,
        limit: limit + 1,
        sort,
        cursor,
        start,
        end,
        withdrawing,
    };

    let mut mitigations = state
        .repo
        .list_mitigations_with_pending(
            status_filter.as_deref(),
            query.customer_id.as_deref(),
            victim_filter.as_deref(),
            query.acknowledged,
            &params,
        )
        .await
        .map_err(internal_error)?;

    let has_more = mitigations.len() > limit as usize;
    if has_more {
        mitigations.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        mitigations.last().map(|row| {
            let mitigation = &row.mitigation;
            let position = match sort {
                MitigationSort::CreatedAt => mitigation.created_at,
                MitigationSort::ExpiresAt => mitigation.expires_at,
            };
            encode_list_cursor(position, mitigation.mitigation_id, cursor_prefix)
        })
    } else {
        None
    };
    let count = mitigations.len();
    let visibility = WithdrawalVisibility::load(
        &state,
        &principal,
        mitigations.iter().map(|r| &r.mitigation),
    )
    .await;

    // Only legacy rows need a live group lookup.
    let mut group_map = std::collections::HashMap::new();
    for gid in mitigations
        .iter()
        .filter(|row| row.mitigation.policy_decision.is_none())
        .filter_map(|row| row.mitigation.signal_group_id)
    {
        if let Ok(Some(g)) = state.repo.get_signal_group(gid).await {
            group_map.insert(g.group_id, g);
        }
    }

    let responses: Vec<_> = mitigations
        .iter()
        .map(|row| {
            let m = &row.mitigation;
            let mut resp = MitigationResponse::visible(m, &visibility);
            resp.withdrawal_pending =
                withdrawal_pending_field(row.withdrawal_pending.as_ref(), visibility.operator);
            // Add lightweight correlation summary for correlated mitigations
            if m.policy_decision.is_none()
                && let Some(group_id) = m.signal_group_id
            {
                if let Some(group) = group_map.get(&group_id) {
                    resp.correlation = Some(CorrelationContext {
                        signal_group_id: group_id,
                        derived_confidence: group.derived_confidence,
                        source_count: group.source_count,
                        corroboration_met: group.corroboration_met,
                        contributing_sources: None,
                        explanation: None,
                    });
                }
            }
            resp
        })
        .collect();

    Ok(Json(MitigationsListResponse {
        mitigations: responses,
        count,
        next_cursor,
        has_more,
    })
    .into_response())
}

/// Get a specific mitigation by ID
#[utoipa::path(
    get,
    path = "/v1/mitigations/{id}",
    tag = "mitigations",
    params(
        ("id" = Uuid, Path, description = "Mitigation ID")
    ),
    responses(
        (status = 200, description = "Mitigation details", body = MitigationResponse),
        (status = 404, description = "Mitigation not found"),
    )
)]
pub async fn get_mitigation(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
) -> Result<Json<MitigationResponse>, AppError> {
    require_auth(&principal).map_err(|status| AppError(auth_status_error(status)))?;

    let Some(row) = state
        .repo
        .get_mitigation_with_pending(id)
        .await
        .map_err(|error| {
            log_server_error(&error, "get mitigation");
            AppError(PrefixdError::Internal("failed to load mitigation".into()))
        })?
    else {
        return Err(AppError(PrefixdError::MitigationNotFound(id)));
    };
    let crate::db::MitigationListRow {
        mitigation,
        withdrawal_pending,
    } = row;

    let visibility =
        WithdrawalVisibility::load(&state, &principal, std::iter::once(&mitigation)).await;
    let mut response = MitigationResponse::visible(&mitigation, &visibility);
    response.show_upstreams(&mitigation, &state).await;
    response.withdrawal_pending =
        withdrawal_pending_field(withdrawal_pending.as_ref(), visibility.operator);
    if mitigation.is_active() && !mitigation.is_dry_run_origin() {
        use crate::domain::{BlackholeExportEvidence, ExportObservation};
        // The reconciler's last snapshot; this request never reads the speaker.
        let (observer, store) = if mitigation.action_type == ActionType::Blackhole {
            (state.announcer.export_observer(), &state.export_evidence)
        } else {
            (
                state.announcer.flowspec_export_observer(),
                &state.flowspec_export_evidence,
            )
        };
        let evidence = match observer {
            None => BlackholeExportEvidence::unobserved(ExportObservation::Unsupported),
            Some(_) => state.fence.with_observation_epoch(|epoch| {
                store.get(id, epoch).unwrap_or_else(|| {
                    BlackholeExportEvidence::unobserved(ExportObservation::NotObserved)
                })
            }),
        };
        let current = evidence.status == ExportObservation::Observed
            && !evidence.historical
            && withdrawal_pending.is_none()
            && !state.is_dry_run();
        response.router_evidence = Some(if current {
            state.router_evidence(&mitigation, &evidence.exported)
        } else {
            vec![]
        });
        response.export_evidence = Some(evidence);
    }

    if let Some(view) = response.policy_decision.as_deref_mut() {
        if let (Some(record), PolicyDecisionResponse::Recorded(view)) =
            (mitigation.policy_record(), view)
        {
            response.correlation = CorrelationContext::at_admission(&record.correlation, true);
            view.correlation = Some(record.correlation.clone());
        }
    } else if let Some(group_id) = mitigation.signal_group_id
        && let Ok(Some(group)) = state.repo.get_signal_group(group_id).await
    {
        // The group can still identify sources, but today's playbooks cannot
        // explain a decision made before admission evidence was recorded.
        let contributing_sources = state
            .repo
            .list_signal_group_events(group_id)
            .await
            .ok()
            .map(|events| {
                let mut seen = std::collections::HashSet::new();
                events
                    .into_iter()
                    .filter_map(|event| event.source)
                    .filter(|source| seen.insert(source.clone()))
                    .collect()
            });
        response.correlation = Some(CorrelationContext {
            signal_group_id: group_id,
            derived_confidence: group.derived_confidence,
            source_count: group.source_count,
            corroboration_met: group.corroboration_met,
            contributing_sources,
            explanation: None,
        });
    }

    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/v1/mitigations",
    tag = "mitigations",
    request_body = CreateMitigationRequest,
    responses(
        (status = 201, description = "Mitigation intent created", body = MitigationResponse),
        (status = 202, description = "Intent created; announcement unconfirmed for this request", body = MitigationResponse),
        (status = 400, description = "Invalid input, including a NUL in reason, malformed or unaligned destination CIDRs, ambiguous or incomplete subnet ownership, an unsupported action/rate, protocol/address-family mismatch, a match component the selected speaker cannot encode, a blackhole whose confirmation differs or that carries match fields, an unknown field or an unknown provider, or `untested_provider_confirmation_required`"),
        (status = 403, description = "A blackhole requires the Admin role; operator tokens map to Operator"),
        (status = 409, description = "Conflicting owner, pending withdrawal, an untracked local blackhole route at the prefix, or a FlowSpec match held at the speaker by another injection owner or by none"),
        (status = 422, description = "Guardrail rejection, including destination prefix bounds, any safelist overlap, match invariants, source-prefix/fragment/packet-length opt-ins, port-list limits, blackhole eligibility, TTL and quota checks"),
        (status = 500, description = "Database work timed out; a timeout before commit saved and sent nothing, while a later failure names the mitigation that was saved and may be active. Refresh the mitigation and audit before retrying"),
        (status = 503, description = "`creation_unknown`: the database did not confirm the save, so the mitigation may exist and be active; look for it in the mitigations and the audit log before you retry. Or the controller is in standby or lost its fence"),
    )
)]
pub async fn create_mitigation(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<CreateMitigationRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    // Only a blackhole may omit protocol. A discard or police request without it
    // keeps the 422 it got when the field was required by the body schema, before
    // the role check.
    if req.action != "blackhole" && req.protocol.is_none() {
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize the JSON body into the target type: missing field `protocol`",
        )
            .into_response());
    }
    // Check auth first
    use crate::domain::OperatorRole;
    // A blackhole drops traffic to one victim and a source-only rule drops every
    // destination in a VRF. Both need Admin; operator tokens map to Operator and
    // get 403 before anything is read or saved.
    let required = if req.action == "blackhole" || req.source_only {
        OperatorRole::Admin
    } else {
        OperatorRole::Operator
    };
    let operator = require_role(&principal, required)?;
    let operator_id = operator.username.clone();
    if req.vpn_scope.is_some()
        && (req.action == "blackhole"
            || req.source_only && !matches!(req.action.as_str(), "discard" | "police"))
    {
        return Ok(AppError(PrefixdError::InvalidRequest(
            "VPN FlowSpec refuses blackholes; source-only supports discard and police only".into(),
        ))
        .into_response());
    }
    if req.source_only && !req.source_only_confirmed {
        return Ok(AppError(PrefixdError::InvalidRequest(
            "source-only creation requires confirm_destination_any: true".into(),
        ))
        .into_response());
    }
    let turn = match state.fence.begin_turn() {
        Ok(turn) => turn,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    if req.action == "blackhole" {
        return Ok(create_blackhole(&state, operator_id, req, &turn).await);
    }
    let _mitigation_guard = state.mitigation_lock.lock().await;
    if let Err(error) = turn.ensure() {
        return Ok(AppError(error).into_response());
    }
    let repo = match state
        .repo
        .clone()
        .for_lifecycle(crate::db::DbBudget::new(None, std::time::Duration::ZERO))
    {
        Ok(repo) => repo,
        Err(error) => return Ok(AppError(error).into_response()),
    };
    let prepared = manual_flowspec::prepare_manual_flowspec(&state, req, &operator_id).await;
    let admitted = match prepared {
        Ok(prepared) => {
            manual_flowspec::validate_manual_flowspec_on(
                &state,
                prepared,
                repo.as_ref(),
                Some(&turn),
            )
            .await
        }
        Err(error) => Err(error),
    };
    let mut mitigation = match admitted {
        Ok(mitigation) => mitigation,
        Err(failure) => {
            // A check that failed in an ended turn refuses nothing.
            if let Err(error) = turn.ensure() {
                return Ok(AppError(error).into_response());
            }
            // Preview runs the same checks without updating operational mutation metrics.
            let reason = match (&failure.check, &failure.error) {
                (
                    FlowSpecAdmissionCheck::Guardrails | FlowSpecAdmissionCheck::Lifetime,
                    PrefixdError::GuardrailViolation(violation),
                ) => Some(
                    format!("{violation:?}")
                        .split_whitespace()
                        .next()
                        .unwrap_or("unknown")
                        .to_string(),
                ),
                // Only the source-only safeguards refuse with 400 at this check;
                // a storage or configuration error refuses nothing.
                (FlowSpecAdmissionCheck::Guardrails, PrefixdError::InvalidRequest(_)) => {
                    Some("InvalidSourceOnly".into())
                }
                (
                    FlowSpecAdmissionCheck::CreationRate,
                    PrefixdError::GuardrailViolation(GuardrailError::NewMitigationRateExceeded {
                        ..
                    }),
                ) => {
                    // The same event as the persistence-time recheck.
                    tracing::warn!(error = %failure.error, pop = %state.settings.pop,
                        reason = "NewMitigationRateExceeded", "admission rejected new mitigation");
                    Some("NewMitigationRateExceeded".into())
                }
                _ => None,
            };
            if let Some(reason) = reason {
                crate::observability::metrics::GUARDRAIL_REJECTIONS
                    .with_label_values(&[&reason])
                    .inc();
            }
            return Ok(AppError(failure.error).into_response());
        }
    };

    let actor = CreationActor::Operator(operator_id);
    let announcement_outcome = match persist_new_mitigation(
        &state,
        repo.as_ref(),
        &mut mitigation,
        &actor,
        &turn,
        Some(crate::error::manual_saved_unconfirmed),
        None,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return Ok(AppError(error).into_response());
        }
    };

    let mut response = MitigationResponse::from(&mitigation);
    publish_mitigation_created(&state, &mitigation, &actor, response.clone(), &turn).await;
    response.announcement_outcome = announcement_outcome;
    let status = if announcement_outcome.is_some() {
        StatusCode::ACCEPTED
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(response)).into_response())
}

/// A detector blackhole through the shared admission (ADR 027). The caller holds
/// the lifecycle mutex and has checked the source allowlist.
async fn admit_detector_blackhole(
    state: &AppState,
    repo: &dyn crate::db::RepositoryTrait,
    intent: MitigationIntent,
    actor: &CreationActor,
    vector: crate::domain::AttackVector,
    policy_decision: Box<PolicyDecisionRecord>,
    turn: &Turn,
) -> crate::error::Result<(Mitigation, Option<AnnouncementOutcome>)> {
    let binding = state.verified_speaker_binding()?;
    // Do not hold the inventory RwLock across speaker RPCs. The lifecycle mutex
    // serializes inventory replacement with this admission.
    let inventory = state.inventory.read().await.clone();
    let admission = crate::guardrails::admit_blackhole(
        repo,
        &state.settings,
        &inventory,
        intent,
        vector,
        Some(policy_decision),
        actor,
        state.announcer.as_ref(),
        binding,
        state.lease.as_deref(),
        state.clock.as_ref(),
        turn,
    )
    .await
    .map_err(|error| turn.refuse(detector_admission_error(error)))
    .inspect_err(|error| {
        if let PrefixdError::GuardrailViolation(violation) = error {
            crate::observability::metrics::GUARDRAIL_REJECTIONS
                .with_label_values(&[blackhole_rejection_reason(violation)])
                .inc();
            tracing::warn!(error = %error, "guardrail rejected detector blackhole");
        }
    })?;
    let outcome = admission
        .unconfirmed
        .then_some(AnnouncementOutcome::Unconfirmed);
    Ok((admission.mitigation, outcome))
}

/// Admin-only manual blackhole (ADR 027). The caller has checked the role; the
/// confirmation and request shape are checked before the lifecycle mutex, and
/// `admit_blackhole` does the rest under it.
async fn create_blackhole(
    state: &AppState,
    operator_id: String,
    req: CreateMitigationRequest,
    turn: &Turn,
) -> axum::response::Response {
    let victim_ip = match validate_ip(&req.victim_ip).and_then(|ip| {
        crate::domain::refuse_ipv4_mapped(&ip.into()).map_err(PrefixdError::InvalidRequest)?;
        Ok(ip)
    }) {
        Ok(ip) => ip,
        Err(error) => return AppError(error).into_response(),
    };
    if req.confirm_victim_ip.as_deref() != Some(req.victim_ip.as_str()) {
        return AppError(PrefixdError::InvalidRequest(
            "confirm_victim_ip must exactly equal victim_ip".into(),
        ))
        .into_response();
    }
    if let Err(error) = upstreams::require_reason(&req.reason) {
        return AppError(error).into_response();
    }
    if !matches!(req.protocol.as_deref(), None | Some("" | "any"))
        || !req.dst_ports.is_empty()
        || req.src_prefix.is_some()
        || !req.src_ports.is_empty()
        || req.fragment.is_some()
        || req.packet_length.is_some()
        || req.tcp_flags.is_some()
        || req.rate_bps.is_some()
        || req.dscp.is_some()
        || req.expires_at_cap.is_some()
    {
        return AppError(PrefixdError::InvalidRequest(
            "a blackhole takes no protocol, dst_ports, src_prefix, src_ports, fragment, packet_length, tcp_flags, rate_bps, dscp or expires_at_cap".into(),
        )).into_response();
    }
    if let Err(error) = upstreams::validate_lengths(&operator_id, &req.reason) {
        return AppError(error).into_response();
    }
    if let Some(field) = req.unknown.keys().next() {
        let field = field.chars().take(64).collect::<String>();
        return AppError(PrefixdError::InvalidRequest(format!(
            "a blackhole takes no field {field:?}"
        )))
        .into_response();
    }
    let upstreams = match crate::guardrails::select_upstreams(
        &state.settings.blackhole,
        &req.upstreams,
        req.confirm_untested_providers,
        victim_ip,
        None,
    ) {
        Ok(upstreams) => upstreams,
        Err(error) => return AppError(error).into_response(),
    };

    let _mitigation_guard = state.mitigation_lock.lock().await;
    if let Err(error) = turn.ensure() {
        return AppError(error).into_response();
    }
    let repo = match state.repo.clone().for_lifecycle(crate::db::DbBudget::new(
        None,
        std::time::Duration::from_secs(1),
    )) {
        Ok(repo) => repo,
        Err(error) => return AppError(error).into_response(),
    };
    let binding = match state.verified_speaker_binding() {
        Ok(binding) => binding,
        Err(error) => return AppError(turn.refuse(error)).into_response(),
    };
    let intent = MitigationIntent {
        event_id: Uuid::new_v4(),
        customer_id: None,
        service_id: None,
        pop: state.settings.pop.clone(),
        match_criteria: MatchCriteria {
            dst_prefix: ipnet::IpNet::from(victim_ip).to_string(),
            ..Default::default()
        },
        action_type: ActionType::Blackhole,
        action_params: ActionParams::default(),
        ttl_seconds: req.ttl_seconds,
        unban_hold_seconds: 0,
        reason: req.reason,
    };
    // Do not hold the inventory RwLock across speaker RPCs. The lifecycle mutex
    // serializes inventory replacement with this admission.
    let inventory = state.inventory.read().await.clone();
    let actor = CreationActor::Operator(operator_id);
    let admission = match crate::guardrails::admit_manual_blackhole(
        repo.as_ref(),
        &state.settings,
        &inventory,
        &upstreams,
        intent,
        crate::domain::AttackVector::Unknown,
        &actor,
        state.announcer.as_ref(),
        binding,
        state.lease.as_deref(),
        state.clock.as_ref(),
        turn,
    )
    .await
    {
        Ok(admission) => admission,
        Err(error) => {
            let error = turn.refuse(error);
            if let PrefixdError::GuardrailViolation(violation) = &error {
                crate::observability::metrics::GUARDRAIL_REJECTIONS
                    .with_label_values(&[blackhole_rejection_reason(violation)])
                    .inc();
            }
            return AppError(error).into_response();
        }
    };

    let mitigation = admission.mitigation;
    let mut response = MitigationResponse::from(&mitigation);
    response.show_upstreams(&mitigation, state).await;
    publish_mitigation_created(state, &mitigation, &actor, response.clone(), turn).await;
    if let Some(route) = &mut response.blackhole {
        route.warning = blackhole_scope_warning(&state.settings);
    }
    tracing::info!(mitigation_id = %mitigation.mitigation_id, victim_ip = %mitigation.victim_ip,
        providers = ?req.upstreams, unconfirmed = admission.unconfirmed, "created manual blackhole");
    let status = if admission.unconfirmed {
        response.announcement_outcome = Some(AnnouncementOutcome::Unconfirmed);
        StatusCode::ACCEPTED
    } else {
        StatusCode::CREATED
    };
    (status, Json(response)).into_response()
}

/// `prefixd_guardrail_rejections_total` reason for a refused blackhole.
fn blackhole_rejection_reason(violation: &GuardrailError) -> &'static str {
    match violation {
        GuardrailError::QuotaExceeded { .. } => "BlackholeQuotaExceeded",
        GuardrailError::NotOwned { .. } => "BlackholeNotOwned",
        GuardrailError::Safelisted { .. } => "BlackholeSafelisted",
        GuardrailError::InvalidBlackhole { .. } => "InvalidBlackhole",
        GuardrailError::BlackholeDisabled => "BlackholeDisabled",
        GuardrailError::BlackholeSourceNotAllowed { .. } => "BlackholeSourceNotAllowed",
        GuardrailError::TtlRequired => "TtlRequired",
        GuardrailError::TtlOutOfBounds { .. } => "TtlOutOfBounds",
        GuardrailError::NewMitigationRateExceeded { .. } => "NewMitigationRateExceeded",
        _ => "unknown",
    }
}

fn withdrawal_turn(state: &AppState) -> crate::error::Result<Turn> {
    let turn = state.fence.begin_turn()?;
    state.verified_speaker_binding()?;
    Ok(turn)
}

/// Withdraw one active mitigation (operator role)
#[utoipa::path(
    post,
    path = "/v1/mitigations/{id}/withdraw",
    tag = "mitigations",
    params(("id" = Uuid, Path, description = "Mitigation ID")),
    request_body = WithdrawRequest,
    responses(
        (status = 200, description = "Withdrawal processed; `status` shows the terminal state", body = MitigationResponse),
        (status = 202, description = "Saved, completion unconfirmed. Last known status can be stale. Repeated requests return the original operation without another delete.", body = PendingWithdrawalAnswer),
        (status = 400, description = "Invalid request or inactive mitigation", body = WithdrawalError),
        (status = 401, description = "Not authenticated", body = WithdrawalError),
        (status = 403, description = "Operator role required", body = WithdrawalError),
        (status = 404, description = "Mitigation not found", body = WithdrawalError),
        (status = 409, description = "Ownership conflict", body = WithdrawalError),
        (status = 422, description = "Invalid request body", body = WithdrawalError),
        (status = 429, description = "Rate limited; retry_after_seconds gives the delay", body = WithdrawalError),
        (status = 500, description = "Internal error; check withdrawal before retrying", body = WithdrawalError),
        (status = 503, description = "Storage unavailable, commit outcome unknown or standby", body = WithdrawalError)
    )
)]
pub async fn withdraw_mitigation(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
    WithdrawalJson(req): WithdrawalJson<WithdrawRequest>,
) -> Result<axum::response::Response, StatusCode> {
    // Check auth
    use crate::domain::OperatorRole;
    let operator = require_role(&principal, OperatorRole::Operator)?;
    let operator_id = operator.username;
    let turn = match withdrawal_turn(&state) {
        Ok(turn) => turn,
        Err(error) => return Ok(AppError(error).into_response()),
    };

    if validate_string_len(&operator_id, "operator_id", MAX_USERNAME_LEN).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Err(error) = validate_withdrawal_reason(&req.reason) {
        return Ok(error.into_response());
    }
    let sessions = SessionRead::new(&state.settings.blackhole);
    Ok(
        match withdraw_one(&state, id, &operator_id, &req.reason, &turn, &sessions).await {
            Ok((row, None)) => {
                let mut response = MitigationResponse::for_operator(&row);
                response.show_upstreams(&row, &state).await;
                Json(response).into_response()
            }
            Ok((row, Some(pending))) => PendingWithdrawalAnswer::response(&row, pending),
            Err(error) => error.into_response(),
        },
    )
}

const MAX_BULK_WITHDRAW: usize = 100;

#[derive(Deserialize, ToSchema)]
pub struct BulkWithdrawRequest {
    mitigation_ids: Vec<Uuid>,
    #[serde(default)]
    #[allow(
        dead_code,
        reason = "Caller-supplied actor is ignored; request authentication determines the actor"
    )]
    operator_id: String,
    /// Why the mitigations are withdrawn: nonblank, at most 1,024 UTF-8 bytes
    /// without NUL
    reason: String,
}

#[utoipa::path(
    post,
    path = "/v1/mitigations/withdraw",
    tag = "mitigations",
    request_body = BulkWithdrawRequest,
    responses(
        (status = 200, description = "Inspect every item; only withdrawn confirms completion", body = BulkWithdrawResponse),
        (status = 400, description = "Invalid count or reason", body = WithdrawalError),
        (status = 401, description = "Not authenticated", body = WithdrawalError),
        (status = 403, description = "Operator role required", body = WithdrawalError),
        (status = 422, description = "Invalid request body", body = WithdrawalError),
        (status = 429, description = "Rate limited; retry_after_seconds gives the delay", body = WithdrawalError),
        (status = 500, description = "Session failure; check withdrawal before retrying", body = WithdrawalError),
        (status = 503, description = "Unavailable before processing the batch", body = WithdrawalError)
    )
)]
pub async fn bulk_withdraw_mitigations(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    WithdrawalJson(req): WithdrawalJson<BulkWithdrawRequest>,
) -> Result<axum::response::Response, StatusCode> {
    use crate::domain::OperatorRole;
    let operator = require_role(&principal, OperatorRole::Operator)?;
    let operator_id = operator.username;
    // One turn for the whole request, although the lifecycle lock is per ID.
    let turn = match withdrawal_turn(&state) {
        Ok(turn) => turn,
        Err(error) => return Ok(AppError(error).into_response()),
    };

    if req.mitigation_ids.is_empty() || req.mitigation_ids.len() > MAX_BULK_WITHDRAW {
        return Err(StatusCode::BAD_REQUEST);
    }
    if validate_string_len(&operator_id, "operator_id", MAX_USERNAME_LEN).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Err(error) = validate_withdrawal_reason(&req.reason) {
        return Ok(error.into_response());
    }

    let mut response = BulkWithdrawResponse {
        results: Vec::with_capacity(req.mitigation_ids.len()),
        ..Default::default()
    };
    let sessions = SessionRead::new(&state.settings.blackhole);
    for id in req.mitigation_ids {
        let result = withdraw_one(&state, id, &operator_id, &req.reason, &turn, &sessions).await;
        response.record(id, result);
    }
    tracing::info!(
        operator = %operator_id,
        withdrawn = response.withdrawn,
        failed = response.failed,
        pending = response.pending,
        unknown = response.unknown,
        total = response.results.len(),
        "bulk withdraw completed"
    );
    Ok(Json(response).into_response())
}

const MAX_BULK_ACKNOWLEDGE: usize = 100;

#[derive(Deserialize, ToSchema)]
pub struct BulkAcknowledgeRequest {
    mitigation_ids: Vec<Uuid>,
    #[serde(default)]
    #[allow(
        dead_code,
        reason = "Caller-supplied actor is ignored; request authentication determines the actor"
    )]
    operator_id: String,
}

#[derive(Serialize, ToSchema)]
pub struct BulkAcknowledgeResult {
    mitigation_id: Uuid,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<ApiErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct BulkAcknowledgeResponse {
    acknowledged: u32,
    failed: u32,
    results: Vec<BulkAcknowledgeResult>,
}

/// Bulk acknowledge mitigations
#[utoipa::path(
    post,
    path = "/v1/mitigations/acknowledge",
    tag = "mitigations",
    request_body = BulkAcknowledgeRequest,
    responses(
        (status = 200, description = "Bulk acknowledge results", body = BulkAcknowledgeResponse)
    )
)]
pub async fn bulk_acknowledge_mitigations(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<BulkAcknowledgeRequest>,
) -> Result<Json<BulkAcknowledgeResponse>, StatusCode> {
    use crate::domain::OperatorRole;
    let operator = require_role(&principal, OperatorRole::Operator)?;
    let operator_id = operator.username;

    if req.mitigation_ids.is_empty() || req.mitigation_ids.len() > MAX_BULK_ACKNOWLEDGE {
        return Err(StatusCode::BAD_REQUEST);
    }
    if validate_string_len(&operator_id, "operator_id", MAX_USERNAME_LEN).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let acked_ids = state
        .repo
        .acknowledge_mitigations(&req.mitigation_ids, &operator_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "bulk_acknowledge failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let mut results = Vec::with_capacity(req.mitigation_ids.len());
    let mut acknowledged = 0u32;
    for id in &req.mitigation_ids {
        if acked_ids.contains(id) {
            acknowledged += 1;
            results.push(BulkAcknowledgeResult {
                mitigation_id: *id,
                status: "acknowledged".to_string(),
                code: None,
                error: None,
            });
        } else {
            results.push(BulkAcknowledgeResult {
                mitigation_id: *id,
                status: "error".to_string(),
                code: Some(ApiErrorCode::AcknowledgmentRejected),
                error: Some("not found, already acknowledged, or rejected".to_string()),
            });
        }
    }

    let failed = req.mitigation_ids.len() as u32 - acknowledged;

    tracing::info!(
        operator = %operator_id,
        acknowledged = acknowledged,
        failed = failed,
        total = req.mitigation_ids.len(),
        "bulk acknowledge completed"
    );

    Ok(Json(BulkAcknowledgeResponse {
        acknowledged,
        failed,
        results,
    }))
}

const MAX_BATCH_EVENTS: usize = 100;

#[derive(Deserialize, ToSchema)]
pub struct BatchEventRequest {
    #[schema(value_type = Vec<AttackEventInput>)]
    /// Deserialized per item from its own bytes, so one invalid event does not
    /// discard the batch and a duplicate member at any depth refuses only its item.
    events: Vec<Box<serde_json::value::RawValue>>,
}

#[derive(Serialize, ToSchema)]
pub struct BatchEventResult {
    /// Present only when this creation request committed intent without a successful speaker reply.
    /// Omission is not evidence of enforcement; this outcome is not persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcement_outcome: Option<AnnouncementOutcome>,
    index: usize,
    event_id: Uuid,
    status: String,
    /// Unmet thresholds for `awaiting_corroboration`, `already covered` for `covered`, or for an
    /// `extended` ban that only renewed another playbook's rule while its own playbook waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mitigation_id: Option<Uuid>,
    /// Every mitigation the event created, extended or withdrew, or that covers it; see `EventResponse`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mitigation_ids: Vec<Uuid>,
    /// Mitigations an unban left as they were; see `EventResponse`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    kept_mitigation_ids: Vec<Uuid>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rules: Vec<EventRuleOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<ApiErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// `renewed`: the smaller rule renewed after this event's rule was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
    /// Partial destination coverage, ports omitted by policy, or an unconfirmed
    /// admission. Resend advice applies only to unconfirmed rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<String>,
}

impl BatchEventResult {
    fn rejected(index: usize, code: ApiErrorCode, error: String) -> Self {
        Self {
            announcement_outcome: None,
            index,
            event_id: Uuid::nil(),
            status: "rejected".into(),
            mitigation_id: None,
            mitigation_ids: Vec::new(),
            kept_mitigation_ids: Vec::new(),
            rules: Vec::new(),
            code: Some(code),
            error: Some(error),
            details: None,
            reason: None,
            warning: None,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct BatchEventResponse {
    accepted: u32,
    rejected: u32,
    results: Vec<BatchEventResult>,
}

#[utoipa::path(
    post,
    path = "/v1/events/batch",
    tag = "events",
    request_body = BatchEventRequest,
    responses(
        (status = 207, description = "At least one item rejected. Retry ban_admission_changed and storage_unavailable with the same event ID, not internal_error. attack_already_ended is accepted and final", body = BatchEventResponse),
        (status = 202, description = "All events processed. Items awaiting_corroboration count as accepted and include a reason, as does an extended item that only renewed an earned rule", body = BatchEventResponse),
        (status = 400, description = "Empty batch or exceeds limit"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "An item's `source` is not bound to the credential; the whole batch is refused and nothing is stored"),
    )
)]
pub async fn ingest_events_batch(
    State(state): State<Arc<AppState>>,
    crate::api::auth::IngestPrincipal(principal): crate::api::auth::IngestPrincipal,
    Json(req): Json<BatchEventRequest>,
) -> impl IntoResponse {
    crate::api::auth::require_ingest(&principal).map_err(AppError)?;

    if req.events.is_empty() || req.events.len() > MAX_BATCH_EVENTS {
        return Err(AppError(PrefixdError::InvalidRequest(format!(
            "batch must contain 1-{} events, got {}",
            MAX_BATCH_EVENTS,
            req.events.len()
        ))));
    }

    // Authorize every item before any runs (ADR 034 §4): one item whose source
    // the credential is not bound to refuses the whole batch, so nothing is
    // stored or actuated. An item that does not parse, or whose source is too
    // long, has no source to authorize; it keeps its per-item rejection.
    let items: Vec<_> = req
        .events
        .into_iter()
        .map(|event| crate::api::error::decode_unique::<DetectorEventRequest>(event.get()))
        .collect();
    let mut grants = Vec::with_capacity(items.len());
    for item in &items {
        grants.push(match item {
            Ok(input) if input.0.source.len() <= MAX_STRING_LEN => Some(
                crate::api::auth::authorize_ingest(&principal, &input.0.source)
                    .map_err(AppError)?,
            ),
            _ => None,
        });
    }

    let mut results = Vec::with_capacity(items.len());
    let mut accepted = 0u32;
    let mut rejected = 0u32;

    let mut wait_until = None;
    for (index, (item, grant)) in items.into_iter().zip(grants).enumerate() {
        let input = match item {
            Ok(input) => input.0,
            Err(error) => {
                rejected += 1;
                results.push(BatchEventResult::rejected(
                    index,
                    ApiErrorCode::InvalidBody,
                    error,
                ));
                continue;
            }
        };
        // Validate input
        let validation_err = validate_event_destination(&input.victim_ip)
            .and_then(|_| validate_string_len(&input.source, "source", MAX_STRING_LEN))
            .and_then(|_| validate_string_len(&input.victim_ip, "victim_ip", 64))
            .err();

        if let Some(err) = validation_err {
            rejected += 1;
            results.push(BatchEventResult::rejected(
                index,
                err.code(),
                err.public_message(),
            ));
            continue;
        }

        // Validation above refuses the over-long source, the only parsed item
        // without a grant; refuse it here too rather than trust that order.
        let Some(grant) = grant else {
            rejected += 1;
            results.push(BatchEventResult::rejected(
                index,
                ApiErrorCode::ValidationFailed,
                "source exceeds maximum length".into(),
            ));
            continue;
        };
        let action = input.action.clone();
        let result = match action.as_str() {
            "unban" => handle_unban(state.clone(), &grant, input).await,
            "ban" => {
                handle_ban_with_adapter(
                    state.clone(),
                    &grant,
                    input,
                    BanMapping::Direct,
                    &mut wait_until,
                )
                .await
            }
            _ => Err(AppError(PrefixdError::InvalidRequest(
                "unknown action; expected 'ban' or 'unban'".into(),
            ))),
        };

        match result {
            Ok((_status, Json(resp))) => {
                accepted += 1;
                results.push(BatchEventResult {
                    announcement_outcome: resp.announcement_outcome,
                    index,
                    event_id: resp.event_id,
                    status: resp.status,
                    mitigation_id: resp.mitigation_id,
                    mitigation_ids: resp.mitigation_ids,
                    kept_mitigation_ids: resp.kept_mitigation_ids,
                    rules: resp.rules,
                    code: None,
                    error: None,
                    details: None,
                    reason: resp.reason,
                    warning: resp.warning,
                });
            }
            Err(AppError(err)) => {
                rejected += 1;
                log_database_error(&err, "batch event");
                let body = ErrorResponse::from_error(&err);
                results.push(BatchEventResult {
                    details: body.details,
                    ..BatchEventResult::rejected(index, body.code, body.error)
                });
            }
        }
    }

    tracing::info!(
        accepted = accepted,
        rejected = rejected,
        total = results.len(),
        "batch event ingestion completed"
    );

    let status = if rejected > 0 {
        StatusCode::MULTI_STATUS
    } else {
        StatusCode::ACCEPTED
    };

    Ok((
        status,
        Json(BatchEventResponse {
            accepted,
            rejected,
            results,
        }),
    ))
}

/// A standby controller (ADR 027) refuses every state-changing API request with
/// `503`; reads stay available. `api_routes` applies this to its routes. The
/// configuration writes check the inserted [`crate::fence::Turn`] again after
/// they have waited for their locks.
pub async fn require_active_controller(
    State(state): State<Arc<AppState>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !request.method().is_safe() {
        match state.fence.begin_turn() {
            Ok(turn) => request.extensions_mut().insert(turn),
            Err(error) => return AppError(error).into_response(),
        };
    }
    next.run(request).await
}

// Error handling

/// Logs a database failure once, where its public text replaces it in an
/// answer. The display text stays in the log for diagnosis; value-bearing
/// driver messages are reduced to SQLSTATE and table, column and constraint
/// names. A budget timeout was already logged with its operation, phase and
/// cause. Only a lifecycle phase logs it; a caller outside a phase must log it
/// itself.
pub(crate) fn log_database_error(error: &PrefixdError, context: &'static str) {
    match error {
        PrefixdError::Database(_)
        | PrefixdError::SafelistCommitUnknown(_)
        | PrefixdError::CreationCommitUnknown(_) => {
            tracing::error!(
                error = %error,
                sqlstate = error.sqlstate().as_deref(),
                %context,
                "database request failed"
            );
        }
        PrefixdError::ReadStatementLimit(_) => {
            // The wrapped driver error can carry row detail; sqlstate and
            // context identify the client statement limit without it.
            tracing::error!(
                sqlstate = error.sqlstate().as_deref(),
                %context,
                "database request failed"
            );
        }
        _ => {}
    }
}

/// Logs the failure behind a generic server error once when its answer hides
/// the error text.
pub(crate) fn log_server_error(error: &PrefixdError, context: &'static str) {
    match error {
        // A lifecycle phase already logged a budget timeout. A caller outside
        // a phase must log it itself.
        PrefixdError::Standby | PrefixdError::FenceLost | PrefixdError::DatabaseBudgetExceeded => {}
        PrefixdError::Database(_)
        | PrefixdError::ReadStatementLimit(_)
        | PrefixdError::SafelistCommitUnknown(_)
        | PrefixdError::CreationCommitUnknown(_) => log_database_error(error, context),
        _ => tracing::error!(error = %error, %context, "request failed"),
    }
}

pub(crate) fn auth_status_error(status: StatusCode) -> PrefixdError {
    match status {
        StatusCode::UNAUTHORIZED => PrefixdError::unauthorized(
            UnauthorizedCause::AuthenticationRequired,
            "authentication required",
        ),
        _ => PrefixdError::forbidden(ForbiddenCause::Forbidden, "forbidden"),
    }
}

/// Logs the failure behind a status-only 500 answer, once.
pub(crate) fn internal_error(error: PrefixdError) -> StatusCode {
    log_server_error(&error, "status-only request");
    StatusCode::INTERNAL_SERVER_ERROR
}

pub struct AppError(pub(crate) PrefixdError);

impl From<PrefixdError> for AppError {
    fn from(error: PrefixdError) -> Self {
        Self(error)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let status = self.0.status_code();
        log_database_error(&self.0, "request");
        let body = ErrorResponse::from_error(&self.0);
        // Withdrawal middleware keeps the typed cause but replaces the public
        // message. Do not buffer or deserialize the response to recover it.
        (status, axum::Extension(body.code), Json(body)).into_response()
    }
}

#[cfg(test)]
mod timestamp_tests;

#[cfg(test)]
mod error_response_tests {
    use super::{AppError, ban_storage_error};
    use crate::error::PrefixdError;
    use axum::response::IntoResponse;

    #[test]
    fn ban_database_failures_are_retryable_but_an_undecodable_row_is_not() {
        for (error, status) in [
            (PrefixdError::Database(sqlx::Error::PoolTimedOut), 503),
            (PrefixdError::DatabaseBudgetExceeded, 503),
            (PrefixdError::Standby, 503),
            (
                PrefixdError::Database(sqlx::Error::Decode("bad row".into())),
                500,
            ),
            (PrefixdError::Internal("invalid stored status".into()), 500),
            (
                PrefixdError::conflict(crate::error::ConflictCause::ActiveMitigation, "owner"),
                409,
            ),
        ] {
            let name = format!("{error:?}");
            let mapped = ban_storage_error(error);
            assert_eq!(mapped.status_code().as_u16(), status, "{name}");
            assert!(!mapped.public_message().contains("bad row"), "{name}");
        }
    }

    #[tokio::test]
    async fn seeded_database_secret_never_appears_in_error_or_details() {
        let secret = "postgres://seed-user:seed-password@db.example/prefixd?password=seed-canary";
        for (error, expected_code) in [
            (
                PrefixdError::Database(sqlx::Error::Protocol(secret.into())),
                "internal_error",
            ),
            (
                PrefixdError::WithdrawalCommitUnknown(sqlx::Error::Protocol(secret.into())),
                "withdrawal_unknown",
            ),
        ] {
            let response = AppError(error).into_response();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["code"], expected_code, "{text}");
            assert_eq!(
                body["error"],
                "The database could not complete the request; check the current state before retrying."
            );
            assert!(body.get("details").is_none(), "{text}");
            for fragment in ["seed-user", "seed-password", "seed-canary", "postgres://"] {
                assert!(!text.contains(fragment), "{fragment} leaked in {text}");
            }
        }
    }

    #[derive(Debug)]
    struct SeededStatementLimitError(String);

    impl std::fmt::Display for SeededStatementLimitError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for SeededStatementLimitError {}

    impl sqlx::error::DatabaseError for SeededStatementLimitError {
        fn message(&self) -> &str {
            &self.0
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some("57014".into())
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn seeded_statement_limit_error(secret: &str) -> PrefixdError {
        PrefixdError::ReadStatementLimit(sqlx::Error::Database(Box::new(
            SeededStatementLimitError(secret.into()),
        )))
    }

    #[tokio::test]
    async fn read_statement_limit_logs_database_request_with_sqlstate_and_no_secret() {
        let secret = "postgres://seed-user:seed-password@db.example/prefixd?password=seed-canary";
        let error = seeded_statement_limit_error(secret);
        assert_eq!(error.sqlstate().as_deref(), Some("57014"));
        assert_eq!(
            error.to_string(),
            "database read canceled at the client statement limit"
        );
        let logs = crate::test_support::CapturedLogs::default();
        let _guard = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let response = AppError(error).into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "internal_error", "{text}");
        assert_eq!(
            body["error"],
            "The database could not complete the request; check the current state before retrying."
        );
        assert!(body.get("details").is_none(), "{text}");
        for fragment in ["seed-user", "seed-password", "seed-canary", "postgres://"] {
            assert!(!text.contains(fragment), "{fragment} leaked in {text}");
        }
        let captured = logs.text();
        let lines: Vec<_> = captured
            .lines()
            .filter(|line| line.contains("database request failed"))
            .collect();
        assert_eq!(lines.len(), 1, "{captured}");
        assert!(lines[0].contains("sqlstate=\"57014\""), "{captured}");
        for fragment in ["seed-user", "seed-password", "seed-canary", "postgres://"] {
            assert!(
                !captured.contains(fragment),
                "{fragment} leaked in {captured}"
            );
        }

        logs.clear();
        assert_eq!(
            super::internal_error(seeded_statement_limit_error(secret)),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let captured = logs.text();
        let lines: Vec<_> = captured
            .lines()
            .filter(|line| line.contains("database request failed"))
            .collect();
        assert_eq!(lines.len(), 1, "{captured}");
        assert!(lines[0].contains("sqlstate=\"57014\""), "{captured}");
        assert!(
            !captured.contains("seed-") && !captured.contains("postgres://"),
            "{captured}"
        );
    }

    #[test]
    fn public_error_conversion_does_not_log_a_budget_timeout_again() {
        let logs = crate::test_support::CapturedLogs::default();
        let _guard = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let response = AppError(PrefixdError::DatabaseBudgetExceeded).into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(logs.text().is_empty(), "{}", logs.text());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AppState, Arc, CreationActor, decode_list_cursor, encode_list_cursor,
        persist_new_mitigation,
    };
    use crate::db::ListCursor;
    use jiff::Timestamp;
    use uuid::Uuid;

    #[test]
    fn unordered_corroboration_score_has_an_explanation() {
        for (score, threshold) in [(0.5, f32::NAN), (f32::NAN, 0.5)] {
            assert_eq!(
                super::corroboration_reason(
                    super::ConfidenceInput::Present,
                    score,
                    threshold,
                    1,
                    1
                ),
                "No mitigation: group confidence could not be compared with the minimum."
            );
            assert_eq!(
                super::corroboration_reason(
                    super::ConfidenceInput::Present,
                    score,
                    threshold,
                    1,
                    2
                ),
                "No mitigation: group confidence could not be compared with the minimum; 1 distinct source; minimum 2."
            );
        }
    }

    #[test]
    fn test_cursor_encoding_known_value() {
        let timestamp = "2026-10-18T00:00:00+00:00".parse::<Timestamp>().unwrap();
        let id = Uuid::from_u128(1);
        let encoded =
            "MjAyNi0xMC0xOFQwMDowMDowMCswMDowMAowMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDE";
        for prefix in ["e1.", "a1.", "s1."] {
            let cursor = format!("{prefix}{encoded}");
            assert_eq!(encode_list_cursor(timestamp, id, prefix), cursor);
            assert_eq!(
                decode_list_cursor(&cursor, prefix),
                Some(ListCursor { timestamp, id })
            );
        }
    }

    #[tokio::test]
    async fn admission_refuses_unencodable_components_in_both_modes_before_any_rpc() {
        // Enforced persistence moves process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        use crate::bgp::MockAnnouncer;
        use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings};
        use crate::db::{MockRepository, RepositoryTrait};
        use crate::domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
        };
        for mode in [OperationMode::DryRun, OperationMode::Enforced] {
            // The control speaker encodes source ports; the other has not opted in.
            for supported in [false, true] {
                let mut settings: Settings =
                    crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
                settings.bgp.mode = BgpMode::Mock;
                settings.bgp.rustbgpd = None;
                settings.mode = mode;
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(if supported {
                    MockAnnouncer::new()
                } else {
                    MockAnnouncer::without_match_support()
                });
                let state = AppState::new(
                    settings,
                    Inventory::new(vec![]),
                    Playbooks { playbooks: vec![] },
                    repo.clone(),
                    speaker.clone(),
                    ".".into(),
                )
                .unwrap();
                let mut mitigation = Mitigation::from_intent(
                    MitigationIntent {
                        event_id: Uuid::new_v4(),
                        customer_id: None,
                        service_id: None,
                        pop: state.settings.pop.clone(),
                        match_criteria: MatchCriteria {
                            dst_prefix: "192.0.2.1/32".into(),
                            protocol: Some(17),
                            src_ports: vec![123],
                            ..Default::default()
                        },
                        action_type: ActionType::Discard,
                        action_params: ActionParams::default(),
                        ttl_seconds: 60,
                        reason: "test".into(),

                        unban_hold_seconds: 0,
                    },
                    "192.0.2.1".into(),
                    AttackVector::UdpFlood,
                );
                let result = persist_new_mitigation(
                    &state,
                    state.repo.as_ref(),
                    &mut mitigation,
                    &CreationActor::detector("test"),
                    &state.fence.begin_turn().unwrap(),
                    None,
                    None,
                )
                .await;
                let persisted = repo.get_mitigation(mitigation.mitigation_id).await.unwrap();
                if supported {
                    assert!(result.unwrap().is_none(), "{mode:?}");
                    assert!(persisted.is_some());
                } else {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("cannot encode the source port match"),
                        "{mode:?}"
                    );
                    assert!(persisted.is_none());
                }
                let announced = supported && mode == OperationMode::Enforced;
                assert_eq!(speaker.announced_count().await, usize::from(announced));
            }
        }
    }

    #[tokio::test]
    async fn match_opt_ins_refuse_alike_in_both_modes_and_dry_run_persists_without_rpc() {
        // Enforced persistence moves process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        use crate::bgp::MockAnnouncer;
        use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings};
        use crate::db::{MockRepository, RepositoryTrait};
        use crate::domain::{
            ActionParams, ActionType, AttackVector, FragmentMatch, MatchCriteria, Mitigation,
            MitigationIntent,
        };
        use crate::guardrails::Guardrails;
        let mut refusals = Vec::new();
        for mode in [OperationMode::DryRun, OperationMode::Enforced] {
            for allowed in [false, true] {
                let mut settings: Settings =
                    crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
                settings.bgp.mode = BgpMode::Mock;
                settings.bgp.rustbgpd = None;
                settings.mode = mode;
                settings.guardrails.allow_fragment_match = allowed;
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(MockAnnouncer::new());
                let state = AppState::new(
                    settings,
                    Inventory::new(vec![]),
                    Playbooks { playbooks: vec![] },
                    repo.clone(),
                    speaker.clone(),
                    ".".into(),
                )
                .unwrap();
                let intent = MitigationIntent {
                    event_id: Uuid::new_v4(),
                    customer_id: None,
                    service_id: None,
                    pop: state.settings.pop.clone(),
                    match_criteria: MatchCriteria {
                        dst_prefix: "192.0.2.1/32".into(),
                        protocol: Some(17),
                        fragment: Some(FragmentMatch::NonFirst),
                        ..Default::default()
                    },
                    action_type: ActionType::Police,
                    action_params: ActionParams {
                        rate_bps: Some(1_000_000),
                        ..Default::default()
                    },
                    ttl_seconds: 60,
                    reason: "test".into(),

                    unban_hold_seconds: 0,
                };
                // The same sequence both creation handlers run.
                let guardrails = Guardrails::with_timers(
                    state.settings.guardrails.clone(),
                    state.settings.quotas.clone(),
                    &state.settings.timers,
                );
                let checked = guardrails.validate(&intent, repo.as_ref(), false).await;
                let mut mitigation =
                    Mitigation::from_intent(intent, "192.0.2.1".into(), AttackVector::UdpFlood);
                if allowed {
                    checked.unwrap();
                    let outcome = persist_new_mitigation(
                        &state,
                        state.repo.as_ref(),
                        &mut mitigation,
                        &CreationActor::detector("test"),
                        &state.fence.begin_turn().unwrap(),
                        None,
                        None,
                    )
                    .await
                    .unwrap();
                    assert!(outcome.is_none(), "{mode:?}");
                    let persisted = repo
                        .get_mitigation(mitigation.mitigation_id)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(persisted.origin_mode, Some(mode));
                    assert_eq!(
                        persisted.match_criteria.fragment,
                        Some(FragmentMatch::NonFirst)
                    );
                } else {
                    refusals.push(checked.unwrap_err().to_string());
                    assert!(
                        repo.get_mitigation(mitigation.mitigation_id)
                            .await
                            .unwrap()
                            .is_none()
                    );
                }
                let announced = allowed && mode == OperationMode::Enforced;
                assert_eq!(speaker.announced_count().await, usize::from(announced));
            }
        }
        // One refusal per mode, identical in both.
        assert_eq!(refusals.len(), 2);
        assert_eq!(refusals[0], refusals[1]);
        assert!(refusals[0].contains("guardrails.allow_fragment_match=false"));
    }

    #[test]
    fn test_cursor_decode_rejects_invalid_input() {
        let encoded =
            "MjAyNi0xMC0xOFQwMDowMDowMCswMDowMAowMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDE";
        for prefix in ["e1.", "a1.", "s1."] {
            for value in [
                format!("{encoded}="),                         // Padding is not accepted.
                format!("{}F", &encoded[..encoded.len() - 1]), // Nonzero unused trailing bits.
                format!("{encoded}\n"),
                "*".into(),
                "a".into(),
                "_w".into(), // Decodes to invalid UTF-8.
                "bm90LWEtdGltZXN0YW1w".into(),
                "MjAyNi0xMC0xOFQwMDowMDowMCswMDowMA".into(), // Superseded timestamp-only position.
                String::new(),
            ] {
                let cursor = format!("{prefix}{value}");
                assert_eq!(
                    decode_list_cursor(&cursor, prefix),
                    None,
                    "accepted cursor {cursor:?}"
                );
            }
        }
    }

    /// Manual blackholes through the router (ADR 027 slice 6).
    mod blackhole {
        use super::{AppState, Arc};
        use crate::bgp::{FaultyBlackholes, FlowSpecAnnouncer};
        use crate::config::{AuthMode, BgpMode, Customer, Inventory, OperationMode, Playbooks};
        use crate::db::{ListParams, MockRepository, RepositoryTrait};
        use crate::domain::OperatorRole;
        use crate::observability::metrics::{GUARDRAIL_REJECTIONS, METRICS_TEST_LOCK};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::response::IntoResponse;
        use serde_json::{Value, json};
        use std::sync::atomic::Ordering::SeqCst;
        use tower::ServiceExt;

        fn state(
            mode: OperationMode,
            repo: Arc<MockRepository>,
            speaker: Arc<dyn FlowSpecAnnouncer>,
            auth: AuthMode,
        ) -> Arc<AppState> {
            let mut settings: crate::config::Settings =
                crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
            settings.bgp.mode = BgpMode::Mock;
            settings.bgp.rustbgpd = None;
            settings.mode = mode;
            settings.http.auth.mode = AuthMode::None;
            settings.blackhole.enabled = true;
            settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
            settings.blackhole.next_hop_ipv6 = Some("2001:db8:ffff::66".parse().unwrap());
            let inventory = Inventory::new(vec![Customer {
                customer_id: "customer-a".into(),
                name: "Customer A".into(),
                prefixes: vec!["203.0.113.0/24".into()],
                services: vec![],
            }]);
            let mut state = AppState::new(
                settings,
                inventory,
                Playbooks { playbooks: vec![] },
                repo,
                speaker,
                ".".into(),
            )
            .unwrap();
            let cached = Arc::get_mut(&mut state).unwrap();
            cached.settings.http.auth.mode = auth;
            state
        }

        fn create(victim: &str, confirm: Option<&str>) -> Value {
            json!({"reason": "attack on victim", "victim_ip": victim,
                "confirm_victim_ip": confirm, "action": "blackhole", "ttl_seconds": 600})
        }

        async fn send(
            app: &axum::Router,
            path: &str,
            auth: Option<(&str, &str)>,
            body: Value,
        ) -> (StatusCode, Value) {
            let mut request = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json");
            if let Some((name, value)) = auth {
                request = request.header(name, value);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let cookie = response
                .headers()
                .get(axum::http::header::SET_COOKIE)
                .map(|value| {
                    value
                        .to_str()
                        .unwrap()
                        .split(';')
                        .next()
                        .unwrap()
                        .to_owned()
                });
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let mut json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            if let Some(cookie) = cookie {
                json["cookie"] = cookie.into();
            }
            (status, json)
        }

        #[test]
        fn rule_details_leave_provider_markers_out() {
            use super::super::*;
            let mut row: Mitigation = Mitigation::from_intent(
                crate::domain::MitigationIntent {
                    event_id: Uuid::new_v4(),
                    customer_id: None,
                    service_id: None,
                    pop: "test".into(),
                    match_criteria: MatchCriteria {
                        dst_prefix: "203.0.113.10/32".into(),
                        ..Default::default()
                    },
                    action_type: ActionType::Blackhole,
                    action_params: serde_json::from_value(json!({"blackhole": {
                        "prefix": "203.0.113.10/32", "next_hop": "192.0.2.66",
                        "communities": [], "owner": "",
                        "large_communities": [[64500, 1, 1], [64500, 900, 1]],
                    }}))
                    .unwrap(),
                    ttl_seconds: 60,
                    unban_hold_seconds: 0,
                    reason: "test".into(),
                },
                "203.0.113.10".into(),
                crate::domain::AttackVector::Unknown,
            );
            let shown = |row: &Mitigation| {
                serde_json::to_value(MitigationResponse::from(row)).unwrap()["blackhole"]
                    ["large_communities"]
                    .clone()
            };
            // Control: on a local row it is an ordinary configured community.
            assert_eq!(shown(&row), json!(["64500:1:1", "64500:900:1"]));
            row.upstreams = Some(
                serde_json::from_value(
                    json!({"providers": [{"name": "transit-a", "marker": "64500:900:1"}]}),
                )
                .unwrap(),
            );
            assert_eq!(shown(&row), json!(["64500:1:1"]));
        }

        async fn login(
            app: &axum::Router,
            repo: &MockRepository,
            name: &str,
            role: OperatorRole,
        ) -> String {
            use argon2::{Argon2, PasswordHasher};
            let salt = b"blackhole-api-test";
            let hash = Argon2::default()
                .hash_password_with_salt(b"blackhole-password", salt)
                .unwrap()
                .to_string();
            repo.create_operator(
                name,
                &hash,
                role,
                None,
                &crate::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
            let (status, body) = send(
                app,
                "/v1/auth/login",
                None,
                json!({"username": name, "password": "blackhole-password"}),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            body["cookie"].as_str().unwrap().to_owned()
        }

        async fn audit_len(repo: &MockRepository) -> usize {
            repo.list_audit(&ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .len()
        }

        /// Operator sessions and bearer tokens get 403, a confirmation mismatch gets
        /// 400, and neither saves a row or audit entry; Admin then succeeds in dry-run
        /// and the response and WebSocket carry the frozen route.
        #[tokio::test]
        async fn manual_blackhole_needs_admin_and_exact_confirmation() {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let state = state(
                OperationMode::DryRun,
                repo.clone(),
                speaker.clone(),
                AuthMode::Credentials,
            );
            let mut feed = state.ws_broadcast.subscribe();
            let app = crate::api::create_test_router(state);
            let admin = login(&app, &repo, "bh-admin", OperatorRole::Admin).await;
            let operator = login(&app, &repo, "bh-operator", OperatorRole::Operator).await;
            let token = repo.mint_token_for_test(
                "bh-operator-token",
                crate::domain::TokenScope::Operator,
                None,
            );
            let authorization = format!("Bearer {token}");
            let before = audit_len(&repo).await;
            let victim = "203.0.113.10";
            let bearer = ("authorization", authorization.as_str());
            let mut invalid = create(victim, Some(victim));
            invalid["reason"] = json!(" \t");
            invalid["protocol"] = json!("udp");
            let (status, answer) = send(
                &app,
                "/v1/mitigations",
                Some(("cookie", admin.as_str())),
                invalid,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(
                answer["error"]
                    .as_str()
                    .unwrap()
                    .contains("a blackhole requires a reason"),
                "{answer}"
            );
            for (auth, body, expected) in [
                (bearer, create(victim, Some(victim)), StatusCode::FORBIDDEN),
                (
                    ("cookie", operator.as_str()),
                    create(victim, Some(victim)),
                    StatusCode::FORBIDDEN,
                ),
                (
                    ("cookie", admin.as_str()),
                    create(victim, Some("203.0.113.11")),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    ("cookie", admin.as_str()),
                    create(victim, Some(" 203.0.113.10")),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    ("cookie", admin.as_str()),
                    create(victim, None),
                    StatusCode::BAD_REQUEST,
                ),
            ] {
                let (status, response) = send(&app, "/v1/mitigations", Some(auth), body).await;
                assert_eq!(status, expected, "{auth:?}: {response}");
                assert_eq!(repo.count_active_global().await.unwrap(), 0);
                assert_eq!(audit_len(&repo).await, before);
            }
            let (status, response) = send(
                &app,
                "/v1/mitigations",
                Some(("cookie", &admin)),
                create(victim, Some(victim)),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{response}");
            assert_eq!(response["action_type"], "blackhole");
            assert_eq!(response["origin_mode"], "dry-run");
            assert_eq!(response["dst_prefix"], "203.0.113.10/32");
            assert_eq!(
                response["blackhole"],
                json!({"next_hop": "192.0.2.66", "communities": ["65535:666"], "large_communities": []})
            );
            assert_eq!(repo.count_active_global().await.unwrap(), 1);
            assert_eq!(audit_len(&repo).await, before + 1);
            // Dry-run sends nothing to the speaker.
            assert_eq!(speaker.adds.load(SeqCst), 0);
            assert!(speaker.routes().await.is_empty());
            let message = serde_json::to_value(feed.try_recv().unwrap()).unwrap();
            assert_eq!(message["type"], "mitigation_created");
            assert_eq!(message["mitigation"]["blackhole"], response["blackhole"]);
            // An operator token keeps Operator access to FlowSpec creation.
            let (status, _) = send(
                &app,
                "/v1/mitigations",
                Some(bearer),
                json!({"reason": "r", "victim_ip": "203.0.113.12", "protocol": "udp",
                    "dst_ports": [53], "action": "discard", "ttl_seconds": 120}),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);
            // FlowSpec still requires a protocol with the same 422 as before.
            let (status, _) = send(
                &app,
                "/v1/mitigations",
                Some(bearer),
                json!({"reason": "r", "victim_ip": "203.0.113.13", "action": "discard",
                    "ttl_seconds": 120}),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        }

        #[tokio::test]
        async fn manual_blackhole_warns_only_with_a_vpn_default() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            for vpn in [false, true] {
                let mut state = state(
                    OperationMode::Enforced,
                    Arc::new(MockRepository::new()),
                    Arc::new(FaultyBlackholes::default()),
                    AuthMode::None,
                );
                let settings = &mut Arc::get_mut(&mut state).unwrap().settings;
                if vpn {
                    settings.bgp.default_scope = "TRANSIT".into();
                    settings.bgp.vpn_scopes = crate::config::parse_yaml(
                        "TRANSIT: {family: ipv4, rd: '64500:40', route_targets: ['64500:777']}",
                    )
                    .unwrap();
                }
                settings.blackhole.leased = true;
                settings.blackhole.upstreams = crate::config::parse_yaml(
                    "[{name: transit-a, marker: '64500:900:1', prefixes: [203.0.113.0/24],\
                      edge_routers: [198.51.100.9], tested_ipv4: 2026-12-01}]",
                )
                .unwrap();
                let app = crate::api::create_test_router(
                    state
                        .with_lease(Arc::new(crate::domain::LeaseKeeper::new("test".into(), 60)))
                        .unwrap(),
                );
                let answer = app
                    .clone()
                    .oneshot(
                        Request::get("/v1/config/settings")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(answer.status(), StatusCode::OK);
                let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
                    .await
                    .unwrap();
                let config: Value = serde_json::from_slice(&bytes).unwrap();
                let warning = config["settings"]["blackhole"].get("warning");
                for (host, provider) in [("203.0.113.10", false), ("203.0.113.11", true)] {
                    let mut body = create(host, Some(host));
                    if provider {
                        body["upstreams"] = json!(["transit-a"]);
                    }
                    let (status, row) = send(&app, "/v1/mitigations", None, body).await;
                    assert_eq!(status, StatusCode::CREATED, "{row}");
                    assert_eq!(row["blackhole"].get("warning"), warning);
                }
                assert_eq!(warning.is_some(), vpn);
                if let Some(text) = warning {
                    let text = text.as_str().unwrap();
                    assert!(text.contains("global") && text.contains("VRF"), "{text}");
                }
            }
        }

        /// A provider blackhole is an Admin's in every auth mode, and only its
        /// withdrawal is an Operator's. `none` and `mtls` act as Admin, as for
        /// every other action.
        #[tokio::test]
        async fn a_blackhole_with_providers_needs_admin_in_every_auth_mode() {
            use crate::domain::TokenScope;
            let _metrics = METRICS_TEST_LOCK.lock().await;
            for mode in [AuthMode::None, AuthMode::Mtls, AuthMode::Credentials] {
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(FaultyBlackholes::default());
                let mut state = state(OperationMode::Enforced, repo.clone(), speaker.clone(), mode);
                Arc::get_mut(&mut state)
                    .unwrap()
                    .settings
                    .blackhole
                    .upstreams = crate::config::parse_yaml(
                    "[{name: transit-a, marker: '64500:900:1', prefixes: [203.0.113.0/24],\
                      edge_routers: [198.51.100.9], tested_ipv4: 2026-12-01}]",
                )
                .unwrap();
                Arc::get_mut(&mut state).unwrap().settings.blackhole.leased = true;
                let state = state
                    .with_lease(Arc::new(crate::domain::LeaseKeeper::new("test".into(), 60)))
                    .unwrap();
                let app = crate::api::create_test_router(state);
                let change = |answer: &Value| {
                    let id = answer["mitigation_id"].as_str().unwrap();
                    (
                        format!("/v1/mitigations/{id}/upstreams"),
                        json!({
                            "upstreams": [], "ttl_seconds": 900, "expected_updated_at": answer["updated_at"], "reason": "still needed"
                        }),
                    )
                };
                let request = |victim: &str| {
                    let mut body = create(victim, Some(victim));
                    body["upstreams"] = json!(["transit-a"]);
                    body
                };
                let path = "/v1/mitigations";
                if mode != AuthMode::Credentials {
                    let (status, answer) = send(&app, path, None, request("203.0.113.10")).await;
                    assert_eq!(status, StatusCode::CREATED, "{mode:?}: {answer}");
                    let (path, body) = change(&answer);
                    let (status, answer) = send(&app, &path, None, body).await;
                    assert_eq!(status, StatusCode::OK, "{mode:?}: {answer}");
                    continue;
                }
                let bearer = |name: &str, scope, source| {
                    let token = repo.mint_token_for_test(name, scope, source);
                    ("authorization", format!("Bearer {token}"))
                };
                let operator = login(&app, &repo, "up-operator", OperatorRole::Operator).await;
                let viewer = login(&app, &repo, "up-viewer", OperatorRole::Viewer).await;
                let admin = login(&app, &repo, "up-admin", OperatorRole::Admin).await;
                let operator_token = bearer("up-operator-token", TokenScope::Operator, None);
                let ingest = bearer("up-ingest", TokenScope::Ingest, Some("fastnetmon"));
                let before = audit_len(&repo).await;
                for (header, value) in [
                    ("cookie", operator.clone()),
                    ("cookie", viewer),
                    operator_token.clone(),
                    ingest.clone(),
                ] {
                    let auth = Some((header, value.as_str()));
                    let (status, answer) = send(&app, path, auth, request("203.0.113.10")).await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
                    // The role comes first: a mistake in the body is not told.
                    let mut typo = request("203.0.113.10");
                    typo["upstream"] = json!([]);
                    let (status, _) = send(&app, path, auth, typo).await;
                    assert_eq!(status, StatusCode::FORBIDDEN);
                }
                let (status, _) = send(&app, path, None, request("203.0.113.10")).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(repo.count_active_global().await.unwrap(), 0);
                assert_eq!(audit_len(&repo).await, before);
                assert_eq!(speaker.all_adds(), 0);

                let admin_token = bearer("up-admin-token", TokenScope::Admin, None);
                for (creator, ender, victim) in [
                    (("cookie", admin), ("cookie", operator), "203.0.113.10"),
                    (admin_token, operator_token, "203.0.113.11"),
                ] {
                    let auth = Some((creator.0, creator.1.as_str()));
                    let (status, answer) = send(&app, path, auth, request(victim)).await;
                    assert_eq!(status, StatusCode::CREATED, "{answer}");
                    let (change_path, change_body) = change(&answer);
                    for denied in [&ender, &ingest] {
                        let auth = Some((denied.0, denied.1.as_str()));
                        assert_eq!(
                            send(&app, &change_path, auth, change_body.clone()).await.0,
                            StatusCode::FORBIDDEN
                        );
                    }
                    assert_eq!(
                        send(&app, &change_path, None, change_body.clone()).await.0,
                        StatusCode::UNAUTHORIZED
                    );
                    let (status, changed) = send(&app, &change_path, auth, change_body).await;
                    assert_eq!(status, StatusCode::OK, "{changed}");
                    let id = answer["mitigation_id"].as_str().unwrap();
                    let path = format!("{path}/{id}/withdraw");
                    let body = json!({"reason": "over"});
                    let auth = Some((ingest.0, ingest.1.as_str()));
                    let (status, _) = send(&app, &path, auth, body.clone()).await;
                    assert_eq!(status, StatusCode::FORBIDDEN);
                    let auth = Some((ender.0, ender.1.as_str()));
                    let (status, answer) = send(&app, &path, auth, body).await;
                    assert_eq!(status, StatusCode::OK, "{answer}");
                }
            }
        }

        /// Enforced creation adds the route; the ADR's 409s and the unconfirmed
        /// outcome surface through the API; withdrawal deletes the route with an
        /// audit entry, and a pending withdrawal blocks a new blackhole.
        #[tokio::test]
        async fn manual_blackhole_enforced_conflicts_and_withdrawal() {
            use crate::bgp::{BlackholeRoute, BlackholeSpeaker};
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker.clone(),
                AuthMode::None,
            );
            let app = crate::api::create_test_router(state);
            let post = |victim: &'static str| {
                send(&app, "/v1/mitigations", None, create(victim, Some(victim)))
            };

            let (status, created) = post("203.0.113.10").await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            assert_eq!(created["origin_mode"], "enforced");
            assert!(created.get("announcement_outcome").is_none());
            assert_eq!(speaker.adds.load(SeqCst), 1);
            assert_eq!(
                speaker.routes().await[0].prefix().to_string(),
                "203.0.113.10/32"
            );

            let (status, conflict) = post("203.0.113.10").await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(
                conflict["error"].as_str().unwrap().contains("active owner"),
                "{conflict}"
            );

            let untracked = BlackholeRoute::new(
                "203.0.113.20/32".parse().unwrap(),
                "192.0.2.99".parse().unwrap(),
                vec![],
                vec![],
            )
            .unwrap();
            speaker
                .inner
                .announce_blackhole(&untracked, crate::fence::fixture::auth())
                .await
                .unwrap();
            let (status, conflict) = post("203.0.113.20").await;
            assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
            assert_eq!(repo.count_active_global().await.unwrap(), 1);

            speaker.fail_adds.store(true, SeqCst);
            let (status, unconfirmed) = post("203.0.113.30").await;
            assert_eq!(status, StatusCode::ACCEPTED, "{unconfirmed}");
            assert_eq!(unconfirmed["announcement_outcome"], "unconfirmed");
            speaker.fail_adds.store(false, SeqCst);

            // Withdrawal through the existing endpoint deletes the frozen route.
            let id = created["mitigation_id"].as_str().unwrap();
            let (status, withdrawn) = send(
                &app,
                &format!("/v1/mitigations/{id}/withdraw"),
                None,
                json!({"reason": "attack over"}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{withdrawn}");
            assert_eq!(withdrawn["status"], "withdrawn");
            assert_eq!(withdrawn["blackhole"]["next_hop"], "192.0.2.66");
            assert_eq!(speaker.routes().await, [untracked]);
            let audit = repo
                .list_audit(&ListParams {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(audit.iter().any(|entry| entry.action == "withdraw"
                && entry.target_id.as_deref() == Some(id)
                && entry.details["reason"] == "anonymous: attack over"));

            // A withdrawal left pending blocks a new blackhole for the victim.
            let (status, second) = post("203.0.113.11").await;
            assert_eq!(status, StatusCode::CREATED, "{second}");
            speaker.withdraw_fault.store(1, SeqCst);
            let id = second["mitigation_id"].as_str().unwrap();
            let (status, _) = send(
                &app,
                &format!("/v1/mitigations/{id}/withdraw"),
                None,
                json!({"reason": "attack over"}),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let (status, conflict) = post("203.0.113.11").await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(
                conflict["error"]
                    .as_str()
                    .unwrap()
                    .contains("pending withdrawal"),
                "{conflict}"
            );
        }

        /// Detail and health read the reconciler's export snapshot: not observed
        /// before a pass, then per-peer dispositions joined with sessions, and an
        /// unexported blackhole degrades health with its reason. A speaker
        /// without the read reports unsupported, never an empty peer list.
        #[tokio::test]
        async fn blackhole_export_evidence_in_detail_and_health() {
            use crate::bgp::{
                ExportDisposition, MockAnnouncer, PeerExport, PeerStatus, SessionState,
            };
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let peer = |address: &str, state| PeerStatus {
                name: address.into(),
                address: address.into(),
                state,
                ..PeerStatus::default()
            };
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![
                peer("192.0.2.10", SessionState::Established),
                peer("192.0.2.11", SessionState::Active),
            ]));
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker.clone(),
                AuthMode::None,
            );
            let reconciler = crate::scheduler::ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_app_state(state.clone());
            let app = crate::api::create_test_router(state.clone());
            let (status, created) = send(
                &app,
                "/v1/mitigations",
                None,
                create("203.0.113.10", Some("203.0.113.10")),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            assert!(created.get("export_evidence").is_none(), "detail only");
            let path = format!(
                "/v1/mitigations/{}",
                created["mitigation_id"].as_str().unwrap()
            );

            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["status"], "not_observed");
            assert_eq!(detail["export_evidence"]["peers"], json!([]));

            reconciler.reconcile().await.unwrap();
            let (_, detail) = get(&app, &path).await;
            let evidence = &detail["export_evidence"];
            assert_eq!(evidence["status"], "observed", "{evidence}");
            assert_eq!(evidence["peers"][0]["peer_address"], "192.0.2.10");
            assert_eq!(evidence["peers"][0]["disposition"], "committed");
            assert_eq!(
                evidence["not_established_peers"],
                json!([{"peer_address": "192.0.2.11", "state": "active"}])
            );
            assert_eq!(
                evidence["counts"],
                json!({"committed": 1, "withheld": 0, "pending": 0})
            );
            assert!(evidence["warning"].is_null());
            // Keep this export test on an all-established current session set;
            // router-session health has its own tests below.
            speaker.set_peers(vec![peer("192.0.2.10", SessionState::Established)]);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(health["speaker"]["capabilities"]["blackhole_export"], true);
            let exports = &health["speaker"]["blackhole_exports"];
            assert_eq!(exports["blackholes"], 1);
            assert_eq!(exports["counts"]["committed"], 1);
            assert_eq!(exports["unexported"], json!([]));

            let original = evidence.clone();
            assert_eq!(original["historical"], false);
            // If a detail request attempted an export RPC, this would stall.
            speaker
                .stall_exports
                .store(true, std::sync::atomic::Ordering::SeqCst);
            state.fence.set(false);
            let (_, detail) =
                tokio::time::timeout(std::time::Duration::from_secs(1), get(&app, &path))
                    .await
                    .expect("detail reads the snapshot without an export RPC");
            assert_eq!(detail["export_evidence"]["historical"], true);
            assert_eq!(
                detail["export_evidence"]["observed_at"],
                original["observed_at"]
            );
            assert_eq!(detail["export_evidence"]["peers"], original["peers"]);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "standby");
            assert_eq!(health["speaker"]["blackhole_exports"]["historical"], true);
            state.fence.set(true);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(
                detail["export_evidence"]["historical"], true,
                "regaining alone is not a new observation"
            );
            // A loss/regain with no intervening read must invalidate the same snapshot too.
            state.fence.set(false);
            state.fence.set(true);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["historical"], true);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(
                health["status"], "degraded",
                "historical committed rows are not current health"
            );
            speaker
                .stall_exports
                .store(false, std::sync::atomic::Ordering::SeqCst);

            speaker.set_exports(
                "203.0.113.10/32".parse().unwrap(),
                Err("speaker unavailable".into()),
            );
            reconciler.reconcile().await.unwrap();
            let (_, detail) = get(&app, &path).await;
            let retained = &detail["export_evidence"];
            assert_eq!(retained["status"], "error");
            assert_eq!(retained["historical"], true);
            assert_eq!(retained["observed_at"], original["observed_at"]);
            assert_eq!(retained["peers"], original["peers"]);
            assert!(
                retained["error"]
                    .as_str()
                    .unwrap()
                    .contains("speaker unavailable")
            );
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded");
            assert_eq!(health["speaker"]["blackhole_exports"]["errors"], 1);

            speaker.set_exports(
                "203.0.113.10/32".parse().unwrap(),
                Ok(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }]),
            );
            reconciler.reconcile().await.unwrap();
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["historical"], false);
            assert_eq!(detail["export_evidence"]["status"], "observed");
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy");
            assert_eq!(health["speaker"]["blackhole_exports"]["historical"], false);

            // Export policy withholds it from the only Established peer.
            speaker.set_exports(
                "203.0.113.10/32".parse().unwrap(),
                Ok(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Withheld,
                    reason: "export_policy".into(),
                    explain_code: "policy_denied".into(),
                    detail: "export policy denied this route".into(),
                    advertised_path_id: 0,
                }]),
            );
            reconciler.reconcile().await.unwrap();
            assert_eq!(
                crate::observability::metrics::BLACKHOLE_UNEXPORTED
                    .with_label_values(&["export_policy"])
                    .get(),
                1.0
            );
            let (_, detail) = get(&app, &path).await;
            let evidence = &detail["export_evidence"];
            assert_eq!(evidence["peers"][0]["explain_code"], "policy_denied");
            assert_eq!(evidence["warning"]["reason"], "export_policy");
            let text = evidence.to_string().to_lowercase();
            assert!(
                !text.contains("enforc") && !text.contains("install"),
                "{text}"
            );
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            let unexported = &health["speaker"]["blackhole_exports"]["unexported"][0];
            assert_eq!(unexported["prefix"], "203.0.113.10/32");
            assert_eq!(unexported["reason"], "export_policy");
            assert_eq!(
                unexported["message"],
                "Export policy denies it toward every Established peer; check the speaker's export policy."
            );

            // A failed read keeps the evidence but cannot sustain the alert.
            let failed = || {
                speaker.set_exports(
                    "203.0.113.10/32".parse().unwrap(),
                    Err("ListPathExportDispositions RPC failed: Unavailable".into()),
                )
            };
            failed();
            reconciler.reconcile().await.unwrap();
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["status"], "error");
            assert_eq!(detail["export_evidence"]["peers"], evidence["peers"]);
            assert_eq!(
                detail["export_evidence"]["observed_at"],
                evidence["observed_at"]
            );
            assert_eq!(detail["export_evidence"]["counts"]["withheld"], 0);
            assert_eq!(
                detail["export_evidence"]["warning"]["reason"],
                "export_policy"
            );
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            assert_eq!(health["speaker"]["blackhole_exports"]["errors"], 1);
            assert_eq!(
                crate::observability::metrics::BLACKHOLE_UNEXPORTED
                    .with_label_values(&["export_policy"])
                    .get(),
                0.0
            );

            // Failure after a committed read also leaves export unknown.
            speaker.set_exports(
                "203.0.113.10/32".parse().unwrap(),
                Ok(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }]),
            );
            reconciler.reconcile().await.unwrap();
            failed();
            reconciler.reconcile().await.unwrap();
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            assert_eq!(health["speaker"]["blackhole_exports"]["errors"], 1);

            // GoBGP cannot report export: unsupported, and health omits the summary.
            let gobgp = state_with_gobgp(repo.clone());
            let app = crate::api::create_test_router(gobgp);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["status"], "unsupported");
        }

        fn active_mitigation(ip: &str, origin: Option<OperationMode>) -> crate::domain::Mitigation {
            let mut mitigation = crate::domain::Mitigation::from_intent(
                crate::domain::MitigationIntent {
                    event_id: uuid::Uuid::new_v4(),
                    customer_id: None,
                    service_id: None,
                    pop: "iad1".into(),
                    match_criteria: crate::domain::MatchCriteria {
                        dst_prefix: format!("{ip}/32"),
                        protocol: Some(17),
                        dst_ports: vec![53],
                        ..Default::default()
                    },
                    action_type: crate::domain::ActionType::Discard,
                    action_params: crate::domain::ActionParams::default(),
                    ttl_seconds: 600,
                    reason: "health test".into(),
                    unban_hold_seconds: 0,
                },
                ip.into(),
                crate::domain::AttackVector::UdpFlood,
            );
            mitigation.activate();
            mitigation.origin_mode = origin;
            mitigation
        }

        #[tokio::test]
        async fn health_router_sessions_distinguish_disabled_and_latched_peers() {
            use crate::bgp::{MockAnnouncer, PeerAdminState, PeerStatus, SessionState};
            let repo = Arc::new(MockRepository::new());
            let peer = |name: &str, description: &str, state, admin_state, age| PeerStatus {
                name: name.into(),
                address: name.into(),
                state,
                description: Some(description.into()),
                admin_state,
                session_age_seconds: age,
            };
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![
                peer(
                    "192.0.2.10",
                    "edge-a",
                    SessionState::Established,
                    PeerAdminState::Enabled,
                    Some(1000.0),
                ),
                peer(
                    "192.0.2.11",
                    "edge-b",
                    SessionState::Active,
                    PeerAdminState::Enabled,
                    None,
                ),
                peer(
                    "192.0.2.12",
                    "disabled",
                    SessionState::Idle,
                    PeerAdminState::AdminDisabled,
                    None,
                ),
                peer(
                    "192.0.2.13",
                    "latched",
                    SessionState::Idle,
                    PeerAdminState::MaxPrefixLatched,
                    None,
                ),
                peer(
                    "192.0.2.14",
                    "crashed",
                    SessionState::Idle,
                    PeerAdminState::SessionCrashLatched,
                    None,
                ),
                peer(
                    "192.0.2.15",
                    "prefix-limit",
                    SessionState::Active,
                    PeerAdminState::PrefixCountLimit,
                    None,
                ),
                peer(
                    "192.0.2.16",
                    "operator",
                    SessionState::Idle,
                    PeerAdminState::OperatorDisabled,
                    None,
                ),
                peer(
                    "192.0.2.17",
                    "config",
                    SessionState::Idle,
                    PeerAdminState::ConfigAdminDown,
                    None,
                ),
            ]));
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker.clone(),
                AuthMode::None,
            );
            let app = crate::api::create_test_router(state.clone());
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(health["reasons"], json!([]));
            let sessions = &health["router_sessions"];
            assert_eq!(sessions["status"], "observed");
            assert_eq!(sessions["configured"], 8);
            assert_eq!(sessions["disabled"], 3);
            assert_eq!(
                sessions["admin_state"],
                json!({
                    "192.0.2.10":"enabled", "192.0.2.11":"enabled",
                    "192.0.2.12":"admin_disabled", "192.0.2.13":"max_prefix_latched",
                    "192.0.2.14":"session_crash_latched", "192.0.2.15":"pfx_ct",
                    "192.0.2.16":"operator_disabled", "192.0.2.17":"config_admin_down"
                })
            );
            assert_eq!(sessions["established"], 1);
            assert_eq!(
                sessions["down"],
                json!([
                    {"peer": "192.0.2.11", "state": "active", "description": "edge-b"},
                    {"peer": "192.0.2.13", "state": "max_prefix_latched", "description": "latched"},
                    {"peer": "192.0.2.14", "state": "session_crash_latched", "description": "crashed"},
                    {"peer": "192.0.2.15", "state": "pfx_ct", "description": "prefix-limit"}
                ])
            );

            repo.insert_mitigation(&active_mitigation(
                "203.0.113.10",
                Some(OperationMode::DryRun),
            ))
            .await
            .unwrap();
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(
                health["status"], "healthy",
                "dry-run rows do not degrade health"
            );
            assert_eq!(health["reasons"], json!([]));
            assert_eq!(health["active_mitigations"], 1);

            repo.insert_mitigation(&active_mitigation(
                "203.0.113.11",
                Some(OperationMode::Enforced),
            ))
            .await
            .unwrap();
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            assert_eq!(health["reasons"].as_array().unwrap().len(), 1);
            assert_eq!(health["reasons"][0]["code"], "router_session_down");
            assert!(
                health["reasons"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("router_sessions")
            );
            assert!(
                !health["reasons"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("192.0.2.11")
            );

            state.fence.set(false);
            let (_, standby) = get(&app, "/v1/health/detail").await;
            assert_eq!(standby["status"], "standby");
            assert_eq!(standby["reasons"], json!([]));
            assert_eq!(standby["router_sessions"], sessions.clone());
        }

        #[tokio::test]
        async fn health_router_sessions_no_peers_and_dry_run_mode() {
            use crate::bgp::{MockAnnouncer, PeerStatus, SessionState};
            let repo = Arc::new(MockRepository::new());
            let empty = Arc::new(MockAnnouncer::with_peers(Vec::new()));
            let enforced_state =
                state(OperationMode::Enforced, repo.clone(), empty, AuthMode::None);
            let app = crate::api::create_test_router(enforced_state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(health["reasons"], json!([]));
            assert_eq!(
                health["router_sessions"],
                json!({
                    "status": "no_peers",
                    "admin_state": {},
                    "configured": 0,
                    "disabled": 0,
                    "established": 0,
                    "down": []
                })
            );

            let repo = Arc::new(MockRepository::new());
            repo.insert_mitigation(&active_mitigation(
                "203.0.113.10",
                Some(OperationMode::Enforced),
            ))
            .await
            .unwrap();
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.20".into(),
                address: "192.0.2.20".into(),
                state: SessionState::Active,
                ..PeerStatus::default()
            }]));
            let state = state(OperationMode::DryRun, repo, speaker, AuthMode::None);
            let app = crate::api::create_test_router(state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(health["reasons"], json!([]));
            assert_eq!(health["mode"], "dry-run");
            assert_eq!(health["router_sessions"]["down"][0]["peer"], "192.0.2.20");
        }

        #[tokio::test]
        async fn health_router_sessions_exclude_all_disabled_peers_and_cap_down_list() {
            use crate::bgp::{MockAnnouncer, PeerAdminState, PeerStatus, SessionState};
            let repo = Arc::new(MockRepository::new());
            repo.insert_mitigation(&active_mitigation(
                "203.0.113.10",
                Some(OperationMode::Enforced),
            ))
            .await
            .unwrap();
            let disabled = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.1".into(),
                address: "192.0.2.1".into(),
                state: SessionState::Idle,
                admin_state: PeerAdminState::AdminDisabled,
                ..PeerStatus::default()
            }]));
            let disabled_state = state(
                OperationMode::Enforced,
                repo.clone(),
                disabled,
                AuthMode::None,
            );
            let app = crate::api::create_test_router(disabled_state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(health["reasons"], json!([]));
            assert_eq!(
                health["router_sessions"],
                json!({
                    "status": "observed",
                    "configured": 1,
                    "disabled": 1,
                    "admin_state": {"192.0.2.1":"admin_disabled"},
                    "established": 0,
                    "down": []
                })
            );

            let peers: Vec<_> = (1..=34)
                .map(|index| PeerStatus {
                    name: format!("peer-{index:02}"),
                    address: format!("198.51.100.{index}"),
                    state: SessionState::Idle,
                    ..PeerStatus::default()
                })
                .collect();
            let state = state(
                OperationMode::Enforced,
                repo,
                Arc::new(MockAnnouncer::with_peers(peers)),
                AuthMode::None,
            );
            let app = crate::api::create_test_router(state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            let sessions = &health["router_sessions"];
            assert_eq!(sessions["configured"], 34);
            assert_eq!(sessions["admin_state"]["peer-34"], "enabled");
            assert_eq!(sessions["disabled"], 0);
            assert_eq!(sessions["established"], 0);
            let down = sessions["down"].as_array().unwrap();
            assert_eq!(down.len(), 32);
            assert_eq!(down[0]["peer"], "peer-01");
            assert_eq!(down[31]["peer"], "peer-32");
        }

        #[tokio::test]
        async fn health_router_session_degrade_scopes_non_dry_run_to_controller_pop() {
            use crate::bgp::{MockAnnouncer, PeerStatus, SessionState};
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.20".into(),
                address: "192.0.2.20".into(),
                state: SessionState::Active,
                ..PeerStatus::default()
            }]));
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker,
                AuthMode::None,
            );
            let app = crate::api::create_test_router(state);
            let mut foreign = active_mitigation("203.0.113.10", Some(OperationMode::Enforced));
            foreign.pop = "other-pop".into();
            repo.insert_mitigation(&foreign).await.unwrap();
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(health["active_mitigations"], 1);
            assert_eq!(health["reasons"], json!([]));

            repo.insert_mitigation(&active_mitigation(
                "203.0.113.11",
                Some(OperationMode::Enforced),
            ))
            .await
            .unwrap();
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            assert_eq!(health["active_mitigations"], 2);
            assert_eq!(health["reasons"][0]["code"], "router_session_down");
        }

        #[tokio::test]
        async fn health_router_sessions_count_established_held_down_peers_as_down() {
            use crate::bgp::{MockAnnouncer, PeerAdminState, PeerStatus, SessionState};
            let peer = |name: &str, admin_state| PeerStatus {
                name: name.into(),
                address: name.into(),
                state: SessionState::Established,
                admin_state,
                session_age_seconds: Some(1000.0),
                ..PeerStatus::default()
            };
            for (admin_state, name) in [
                (PeerAdminState::MaxPrefixLatched, "max_prefix_latched"),
                (PeerAdminState::AdminStateUnknown, "admin_state_unknown"),
            ] {
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(MockAnnouncer::with_peers(vec![
                    peer("192.0.2.40", PeerAdminState::Enabled),
                    peer("192.0.2.41", admin_state),
                ]));
                let state = state(
                    OperationMode::Enforced,
                    repo.clone(),
                    speaker,
                    AuthMode::None,
                );
                let app = crate::api::create_test_router(state);
                repo.insert_mitigation(&active_mitigation(
                    "203.0.113.11",
                    Some(OperationMode::Enforced),
                ))
                .await
                .unwrap();
                let (_, health) = get(&app, "/v1/health/detail").await;
                let sessions = &health["router_sessions"];
                assert_eq!(sessions["configured"], 2, "{health}");
                assert_eq!(sessions["established"], 1, "{health}");
                assert_eq!(
                    sessions["down"],
                    json!([{"peer": "192.0.2.41", "state": name}]),
                    "{health}"
                );
                assert_eq!(health["status"], "degraded", "{health}");
                assert_eq!(health["reasons"][0]["code"], "router_session_down");
                // bgp_sessions keeps the raw FSM state.
                assert_eq!(health["bgp_sessions"]["192.0.2.41"], "established");
            }
        }

        #[tokio::test]
        async fn health_router_sessions_name_unknown_admin_state_and_bound_description() {
            use crate::bgp::{MockAnnouncer, PeerAdminState, PeerStatus, SessionState};
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.30".into(),
                address: "192.0.2.30".into(),
                state: SessionState::Idle,
                description: Some("x".repeat(80)),
                admin_state: PeerAdminState::AdminStateUnknown,
                session_age_seconds: None,
            }]));
            let state = state(OperationMode::Enforced, repo, speaker, AuthMode::None);
            let app = crate::api::create_test_router(state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            let down = &health["router_sessions"]["down"][0];
            assert_eq!(down["peer"], "192.0.2.30");
            assert_eq!(down["state"], "admin_state_unknown");
            assert_eq!(down["description"].as_str().unwrap().chars().count(), 64);
        }

        #[tokio::test(start_paused = true)]
        async fn health_operations_reports_each_incident_state() {
            use crate::bgp::MockAnnouncer;
            use crate::db::RepositoryTrait;
            use crate::scheduler::operations::seed_incident_evaluation;
            use std::sync::atomic::Ordering;
            let operations = |state: &Arc<AppState>| {
                let app = crate::api::create_test_router(state.clone());
                async move { get(&app, "/v1/health/detail").await.1["operations"].clone() }
            };
            let repo = Arc::new(MockRepository::new());
            let dry = state(
                OperationMode::DryRun,
                repo.clone(),
                Arc::new(MockAnnouncer::new()),
                AuthMode::None,
            );
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                Arc::new(MockAnnouncer::new()),
                AuthMode::None,
            );
            // Before the first pass nothing is evaluated.
            assert_eq!(operations(&state).await["status"], "not_evaluated");
            // A first pass alone is not enough: no evaluator step completed.
            seed_incident_evaluation(&state, false);
            let pending = operations(&state).await;
            assert_eq!(pending["status"], "unknown");
            assert_eq!(pending["reason"], "not_confirmed");
            seed_incident_evaluation(&state, true);
            let ok = operations(&state).await;
            assert_eq!(ok["status"], "ok", "{ok}");
            assert_eq!(ok["incidents"], serde_json::json!([]));
            assert!(ok.get("incident").is_none(), "{ok}");
            assert!(ok.get("reason").is_none(), "{ok}");
            // A wedged evaluator stops confirming `ok` after three missed ticks.
            tokio::time::advance(std::time::Duration::from_secs(15)).await;
            assert_eq!(operations(&state).await["status"], "ok");
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            let stale = operations(&state).await;
            assert_eq!(stale["status"], "unknown", "{stale}");
            assert_eq!(stale["reason"], "not_confirmed");
            seed_incident_evaluation(&state, true);

            let pop = state.settings.pop.clone();
            let det = repo
                .record_operations_degraded(
                    &pop,
                    crate::domain::OperationsIncidentKind::Detector,
                    &["detector_silent".into()],
                    None,
                    None,
                    None,
                )
                .await
                .unwrap()
                .incident;
            let open = repo
                .record_operations_degraded(
                    &pop,
                    crate::domain::OperationsIncidentKind::Controller,
                    &["speaker_observation".into()],
                    None,
                    None,
                    None,
                )
                .await
                .unwrap()
                .incident;
            let degraded = operations(&state).await;
            assert_eq!(degraded["status"], "degraded", "{degraded}");
            // Ordered controller, then detector, regardless of open order.
            assert_eq!(degraded["incidents"].as_array().unwrap().len(), 2);
            assert_eq!(
                degraded["incidents"][0]["incident_id"],
                open.incident_id.to_string()
            );
            assert_eq!(degraded["incidents"][0]["kind"], "controller");
            assert_eq!(
                degraded["incidents"][1]["incident_id"],
                det.incident_id.to_string()
            );
            assert_eq!(degraded["incidents"][1]["kind"], "detector");

            repo.fail_operations_reads.store(true, Ordering::SeqCst);
            let failed = operations(&state).await;
            assert_eq!(failed["status"], "unknown");
            assert_eq!(failed["reason"], "read_failed");
            repo.fail_operations_reads.store(false, Ordering::SeqCst);
            repo.stall_operations_reads.store(true, Ordering::SeqCst);
            let timed_out = operations(&state).await;
            assert_eq!(timed_out["status"], "unknown");
            assert_eq!(timed_out["reason"], "read_failed");
            repo.stall_operations_reads.store(false, Ordering::SeqCst);

            state.fence.set(false);
            assert_eq!(operations(&state).await["status"], "not_evaluated");

            seed_incident_evaluation(&dry, true);
            assert_eq!(operations(&dry).await["status"], "not_evaluated");
        }

        #[tokio::test]
        async fn health_operations_never_reports_a_previous_tenure() {
            use crate::bgp::MockAnnouncer;
            use crate::db::MockPause;
            use crate::scheduler::operations::seed_incident_evaluation;
            for regain in [false, true] {
                let repo = Arc::new(MockRepository::new());
                let state = state(
                    OperationMode::Enforced,
                    repo.clone(),
                    Arc::new(MockAnnouncer::new()),
                    AuthMode::None,
                );
                seed_incident_evaluation(&state, true);
                let pause = Arc::new(MockPause::default());
                *repo.during_operations_read.lock().unwrap() = Some(pause.clone());
                let app = crate::api::create_test_router(state.clone());
                let request = get(&app, "/v1/health/detail");
                let interleave = async {
                    pause.entered.notified().await;
                    // The fence changes while the incident read is in flight.
                    state.fence.set(false);
                    if regain {
                        state.fence.set(true);
                    }
                    pause.release.notify_one();
                };
                let ((_, health), ()) = tokio::join!(request, interleave);
                let expected = if regain { "unknown" } else { "not_evaluated" };
                assert_eq!(health["operations"]["status"], expected, "{health}");
            }
        }

        /// The incident read finishes in one tenure while a sibling probe is
        /// still pending; the fence changes before the response is built.
        #[tokio::test]
        async fn health_operations_tenure_holds_across_sibling_probes() {
            use crate::bgp::MockAnnouncer;
            use crate::db::MockPause;
            use crate::scheduler::operations::seed_incident_evaluation;
            for regain in [false, true] {
                let repo = Arc::new(MockRepository::new());
                let state = state(
                    OperationMode::Enforced,
                    repo.clone(),
                    Arc::new(MockAnnouncer::new()),
                    AuthMode::None,
                );
                seed_incident_evaluation(&state, true);
                let pause = Arc::new(MockPause::default());
                *repo.during_health_count.lock().unwrap() = Some(pause.clone());
                let app = crate::api::create_test_router(state.clone());
                let request = get(&app, "/v1/health/detail");
                let interleave = async {
                    pause.entered.notified().await;
                    state.fence.set(false);
                    if regain {
                        state.fence.set(true);
                    }
                    pause.release.notify_one();
                };
                let ((_, health), ()) = tokio::join!(request, interleave);
                let expected = if regain { "unknown" } else { "not_evaluated" };
                assert_eq!(health["operations"]["status"], expected, "{health}");
            }
        }

        #[tokio::test]
        async fn health_detail_reads_fence_once_for_status_and_reasons() {
            use crate::bgp::MockAnnouncer;
            use std::sync::atomic::Ordering;
            let repo = Arc::new(MockRepository::new());
            let state = state(
                OperationMode::Enforced,
                repo,
                Arc::new(MockAnnouncer::new()),
                AuthMode::None,
            );
            let app = crate::api::create_test_router(state.clone());
            let before = state.fence.active_reads.load(Ordering::Relaxed);
            let (_, health) = get(&app, "/v1/health/detail").await;
            let after = state.fence.active_reads.load(Ordering::Relaxed);
            assert_eq!(health["status"], "healthy", "{health}");
            // Status and reasons use the one sample taken with the detector watches.
            assert_eq!(after - before, 0, "health detail read the fence again");
        }

        #[tokio::test(start_paused = true)]
        async fn health_compares_export_evidence_with_peer_read_time() {
            use crate::bgp::{
                ExportDisposition, MockAnnouncer, PeerExport, PeerStatus, SessionState,
            };
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Established,
                session_age_seconds: Some(98.3),
                ..PeerStatus::default()
            }]));
            let start = jiff::Timestamp::now();
            let clock = Arc::new(crate::clock::ManualClock::new(start));
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker,
                AuthMode::None,
            )
            .with_clock(clock.clone())
            .unwrap();
            let observed_at = start - jiff::SignedDuration::from_secs(100);
            let evidence = crate::domain::BlackholeExportEvidence::from_read(
                &Ok(Some(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }])),
                None,
                observed_at,
            );
            let epoch = state.fence.with_observation_epoch(|epoch| epoch).unwrap();
            state.export_evidence.replace(
                observed_at,
                epoch,
                std::collections::HashMap::from([(
                    uuid::Uuid::new_v4(),
                    ("203.0.113.10/32".to_string(), evidence),
                )]),
            );
            *repo.health_count_delay.lock().unwrap() = std::time::Duration::from_millis(600);
            let app = crate::api::create_test_router(state);
            let request = tokio::spawn(async move { get(&app, "/v1/health/detail").await });
            repo.health_count_started.notified().await;
            clock.advance(jiff::SignedDuration::from_millis(600));
            tokio::time::advance(std::time::Duration::from_millis(600)).await;
            let (_, health) = request.await.unwrap();
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(
                health["speaker"]["blackhole_exports"]["historical"], false,
                "{health}"
            );
        }

        #[tokio::test]
        async fn health_peer_observation_uses_request_start_for_export_freshness() {
            use crate::bgp::{
                ExportDisposition, MockAnnouncer, PeerExport, PeerStatus, SessionState,
            };
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Established,
                session_age_seconds: Some(98.5),
                ..PeerStatus::default()
            }]));
            let start = jiff::Timestamp::now();
            let clock = Arc::new(crate::clock::ManualClock::new(start));
            let state = state(
                OperationMode::Enforced,
                repo,
                speaker.clone(),
                AuthMode::None,
            )
            .with_clock(clock.clone())
            .unwrap();
            let observed_at = start - jiff::SignedDuration::from_secs(100);
            let evidence = crate::domain::BlackholeExportEvidence::from_read(
                &Ok(Some(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }])),
                None,
                observed_at,
            );
            let epoch = state.fence.with_observation_epoch(|epoch| epoch).unwrap();
            state.export_evidence.replace(
                observed_at,
                epoch,
                std::collections::HashMap::from([(
                    uuid::Uuid::new_v4(),
                    ("203.0.113.10/32".to_string(), evidence),
                )]),
            );
            *speaker.peer_clock_advance.lock().unwrap() =
                Some((clock.clone(), jiff::SignedDuration::from_secs(3)));
            let app = crate::api::create_test_router(state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(
                health["speaker"]["blackhole_exports"]["historical"], false,
                "{health}"
            );
        }

        #[tokio::test]
        async fn health_skips_session_comparison_when_evidence_postdates_peer_observation() {
            use crate::bgp::{
                ExportDisposition, MockAnnouncer, PeerExport, PeerStatus, SessionState,
            };
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Active,
                session_age_seconds: Some(0.0),
                ..PeerStatus::default()
            }]));
            let start = jiff::Timestamp::now();
            let clock = Arc::new(crate::clock::ManualClock::new(start));
            let state = state(OperationMode::Enforced, repo, speaker, AuthMode::None)
                .with_clock(clock)
                .unwrap();
            let observed_at = start + jiff::SignedDuration::from_secs(5);
            let evidence = crate::domain::BlackholeExportEvidence::from_read(
                &Ok(Some(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }])),
                None,
                observed_at,
            );
            let epoch = state.fence.with_observation_epoch(|epoch| epoch).unwrap();
            state.export_evidence.replace(
                observed_at,
                epoch,
                std::collections::HashMap::from([(
                    uuid::Uuid::new_v4(),
                    ("203.0.113.10/32".to_string(), evidence),
                )]),
            );
            let app = crate::api::create_test_router(state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(
                health["speaker"]["blackhole_exports"]["historical"], false,
                "{health}"
            );
        }

        #[tokio::test]
        async fn health_failed_export_refresh_after_reconnect_is_not_healthy() {
            use crate::bgp::{
                ExportDisposition, MockAnnouncer, PeerExport, PeerStatus, SessionState,
            };
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Established,
                session_age_seconds: Some(1.0),
                ..PeerStatus::default()
            }]));
            let state = state(OperationMode::Enforced, repo, speaker, AuthMode::None);
            let now = jiff::Timestamp::now();
            let observed_at = now - jiff::SignedDuration::from_secs(100);
            let id = uuid::Uuid::new_v4();
            let complete = crate::domain::BlackholeExportEvidence::from_read(
                &Ok(Some(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }])),
                None,
                observed_at,
            );
            let epoch = state.fence.with_observation_epoch(|epoch| epoch).unwrap();
            state.export_evidence.replace(
                observed_at,
                epoch,
                std::collections::HashMap::from([(id, ("203.0.113.10/32".to_string(), complete))]),
            );
            let app = crate::api::create_test_router(state.clone());
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            let failed = crate::domain::BlackholeExportEvidence::from_read(
                &Err(crate::error::PrefixdError::Internal(
                    "speaker unavailable".into(),
                )),
                None,
                now,
            );
            state.export_evidence.replace(
                now,
                epoch,
                std::collections::HashMap::from([(id, ("203.0.113.10/32".to_string(), failed))]),
            );
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            assert_eq!(
                health["speaker"]["blackhole_exports"]["historical"], true,
                "{health}"
            );
            let codes: Vec<_> = health["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|reason| reason["code"].as_str().unwrap())
                .collect();
            assert!(codes.contains(&"blackhole_export_historical"), "{codes:?}");
        }

        #[tokio::test]
        async fn health_ranks_schema_mismatch_after_export_reasons() {
            use crate::bgp::{
                ExportDisposition, MockAnnouncer, PeerExport, PeerStatus, SessionState,
            };
            let repo = Arc::new(MockRepository::new());
            *repo.applied_schema.lock().unwrap() = Some(crate::db::migrate::LATEST_VERSION - 1);
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Established,
                session_age_seconds: Some(1.0),
                ..PeerStatus::default()
            }]));
            let state = state(OperationMode::Enforced, repo, speaker, AuthMode::None);
            let now = jiff::Timestamp::now();
            let observed_at = now - jiff::SignedDuration::from_secs(100);
            let id = uuid::Uuid::new_v4();
            let complete = crate::domain::BlackholeExportEvidence::from_read(
                &Ok(Some(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }])),
                None,
                observed_at,
            );
            let epoch = state.fence.with_observation_epoch(|epoch| epoch).unwrap();
            state.export_evidence.replace(
                observed_at,
                epoch,
                std::collections::HashMap::from([(id, ("203.0.113.10/32".to_string(), complete))]),
            );
            let app = crate::api::create_test_router(state);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            let codes: Vec<_> = health["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|reason| reason["code"].as_str().unwrap())
                .collect();
            // The dashboard shows only the first reason.
            assert_eq!(
                codes.first(),
                Some(&"blackhole_export_historical"),
                "{codes:?}"
            );
            assert_eq!(codes.last(), Some(&"schema_mismatch"), "{codes:?}");
        }

        #[tokio::test]
        async fn health_marks_stale_export_after_listed_peer_leaves_established() {
            use crate::bgp::{
                ExportDisposition, MockAnnouncer, PeerExport, PeerStatus, SessionState,
            };
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Established,
                session_age_seconds: Some(3600.0),
                ..PeerStatus::default()
            }]));
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker.clone(),
                AuthMode::None,
            );
            let reconciler = crate::scheduler::ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                state.fence.clone(),
            )
            .with_app_state(state.clone());
            let app = crate::api::create_test_router(state.clone());
            let (status, created) = send(
                &app,
                "/v1/mitigations",
                None,
                create("203.0.113.10", Some("203.0.113.10")),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            speaker.set_exports(
                "203.0.113.10/32".parse().unwrap(),
                Ok(vec![PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }]),
            );
            reconciler.reconcile().await.unwrap();
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "healthy", "{health}");
            assert_eq!(health["speaker"]["blackhole_exports"]["historical"], false);

            // The listed peer leaves Established: the retained export snapshot is
            // stale and uses the existing historical degradation treatment.
            speaker.set_peers(vec![PeerStatus {
                name: "192.0.2.10".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Active,
                ..PeerStatus::default()
            }]);
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded", "{health}");
            assert_eq!(health["speaker"]["blackhole_exports"]["historical"], true);
            let codes: Vec<_> = health["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|reason| reason["code"].as_str().unwrap())
                .collect();
            assert!(codes.contains(&"router_session_down"), "{codes:?}");
            assert!(codes.contains(&"blackhole_export_historical"), "{codes:?}");
        }

        fn state_with_gobgp(repo: Arc<MockRepository>) -> Arc<AppState> {
            state(
                OperationMode::Enforced,
                repo,
                Arc::new(crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into())),
                AuthMode::None,
            )
        }

        /// Refused blackholes count under blackhole-specific reasons and save nothing.
        #[tokio::test]
        async fn manual_blackhole_rejections_are_counted_by_reason() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let mut state = state(
                OperationMode::DryRun,
                repo.clone(),
                Arc::new(FaultyBlackholes::default()),
                AuthMode::None,
            );
            Arc::get_mut(&mut state)
                .unwrap()
                .settings
                .blackhole
                .max_active_per_pop = 1;
            let app = crate::api::create_test_router(state);
            let count = |reason: &str| GUARDRAIL_REJECTIONS.with_label_values(&[reason]).get();
            let post = |victim: &'static str| {
                send(&app, "/v1/mitigations", None, create(victim, Some(victim)))
            };
            for (victim, reason) in [
                ("198.51.100.10", "BlackholeNotOwned"),
                ("127.0.0.1", "InvalidBlackhole"),
            ] {
                let before = count(reason);
                let (status, body) = post(victim).await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{victim}: {body}");
                assert_eq!(count(reason), before + 1.0, "{victim}");
            }
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
            assert_eq!(post("203.0.113.10").await.0, StatusCode::CREATED);
            let before = count("BlackholeQuotaExceeded");
            let (status, body) = post("203.0.113.11").await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert_eq!(count("BlackholeQuotaExceeded"), before + 1.0);
            assert_eq!(repo.count_active_global().await.unwrap(), 1);
        }

        fn blackhole_playbooks(ttl_seconds: u32) -> Playbooks {
            crate::config::parse_yaml(&format!(
                "playbooks:\n  - name: rtbh\n    match: {{vector: udp_flood}}\n    steps:\n      - {{action: blackhole, ttl_seconds: {ttl_seconds}}}\n"
            ))
            .unwrap()
        }

        /// A state whose `fastnetmon` source may trigger the blackhole playbook.
        async fn detector_state(
            mode: OperationMode,
            repo: Arc<MockRepository>,
            speaker: Arc<FaultyBlackholes>,
        ) -> Arc<AppState> {
            let mut state = state(mode, repo, speaker, AuthMode::None);
            Arc::get_mut(&mut state)
                .unwrap()
                .settings
                .blackhole
                .detector_sources = vec!["fastnetmon".into()];
            state.playbooks.write().await.value = blackhole_playbooks(600);
            // Isolate blackhole admission and lifecycle behavior from correlation.
            state.correlation_config.write().await.enabled = false;
            state
        }

        #[tokio::test]
        async fn detector_retries_unavailable_blackhole_inventory_before_admission() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let mut state =
                detector_state(OperationMode::Enforced, repo.clone(), speaker.clone()).await;
            Arc::get_mut(&mut state)
                .unwrap()
                .settings
                .blackhole
                .detector_sources = vec!["alertmanager".into()];
            let app = crate::api::create_test_router(state);
            let payload = json!({
                "version":"4", "status":"firing", "groupLabels":{}, "commonLabels":{},
                "commonAnnotations":{}, "externalURL":"https://alertmanager.example.com",
                "alerts":[{"status":"firing", "fingerprint":"pre-read", "startsAt":"2026-11-16T00:00:00Z",
                    "labels":{"victim_ip":"203.0.113.10","vector":"udp_flood","severity":"critical"},
                    "annotations":{}}]
            });
            let path = "/v1/signals/alertmanager";
            speaker.fail_reads.store(true, SeqCst);
            let (status, body) = send(&app, path, None, payload.clone()).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(body["results"][0]["code"], "storage_unavailable");
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
            assert_eq!(speaker.adds.load(SeqCst), 0);

            speaker.fail_reads.store(false, SeqCst);
            let (status, body) = send(&app, path, None, payload).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["processed"], 1);
            assert_eq!(speaker.adds.load(SeqCst), 1);
        }

        /// The payload `scripts/prefixd-fastnetmon.sh` posts for a ban.
        fn fastnetmon_ban(source: &str, victim: &str) -> Value {
            json!({
                "event_id": uuid::Uuid::new_v4().to_string(),
                "timestamp": jiff::Timestamp::now().to_string(),
                "source": source,
                "victim_ip": victim,
                "vector": "udp_flood",
                "action": "ban",
                "pps": 250000,
                "confidence": 0.9,
                "raw_details": {"raw": "incoming udp traffic: 900 mbps", "direction": "incoming", "original_action": "ban"},
            })
        }

        #[tokio::test]
        async fn outgoing_only_skips_blackhole_but_a_reply_per_packet_does_not() {
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let state = detector_state(OperationMode::DryRun, repo.clone(), speaker.clone()).await;
            let app = crate::api::create_test_router(state);
            for (pps, expected) in [(300, "outgoing_only"), (200000, "accepted")] {
                let mut event = fastnetmon_ban("fastnetmon", "203.0.113.10");
                event["direction"] = json!("outgoing");
                event["pps"] = json!(pps);
                event["bps"] = json!(300000);
                event["outgoing_pps"] = json!(200000);
                event["outgoing_bps"] = json!(200000000);
                let (status, body) = send(&app, "/v1/events", None, event).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{body}");
                assert_eq!(body["status"], expected);
            }
            assert_eq!(repo.count_active_global().await.unwrap(), 1);
            assert_eq!(speaker.adds.load(SeqCst), 0);
        }

        /// The discard-based FlowSpec lease fixtures observe UDP destination port 53.
        fn flowspec_ban(victim: &str) -> Value {
            let mut ban = fastnetmon_ban("fastnetmon", victim);
            ban["top_dst_ports"] = json!([53]);
            ban
        }

        #[tokio::test]
        async fn flowspec_export_evidence_in_detail_health_and_unsupported_backend() {
            use crate::bgp::{ExportDisposition, MockAnnouncer, PeerExport};
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::new());
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker.clone(),
                AuthMode::None,
            );
            let reconciler = crate::scheduler::ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_app_state(state.clone());
            let app = crate::api::create_test_router(state.clone());
            let (status, created) = send(&app, "/v1/mitigations", None,
                json!({"reason":"test FlowSpec export", "victim_ip":"203.0.113.10", "protocol":"udp", "dst_ports":[53], "action":"discard", "ttl_seconds":600})).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            let id = created["mitigation_id"].as_str().unwrap();
            let path = format!("/v1/mitigations/{id}");
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["status"], "not_observed");
            reconciler.reconcile().await.unwrap();
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["status"], "observed");
            assert_eq!(detail["export_evidence"]["counts"]["committed"], 1);
            let row = repo
                .get_mitigation(id.parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            let rule = crate::domain::mitigation_rule(&row).unwrap();
            speaker.set_flowspec_exports(
                &rule.nlri,
                Ok(vec![PeerExport {
                    peer_address: "127.0.0.1".into(),
                    disposition: ExportDisposition::Withheld,
                    reason: "family_not_negotiated".into(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }]),
            );
            reconciler.reconcile().await.unwrap();
            let (_, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(health["status"], "degraded");
            assert_eq!(health["speaker"]["capabilities"]["flowspec_export"], true);
            assert_eq!(health["speaker"]["flowspec_exports"]["rules"], 1);
            assert_eq!(
                health["speaker"]["flowspec_exports"]["unexported"][0]["reason"],
                "family_not_negotiated"
            );
            assert_eq!(health["speaker"]["blackhole_exports"]["blackholes"], 0);
            speaker.set_flowspec_exports(&rule.nlri, Err("speaker unavailable".into()));
            reconciler.reconcile().await.unwrap();
            let (_, failed) = get(&app, &path).await;
            let evidence = &failed["export_evidence"];
            assert_eq!(evidence["status"], "error");
            assert_eq!(evidence["peers"][0]["reason"], "family_not_negotiated");
            assert_eq!(evidence["counts"]["committed"], 0);
            assert_eq!(
                evidence["observed_at"],
                health["speaker"]["flowspec_exports"]["observed_at"]
            );
            assert_eq!(
                crate::observability::metrics::FLOWSPEC_UNEXPORTED
                    .with_label_values(&["family_not_negotiated"])
                    .get(),
                0.0
            );
            assert_eq!(
                crate::observability::metrics::FLOWSPEC_EXPORT_READ_ERRORS.get(),
                1.0
            );
            state.fence.set(false);
            state.fence.set(true);
            reconciler.reconcile().await.unwrap();
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["export_evidence"]["historical"], true);
            assert_eq!(
                detail["export_evidence"]["observed_at"],
                evidence["observed_at"]
            );
            let unsupported_state = self::state(
                OperationMode::Enforced,
                repo,
                Arc::new(FaultyBlackholes::default()),
                AuthMode::None,
            );
            let unsupported = crate::api::create_test_router(unsupported_state);
            let (_, detail) = get(&unsupported, &path).await;
            assert_eq!(detail["export_evidence"]["status"], "unsupported");
        }

        #[tokio::test]
        async fn router_reports_are_compared_with_the_exported_rule() {
            use crate::bgp::{MockAnnouncer, PeerStatus, SessionState};
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(MockAnnouncer::with_peers(vec![PeerStatus {
                name: "edge".into(),
                address: "192.0.2.10".into(),
                state: SessionState::Established,
                session_age_seconds: Some(3600.0),
                ..PeerStatus::default()
            }]));
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker.clone(),
                AuthMode::None,
            );
            let reconciler = crate::scheduler::ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_app_state(state.clone());
            let app = crate::api::create_test_router(state.clone());
            let folder = tempfile::tempdir().unwrap();
            let load = || crate::scheduler::router_reports::load(&state, folder.path());
            load();
            let (status, created) = send(&app, "/v1/mitigations", None,
                json!({"reason": "test router report", "victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53], "action": "discard", "ttl_seconds": 600})).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            assert!(created.get("router_evidence").is_none(), "detail only");
            let path = format!(
                "/v1/mitigations/{}",
                created["mitigation_id"].as_str().unwrap()
            );
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["router_evidence"], json!([]), "not exported yet");

            reconciler.reconcile().await.unwrap();
            let nothing = json!({"peer_address": "192.0.2.10", "state": "not_checked",
                "reason": "no_report", "router": null, "version": null,
                "version_tested": null, "read_at": null});
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["router_evidence"], json!([nothing]));

            let mut report = json!({
                "schema": "prefixd-router-report-v1", "router": "edge-1",
                "local": "192.0.2.10", "peer": "192.0.2.1", "version": "25.2R1.8-EVO",
                "started_at": null, "finished_at": null, "interval_seconds": 32,
                "families": {"ipv6": {"rows": []}, "ipv4": {"rows": [{
                    "dst": "203.0.113.10/32", "match": {"protocol": 17, "dst_ports": [53]},
                    "rate": 0, "state": "installed"}]}},
            });
            let write = |report: &Value| {
                std::fs::write(folder.path().join("edge-1.json"), report.to_string()).unwrap();
                load();
            };
            // A read that begins and ends now. Both clocks are given, so it is later than
            // the export however little time has passed.
            let read_now = |report: &mut Value| {
                let now = jiff::Timestamp::now();
                report["started_at"] = json!(now);
                report["finished_at"] = json!(now);
                let content = Some(report.to_string().into_bytes());
                let files = Some(vec![("edge-1".to_owned(), content)]);
                let mut reports = state.router_reports.write().unwrap();
                *reports = reports.next(files, now, std::time::Instant::now());
                drop(reports);
                write(report);
                now
            };
            let matching = |read_at| {
                json!([{"peer_address": "192.0.2.10", "state": "matching",
                "reason": null, "router": "edge-1", "version": "25.2R1.8-EVO",
                "version_tested": false, "read_at": read_at}])
            };
            let first = read_now(&mut report);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["router_evidence"], matching(first));
            let (_, list) = get(&app, "/v1/mitigations").await;
            assert!(list["mitigations"][0].get("router_evidence").is_none());

            state.fence.set(false);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(
                detail["router_evidence"],
                json!([]),
                "a standby claims nothing"
            );
            state.fence.set(true);
            reconciler.reconcile().await.unwrap();
            let (_, detail) = get(&app, &path).await;
            let waiting = &detail["router_evidence"][0];
            assert_eq!(
                waiting["reason"], "waiting_for_read",
                "the export is seen anew"
            );
            assert_eq!(waiting["read_at"], json!(first));
            // A report that arrives now, of a read from before the export.
            report["interval_seconds"] = json!(33);
            write(&report);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(
                detail["router_evidence"][0]["reason"], "waiting_for_read",
                "{detail}"
            );
            let second = read_now(&mut report);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["router_evidence"], matching(second));

            // A time that cannot be trusted is not shown, nor what came with it.
            let undated = |reason| {
                json!([{"peer_address": "192.0.2.10", "state": "unknown", "reason": reason,
                    "router": "edge-1", "version": null, "version_tested": null, "read_at": null}])
            };
            *state.router_reports.write().unwrap() = Default::default();
            load();
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["router_evidence"], undated("waiting_for_read"));
            report["finished_at"] = json!("2099-01-01T00:00:00Z");
            write(&report);
            let (_, detail) = get(&app, &path).await;
            assert_eq!(detail["router_evidence"], undated("clock"));

            let id = created["mitigation_id"].as_str().unwrap();
            let row = repo.get_mitigation(id.parse().unwrap()).await.unwrap();
            crate::domain::request_withdrawal(
                repo.as_ref(),
                &row.unwrap(),
                false,
                "operator",
                "alice",
                "attack over".into(),
                true,
                None,
            )
            .await
            .unwrap();
            let (_, detail) = get(&app, &path).await;
            assert!(!detail["withdrawal_pending"].is_null(), "{detail}");
            assert_eq!(detail["router_evidence"], json!([]));
        }

        /// Withdrawal, a ban and a whole pass finish while the reports cannot be reached.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn no_change_of_a_rule_waits_for_the_router_reports() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(crate::bgp::MockAnnouncer::new());
            let state = state(
                OperationMode::Enforced,
                repo.clone(),
                speaker.clone(),
                AuthMode::None,
            );
            let (held, wait) = std::sync::mpsc::channel::<()>();
            let (ready, is_held) = tokio::sync::oneshot::channel();
            let holder = std::thread::spawn({
                let state = state.clone();
                move || {
                    let _guard = state.router_reports.write().unwrap();
                    ready.send(()).unwrap();
                    let _ = wait.recv();
                }
            });
            is_held.await.unwrap();
            let work = tokio::spawn(async move {
                let reconciler = crate::scheduler::ReconciliationLoop::new(
                    repo.clone(),
                    speaker,
                    30,
                    false,
                    crate::fence::fixture::fence(),
                )
                .with_app_state(state.clone());
                let app = crate::api::create_test_router(state.clone());
                let (status, created) = send(&app, "/v1/mitigations", None,
                    json!({"reason": "test", "victim_ip": "203.0.113.10", "protocol": "udp", "dst_ports": [53], "action": "discard", "ttl_seconds": 600})).await;
                assert_eq!(status, StatusCode::CREATED, "{created}");
                reconciler.reconcile().await.unwrap();
                let path = format!(
                    "/v1/mitigations/{}/withdraw",
                    created["mitigation_id"].as_str().unwrap()
                );
                let (status, answer) = send(
                    &app,
                    &path,
                    None,
                    json!({"operator_id": "alice", "reason": "test"}),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{answer}");
                reconciler.reconcile().await.unwrap();
            });
            let result = tokio::time::timeout(std::time::Duration::from_secs(20), work).await;
            drop(held);
            holder.join().unwrap();
            result
                .expect("something waited for the router reports")
                .unwrap();
        }

        // Equal warning reasons must not make a retained row look fresh.
        async fn export_age(kind: &str, scenario: &str) {
            use crate::domain::BlackholeExportEvidence;

            let state = state(
                OperationMode::Enforced,
                Arc::new(MockRepository::new()),
                Arc::new(crate::bgp::MockAnnouncer::new()),
                AuthMode::None,
            );
            let app = crate::api::create_test_router(state.clone());
            let store = if kind == "flowspec" {
                &state.flowspec_export_evidence
            } else {
                &state.export_evidence
            };
            let epoch = state.fence.with_observation_epoch(|e| e).unwrap();
            let old = jiff::Timestamp::UNIX_EPOCH;
            let now = old + jiff::SignedDuration::from_secs(30);
            let ids = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
            let warning = |at| BlackholeExportEvidence::from_read(&Ok(Some(vec![])), None, at);
            let failed = || {
                BlackholeExportEvidence::from_read(
                    &Err(crate::error::PrefixdError::Internal("unavailable".into())),
                    None,
                    now,
                )
            };
            let publish = |at, rows: Vec<BlackholeExportEvidence>| {
                store.replace(
                    at,
                    epoch,
                    rows.into_iter()
                        .enumerate()
                        .map(|(i, row)| (ids[i], (format!("192.0.2.{i}/32"), row)))
                        .collect(),
                );
            };
            publish(old, vec![warning(old), warning(old)]);
            let (errors, current, retained) = match scenario {
                "all" => {
                    publish(now, vec![failed(), failed()]);
                    (2, 0, 2)
                }
                "partial" => {
                    publish(now, vec![failed(), warning(now)]);
                    (1, 1, 1)
                }
                "recovery" => {
                    publish(now, vec![failed(), failed()]);
                    publish(
                        now,
                        vec![
                            warning(now),
                            BlackholeExportEvidence::from_read(&Ok(None), None, now),
                        ],
                    );
                    (0, 1, 0)
                }
                "ended" => {
                    publish(now, vec![failed()]);
                    assert!(store.get(ids[1], Some(epoch)).is_none());
                    (1, 0, 1)
                }
                _ => unreachable!(),
            };
            let (_, health) = get(&app, "/v1/health/detail").await;
            let summary = &health["speaker"][format!("{kind}_exports")];
            assert_eq!(summary["historical"], false);
            assert_eq!(summary["errors"], errors);
            assert_eq!(
                summary["observed_at"],
                json!(if current > 0 { now } else { old })
            );
            let rows = summary["unexported"].as_array().unwrap();
            assert_eq!(rows.len(), current + retained);
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(row["mitigation_id"], json!(ids[i]));
                assert_eq!(row["retained"], i < retained);
                assert_eq!(
                    row["observed_at"],
                    json!(if i < retained { old } else { now })
                );
            }
            let reason = |suffix| {
                health["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["code"] == format!("{kind}_export_{suffix}"))
            };
            assert_eq!(reason("error"), errors > 0);
            assert_eq!(reason("unexported"), current > 0);
            assert_eq!(store.current_summary(Some(epoch)).unexported.len(), current);
        }

        macro_rules! export_age_cases {
            ($($name:ident: $kind:literal, $scenario:literal;)*) => {$(
                #[tokio::test]
                async fn $name() {
                    export_age($kind, $scenario).await;
                }
            )*};
        }

        export_age_cases! {
            flowspec_export_age_all: "flowspec", "all";
            flowspec_export_age_partial: "flowspec", "partial";
            flowspec_export_age_recovery: "flowspec", "recovery";
            flowspec_export_age_ended: "flowspec", "ended";
            blackhole_export_age_all: "blackhole", "all";
            blackhole_export_age_partial: "blackhole", "partial";
            blackhole_export_age_recovery: "blackhole", "recovery";
            blackhole_export_age_ended: "blackhole", "ended";
        }

        #[tokio::test]
        async fn health_detail_keeps_fresh_reasons_when_another_rule_is_historical() {
            use crate::domain::BlackholeExportEvidence;

            for kind in ["blackhole", "flowspec"] {
                let state = state(
                    OperationMode::Enforced,
                    Arc::new(MockRepository::new()),
                    Arc::new(crate::bgp::MockAnnouncer::new()),
                    AuthMode::None,
                );
                let app = crate::api::create_test_router(state.clone());
                let store = if kind == "flowspec" {
                    &state.flowspec_export_evidence
                } else {
                    &state.export_evidence
                };
                let old_epoch = state.fence.with_observation_epoch(|e| e).unwrap();
                let old = jiff::Timestamp::UNIX_EPOCH;
                let now = old + jiff::SignedDuration::from_secs(30);
                let ids = [
                    uuid::Uuid::new_v4(),
                    uuid::Uuid::new_v4(),
                    uuid::Uuid::new_v4(),
                ];
                let warning = |at| BlackholeExportEvidence::from_read(&Ok(Some(vec![])), None, at);
                let failed = BlackholeExportEvidence::from_read(
                    &Err(crate::error::PrefixdError::Internal("unavailable".into())),
                    None,
                    now,
                );
                let missing = BlackholeExportEvidence::from_read(&Ok(None), None, now);

                // Seed Rule A in old_epoch, then lose and regain ownership for a new epoch.
                store.replace(
                    old,
                    old_epoch,
                    [(ids[0], ("192.0.2.0/32".into(), warning(old)))].into(),
                );
                state.fence.set(false);
                state.fence.set(true);
                let epoch = state.fence.with_observation_epoch(|e| e).unwrap();
                assert_ne!(epoch, old_epoch);

                let mut next = std::collections::HashMap::from([
                    (ids[0], ("192.0.2.0/32".into(), failed)),
                    (ids[1], ("192.0.2.1/32".into(), warning(now))),
                ]);
                if kind == "flowspec" {
                    next.insert(ids[2], ("192.0.2.2/32".into(), missing));
                }
                store.replace(now, epoch, next);

                let (_, health) = get(&app, "/v1/health/detail").await;
                let summary = &health["speaker"][format!("{kind}_exports")];
                assert_eq!(summary["historical"], true, "{kind}: {health}");
                let rows = summary["unexported"].as_array().unwrap();
                assert_eq!(rows.len(), 2, "{kind}: {health}");
                assert_eq!(rows[0]["mitigation_id"], json!(ids[0]));
                assert_eq!(rows[0]["retained"], true);
                assert_eq!(rows[1]["mitigation_id"], json!(ids[1]));
                assert_eq!(rows[1]["retained"], false);
                let has_reason = |suffix| {
                    health["reasons"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["code"] == format!("{kind}_export_{suffix}"))
                };
                assert!(has_reason("historical"), "{kind}: {health}");
                assert!(has_reason("error"), "{kind}: {health}");
                assert!(has_reason("unexported"), "{kind}: {health}");
                if kind == "flowspec" {
                    assert!(has_reason("no_local_route"), "{kind}: {health}");
                }
            }
        }

        #[tokio::test]
        async fn flowspec_inventory_failure_is_unknown_before_first_pass_and_after_success() {
            use crate::bgp::MockAnnouncer;
            let _metrics = METRICS_TEST_LOCK.lock().await;
            for seeded in [false, true] {
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(MockAnnouncer::new());
                let state = state(
                    OperationMode::Enforced,
                    repo.clone(),
                    speaker.clone(),
                    AuthMode::None,
                );
                let reconciler = crate::scheduler::ReconciliationLoop::new(
                    repo.clone(),
                    speaker,
                    30,
                    false,
                    crate::fence::fixture::fence(),
                )
                .with_app_state(state.clone());
                let app = crate::api::create_test_router(state.clone());
                let (status, created) = send(&app, "/v1/mitigations", None,
                    json!({"reason":"inventory failure control", "victim_ip":"203.0.113.10", "protocol":"udp", "dst_ports":[53], "action":"discard", "ttl_seconds":600})).await;
                assert_eq!(status, StatusCode::CREATED, "{created}");
                let path = format!(
                    "/v1/mitigations/{}",
                    created["mitigation_id"].as_str().unwrap()
                );
                let (status, _) = send(
                    &app,
                    "/v1/mitigations",
                    None,
                    create("203.0.113.11", Some("203.0.113.11")),
                )
                .await;
                assert_eq!(status, StatusCode::CREATED);
                if seeded {
                    reconciler.reconcile().await.unwrap();
                }
                let (_, previous) = get(&app, &path).await;
                repo.fail_active_reads.store(true, SeqCst);
                assert!(reconciler.reconcile().await.is_err());
                let (_, detail) = get(&app, &path).await;
                let evidence = &detail["export_evidence"];
                assert_eq!(evidence["status"], "error");
                assert!(
                    evidence["error"]
                        .as_str()
                        .unwrap()
                        .contains("inventory unavailable")
                );
                assert_eq!(evidence["counts"]["committed"], 0);
                assert_eq!(evidence["peers"], previous["export_evidence"]["peers"]);
                assert_eq!(
                    evidence["observed_at"],
                    previous["export_evidence"]["observed_at"]
                );
                let (_, health) = get(&app, "/v1/health/detail").await;
                assert_eq!(health["status"], "degraded", "{health}");
                assert_eq!(health["speaker"]["blackhole_exports"]["errors"], 1);
                assert!(
                    health["speaker"]["flowspec_exports"]["errors"]
                        .as_u64()
                        .unwrap()
                        >= 1
                );
                assert_eq!(
                    crate::observability::metrics::FLOWSPEC_EXPORT_PEERS
                        .with_label_values(&["committed"])
                        .get(),
                    0.0
                );
                repo.fail_active_reads.store(false, SeqCst);
                reconciler.reconcile().await.unwrap();
                let (_, detail) = get(&app, &path).await;
                assert_eq!(detail["export_evidence"]["status"], "observed");
                assert_eq!(detail["export_evidence"]["counts"]["committed"], 1);
                let (_, health) = get(&app, "/v1/health/detail").await;
                assert_eq!(health["speaker"]["flowspec_exports"]["errors"], 0);
                assert_eq!(health["speaker"]["blackhole_exports"]["errors"], 0);
            }
        }

        #[tokio::test]
        async fn export_metrics_scrape_excludes_lost_owner_before_reconciliation() {
            use crate::bgp::{ExportDisposition, MockAnnouncer, PeerExport};
            use crate::domain::BlackholeExportEvidence;
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let state = state(
                OperationMode::Enforced,
                Arc::new(MockRepository::new()),
                Arc::new(MockAnnouncer::new()),
                AuthMode::None,
            );
            let now = jiff::Timestamp::now();
            let withheld = BlackholeExportEvidence::from_read(
                &Ok(Some(vec![PeerExport {
                    peer_address: "192.0.2.1".into(),
                    disposition: ExportDisposition::Withheld,
                    reason: "export_policy".into(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }])),
                None,
                now,
            );
            let committed = BlackholeExportEvidence::from_read(
                &Ok(Some(vec![PeerExport {
                    peer_address: "192.0.2.1".into(),
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }])),
                None,
                now,
            );
            let blackhole_id = uuid::Uuid::new_v4();
            let flowspec_id = uuid::Uuid::new_v4();
            for epoch in [0, 1] {
                state.export_evidence.replace(
                    now,
                    epoch,
                    [(blackhole_id, ("203.0.113.10/32".into(), withheld.clone()))].into(),
                );
                state.flowspec_export_evidence.replace(
                    now,
                    epoch,
                    [(flowspec_id, ("203.0.113.11/32".into(), committed.clone()))].into(),
                );
                let response =
                    super::super::observations::metrics(axum::extract::State(state.clone()))
                        .await
                        .into_response();
                let text = String::from_utf8(
                    axum::body::to_bytes(response.into_body(), 1 << 20)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap();
                assert!(text.contains("prefixd_blackhole_unexported{reason=\"export_policy\"} 1"));
                assert!(
                    text.contains("prefixd_flowspec_export_peers{disposition=\"committed\"} 1")
                );
                if epoch == 0 {
                    state.fence.set(false);
                    for active in [false, true] {
                        state.fence.set(active);
                        let response = super::super::observations::metrics(axum::extract::State(
                            state.clone(),
                        ))
                        .await
                        .into_response();
                        let text = String::from_utf8(
                            axum::body::to_bytes(response.into_body(), 1 << 20)
                                .await
                                .unwrap()
                                .to_vec(),
                        )
                        .unwrap();
                        assert!(
                            text.contains(
                                "prefixd_blackhole_unexported{reason=\"export_policy\"} 0"
                            )
                        );
                        assert!(text.contains(
                            "prefixd_flowspec_export_peers{disposition=\"committed\"} 0"
                        ));
                        assert!(
                            text.contains("prefixd_flowspec_export_read_errors 0"),
                            "ownership loss is not an RPC failure"
                        );
                    }
                }
            }
        }

        async fn get(app: &axum::Router, path: &str) -> (StatusCode, Value) {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        }

        #[tokio::test]
        async fn late_detector_blackhole_pending_owner_is_retryable_and_manual_stays_conflict() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let state =
                detector_state(OperationMode::Enforced, repo.clone(), speaker.clone()).await;
            let app = crate::api::create_test_router(state.clone());
            let (status, body) = send(
                &app,
                "/v1/events",
                None,
                fastnetmon_ban("fastnetmon", "203.0.113.10"),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let id = body["mitigation_id"].as_str().unwrap().parse().unwrap();
            let original = repo.get_mitigation(id).await.unwrap().unwrap();
            let pending = crate::domain::WithdrawalRequest::new(
                &original,
                false,
                "operator",
                "test",
                "pending blackhole".into(),
                true,
            )
            .unwrap();
            repo.begin_withdrawal(&pending, None).await.unwrap();
            let intent = crate::domain::MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: original.customer_id.clone(),
                service_id: original.service_id.clone(),
                pop: original.pop.clone(),
                match_criteria: original.match_criteria.clone(),
                action_type: original.action_type,
                action_params: original.action_params.clone(),
                ttl_seconds: 600,
                reason: "retry".into(),

                unban_hold_seconds: 0,
            };
            let grant = crate::api::auth::SourceGrant::for_test("fastnetmon");
            // Exercise the second ownership check at its detector boundary. The
            // separate PostgreSQL FlowSpec test covers the dropped-COMMIT interleaving.
            let guard = state.mitigation_lock.lock().await;
            let error = super::super::admit_detector_blackhole(
                &state,
                state.repo.as_ref(),
                intent,
                &grant.creation_actor(0),
                original.vector,
                Box::new(original.policy_record().unwrap().clone()),
                &state.fence.begin_turn().unwrap(),
            )
            .await
            .unwrap_err();
            drop(guard);
            assert_eq!(
                error.status_code(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{error}"
            );
            assert_eq!(
                crate::domain::EventOutcomeRecord::from_error(&error, vec![]).outcome,
                crate::domain::EventOutcome::Failed
            );
            let (status, body) = send(
                &app,
                "/v1/mitigations",
                None,
                create("203.0.113.10", Some("203.0.113.10")),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(
                body["error"],
                "conflict: blackhole route has a pending withdrawal"
            );
            assert_eq!(repo.get_mitigation(id).await.unwrap().unwrap(), original);
            assert_eq!(speaker.adds.load(SeqCst), 1);
            assert_eq!(speaker.deletes.load(SeqCst), 0);
        }

        /// FastNetMon ban to a dry-run blackhole with no RPC; a repeated ban extends
        /// it within the cap; another source is refused for creation and extension;
        /// the script's unban (list by victim, withdraw each) and the event unban
        /// both withdraw blackholes.
        #[tokio::test]
        async fn fastnetmon_event_drives_a_dry_run_blackhole_end_to_end() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let state = detector_state(OperationMode::DryRun, repo.clone(), speaker.clone()).await;
            let app = crate::api::create_test_router(state.clone());
            let victim = "203.0.113.10";
            let refused = || {
                GUARDRAIL_REJECTIONS
                    .with_label_values(&["BlackholeSourceNotAllowed"])
                    .get()
            };

            // A source outside blackhole.detector_sources is refused before any row.
            let before = refused();
            let (status, body) =
                send(&app, "/v1/events", None, fastnetmon_ban("radware", victim)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(
                body["error"].as_str().unwrap().contains("detector_sources"),
                "{body}"
            );
            assert_eq!(refused(), before + 1.0);
            assert_eq!(repo.count_active_global().await.unwrap(), 0);

            let (status, body) = send(
                &app,
                "/v1/events",
                None,
                fastnetmon_ban("fastnetmon", victim),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["status"], "accepted");
            assert!(body.get("announcement_outcome").is_none());
            let id = body["mitigation_id"].as_str().unwrap().to_owned();
            let stored = repo
                .get_mitigation(id.parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.action_type, crate::domain::ActionType::Blackhole);
            assert_eq!(stored.origin_mode, Some(OperationMode::DryRun));
            assert_eq!(stored.vector, crate::domain::AttackVector::UdpFlood);
            let selection = &stored.policy_record().unwrap().selection;
            assert_eq!(selection.playbook, "rtbh");
            assert_eq!(selection.rule_index, None);
            assert_eq!(stored.customer_id.as_deref(), Some("customer-a"));
            assert!(stored.match_criteria.protocol.is_none());
            let created_expiry = stored.expires_at;
            // Dry-run sends nothing: no add and no route.
            assert_eq!(speaker.adds.load(SeqCst), 0);
            assert!(speaker.routes().await.is_empty());

            // A step beyond the cap (written past the gate) still extends only to now + max_ttl.
            state.playbooks.write().await.value = blackhole_playbooks(86_400);
            let (status, body) = send(
                &app,
                "/v1/events",
                None,
                fastnetmon_ban("fastnetmon", victim),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["status"], "extended");
            assert_eq!(body["mitigation_id"], id.as_str());
            let extended = repo
                .get_mitigation(id.parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            let cap = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(3600);
            assert!(extended.expires_at > created_expiry);
            assert!(extended.expires_at <= cap, "{}", extended.expires_at);
            assert!(extended.expires_at > cap - jiff::SignedDuration::from_secs(10));

            // Another source cannot extend it either.
            let (status, _) =
                send(&app, "/v1/events", None, fastnetmon_ban("radware", victim)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            let unchanged = repo
                .get_mitigation(id.parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(unchanged.expires_at, extended.expires_at);

            // The script's unban: list live mitigations for the victim, withdraw each.
            let (status, listed) = get(
                &app,
                &format!(
                    "/v1/mitigations?status=pending,active,escalated&victim_ip={victim}&limit=1000"
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{listed}");
            let ids: Vec<_> = listed["mitigations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["mitigation_id"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(ids, std::slice::from_ref(&id));
            let (status, withdrawn) = send(
                &app,
                &format!("/v1/mitigations/{id}/withdraw"),
                None,
                json!({"operator_id": "fastnetmon", "reason": "FastNetMon unban"}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{withdrawn}");
            assert_eq!(withdrawn["status"], "withdrawn");
            assert_eq!(withdrawn["action_type"], "blackhole");

            // An event unban with the ban's event ID withdraws the blackhole too.
            state.playbooks.write().await.value = blackhole_playbooks(600);
            let ban = fastnetmon_ban("fastnetmon", "203.0.113.11");
            let (status, body) = send(&app, "/v1/events", None, ban.clone()).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let mut unban = ban;
            unban["action"] = "unban".into();
            let (status, body) = send(&app, "/v1/events", None, unban).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["status"], "withdrawn");
            assert_eq!(repo.count_active_global().await.unwrap(), 0);
            assert_eq!(speaker.adds.load(SeqCst), 0);
            assert_eq!(speaker.deletes.load(SeqCst), 0);
        }

        /// The unleased opt-in: an enforced detector blackhole adds the frozen route,
        /// health reports it unleased even though the backend supports leases, and
        /// the unban deletes it.
        #[tokio::test]
        async fn enforced_detector_blackhole_runs_unleased_when_opted_in() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let state =
                detector_state(OperationMode::Enforced, repo.clone(), speaker.clone()).await;
            let app = crate::api::create_test_router(state);
            let (status, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(status, StatusCode::OK, "{health}");
            assert_eq!(health["speaker"]["detector_unleased"], true);
            assert_eq!(health["speaker"]["capabilities"]["blackhole_lease"], true);
            let (status, body) = send(
                &app,
                "/v1/events",
                None,
                fastnetmon_ban("fastnetmon", "203.0.113.10"),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(speaker.adds.load(SeqCst), 1);
            assert_eq!(
                speaker.routes().await[0].next_hop().to_string(),
                "192.0.2.66"
            );
            let id = body["mitigation_id"].as_str().unwrap();
            let (status, withdrawn) = send(
                &app,
                &format!("/v1/mitigations/{id}/withdraw"),
                None,
                json!({"reason": "FastNetMon unban"}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{withdrawn}");
            assert!(speaker.routes().await.is_empty());
        }

        /// With the lease, a detector ban adds under the controller's owner and
        /// authenticated health reports the lease instead of `detector_unleased`.
        #[tokio::test]
        async fn enforced_detector_blackhole_uses_the_lease_and_health_reports_it() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let owner = "prefixd.test1.0123456789abcdef";
            let mut state =
                detector_state(OperationMode::Enforced, repo.clone(), speaker.clone()).await;
            Arc::get_mut(&mut state).unwrap().settings.blackhole.leased = true;
            let lease = Arc::new(crate::domain::LeaseKeeper::new(owner.into(), 60));
            let state = state.with_lease(lease.clone()).unwrap();
            let app = crate::api::create_test_router(state);
            let (status, health) = get(&app, "/v1/health/detail").await;
            assert_eq!(status, StatusCode::OK, "{health}");
            assert_eq!(health["speaker"]["detector_unleased"], false);
            assert_eq!(health["speaker"]["capabilities"]["blackhole_lease"], true);
            assert_eq!(health["speaker"]["lease"]["state"], "none");
            let (status, body) = send(
                &app,
                "/v1/events",
                None,
                fastnetmon_ban("fastnetmon", "203.0.113.10"),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(speaker.adds.load(SeqCst), 0);
            assert_eq!(speaker.leased_adds.load(SeqCst), 1);
            assert_eq!(speaker.routes().await[0].owner(), owner);
            lease.renew_once(speaker.as_ref()).await;
            let (_, health) = get(&app, "/v1/health/detail").await;
            let reported = &health["speaker"]["lease"];
            assert_eq!(reported["state"], "live", "{health}");
            assert_eq!(reported["owner"], owner);
            assert_eq!(reported["lease_seconds"], 60);
            assert_eq!(reported["last_renewal_result"], "success");
            assert!(reported["generation"]["sequence"].is_u64());
        }

        /// With leased FlowSpec, a detector rule is recorded under the
        /// controller's owner and added only through `AddLeasedFlowSpec`; a
        /// failed leased add stays unconfirmed and never becomes `AddFlowSpec`.
        #[tokio::test]
        async fn leased_flowspec_admission_records_the_owner_and_never_falls_back() {
            use crate::bgp::FlowSpecReader;
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let owner = "prefixd.test1.0123456789abcdef";
            let mut state =
                detector_state(OperationMode::Enforced, repo.clone(), speaker.clone()).await;
            Arc::get_mut(&mut state).unwrap().settings.bgp.rustbgpd =
                Some(crate::config::RustBgpdConfig {
                    leased_flowspec: true,
                    ..Default::default()
                });
            state.playbooks.write().await.value = crate::config::parse_yaml(
                "playbooks:\n  - name: drop\n    match: {vector: udp_flood}\n    steps:\n      - {action: discard, ttl_seconds: 600}\n",
            )
            .unwrap();
            let lease = Arc::new(crate::domain::LeaseKeeper::new(owner.into(), 60));
            let state = state.with_lease(lease.clone()).unwrap();
            let app = crate::api::create_test_router(state);
            let (status, body) = send(&app, "/v1/events", None, flowspec_ban("203.0.113.10")).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 1);
            assert_eq!(speaker.flowspec_adds.load(SeqCst), 0);
            let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
            let stored = repo.get_mitigation(id).await.unwrap().unwrap();
            assert_eq!(stored.match_criteria.dst_ports, [53]);
            assert_eq!(stored.action_params.injection_owner, owner);
            assert_eq!(speaker.inner.list_active().await.unwrap()[0].owner, owner);
            assert!(lease.generation().is_some());
            // The committed row bounds renewal at once, and so does a
            // detector re-send that extends it.
            assert_eq!(lease.health().renew_until, Some(stored.expires_at));
            let (status, body) = send(&app, "/v1/events", None, flowspec_ban("203.0.113.10")).await;
            assert!(status.is_success(), "{body}");
            let extended = repo.get_mitigation(id).await.unwrap().unwrap();
            assert!(extended.expires_at > stored.expires_at);
            assert_eq!(lease.health().renew_until, Some(extended.expires_at));
            assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 1);

            speaker.fail_adds.store(true, SeqCst);
            let (status, body) = send(&app, "/v1/events", None, flowspec_ban("203.0.113.11")).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["announcement_outcome"], "unconfirmed", "{body}");
            assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 2);
            assert_eq!(
                speaker.flowspec_adds.load(SeqCst),
                0,
                "no AddFlowSpec fallback"
            );
            assert_eq!(speaker.inner.list_active().await.unwrap().len(), 1);
        }

        /// The discard playbook for leased FlowSpec admission tests.
        const DISCARD_PLAYBOOK: &str = "playbooks:\n  - name: drop\n    match: {vector: udp_flood}\n    steps:\n      - {action: discard, ttl_seconds: 600}\n";

        /// An enforced detector state with `leased_flowspec` set as given and,
        /// when set, the controller's lease.
        async fn flowspec_state(
            repo: Arc<MockRepository>,
            speaker: Arc<FaultyBlackholes>,
            leased: Option<Arc<crate::domain::LeaseKeeper>>,
        ) -> Arc<AppState> {
            let mut state = detector_state(OperationMode::Enforced, repo, speaker).await;
            Arc::get_mut(&mut state).unwrap().settings.bgp.rustbgpd =
                Some(crate::config::RustBgpdConfig {
                    leased_flowspec: leased.is_some(),
                    ..Default::default()
                });
            state.playbooks.write().await.value =
                crate::config::parse_yaml(DISCARD_PLAYBOOK).unwrap();
            match leased {
                Some(lease) => state.with_lease(lease).unwrap(),
                None => state,
            }
        }

        /// Turning `leased_flowspec` on changes no existing rule: the same event
        /// extends the unleased row with the same identity and stored bytes,
        /// sends no add of either kind, reconciles without an ownership error,
        /// and deletes with no owner.
        #[tokio::test]
        async fn enabling_leased_flowspec_keeps_existing_rules_unleased_and_identical() {
            use crate::bgp::FlowSpecReader;
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let repo = Arc::new(MockRepository::new());
            let speaker = Arc::new(FaultyBlackholes::default());
            let app = crate::api::create_test_router(
                flowspec_state(repo.clone(), speaker.clone(), None).await,
            );
            let ban = flowspec_ban("203.0.113.10");
            let (status, body) = send(&app, "/v1/events", None, ban.clone()).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
            let before = repo.get_mitigation(id).await.unwrap().unwrap();
            assert_eq!(before.match_criteria.dst_ports, [53]);
            assert_eq!(speaker.flowspec_adds.load(SeqCst), 1);

            let lease = Arc::new(crate::domain::LeaseKeeper::new(
                "prefixd.test1.0123456789abcdef".into(),
                60,
            ));
            let state = flowspec_state(repo.clone(), speaker.clone(), Some(lease.clone())).await;
            let app = crate::api::create_test_router(state.clone());
            let mut again = ban;
            again["event_id"] = uuid::Uuid::new_v4().to_string().into();
            let (status, body) = send(&app, "/v1/events", None, again).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["status"], "extended", "{body}");
            assert_eq!(body["mitigation_id"], id.to_string());
            let after = repo.get_mitigation(id).await.unwrap().unwrap();
            assert_eq!(after.scope_hash, before.scope_hash);
            assert_eq!(
                serde_json::to_string(&after.action_params).unwrap(),
                serde_json::to_string(&before.action_params).unwrap()
            );
            assert!(after.action_params.injection_owner.is_empty());
            assert_eq!(
                crate::domain::mitigation_rule(&after).unwrap().nlri_hash(),
                crate::domain::mitigation_rule(&before).unwrap().nlri_hash()
            );

            let reconciler = crate::scheduler::ReconciliationLoop::new(
                repo.clone(),
                speaker.clone(),
                30,
                false,
                crate::fence::fixture::fence(),
            )
            .with_lease(lease.clone());
            lease.request_readd();
            reconciler.reconcile().await.unwrap();
            assert_eq!(speaker.flowspec_adds.load(SeqCst), 1, "no conversion");
            assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 0);
            let rules = speaker.inner.list_active().await.unwrap();
            assert_eq!(rules.len(), 1);
            assert!(rules[0].owner.is_empty());

            let request = crate::domain::request_withdrawal(
                repo.as_ref(),
                &after,
                false,
                "operator",
                "alice",
                "attack over".into(),
                true,
                None,
            )
            .await
            .unwrap();
            crate::domain::execute_withdrawal(
                repo.as_ref(),
                speaker.as_ref(),
                false,
                &request,
                None,
                crate::bgp::RetryPolicy::Durable,
                crate::fence::fixture::turn(),
            )
            .await
            .unwrap();
            assert_eq!(*speaker.flowspec_delete_owners.lock().unwrap(), [""]);
            assert!(speaker.inner.list_active().await.unwrap().is_empty());
        }

        /// A leased add refused because no owner holds the key changes nothing
        /// at the speaker: the new row is retired locally with an audit entry,
        /// the event gets 409 as for blackholes, the unowned rule is never
        /// deleted, and no withdrawal is left pending under the lease.
        #[tokio::test]
        async fn leased_flowspec_ownership_refusal_retires_the_row_and_touches_nothing() {
            use crate::bgp::FlowSpecReader;
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let speaker = Arc::new(FaultyBlackholes::default());
            // An unowned rule at the key that no row of this ledger holds.
            let elsewhere = Arc::new(MockRepository::new());
            let app = crate::api::create_test_router(
                flowspec_state(elsewhere, speaker.clone(), None).await,
            );
            let ban = flowspec_ban("203.0.113.10");
            let (status, _) = send(&app, "/v1/events", None, ban.clone()).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let unowned = speaker.inner.list_active().await.unwrap();
            assert_eq!(unowned[0].nlri.dst_ports, [53]);

            let repo = Arc::new(MockRepository::new());
            let lease = Arc::new(crate::domain::LeaseKeeper::new(
                "prefixd.test1.0123456789abcdef".into(),
                60,
            ));
            let app = crate::api::create_test_router(
                flowspec_state(repo.clone(), speaker.clone(), Some(lease)).await,
            );
            let mut again = ban;
            again["event_id"] = uuid::Uuid::new_v4().to_string().into();
            let (status, body) = send(&app, "/v1/events", None, again).await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert!(body.to_string().contains("key_unowned"), "{body}");
            assert_eq!(speaker.leased_flowspec_adds.load(SeqCst), 1);
            assert_eq!(
                speaker.flowspec_adds.load(SeqCst),
                1,
                "no AddFlowSpec fallback"
            );
            assert!(speaker.flowspec_delete_owners.lock().unwrap().is_empty());
            let rules = speaker.inner.list_active().await.unwrap();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].nlri_hash(), unowned[0].nlri_hash());
            assert!(rules[0].owner.is_empty(), "the unowned rule is untouched");
            assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
            let rows = repo
                .list_mitigations(
                    None,
                    None,
                    None,
                    None,
                    &crate::db::MitigationListParams {
                        limit: 10,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].status, crate::domain::MitigationStatus::Withdrawn);
            let audit = repo
                .list_audit(&crate::db::ListParams {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(audit.iter().any(|entry| entry.action == "withdraw"
                && entry.details["reason"]
                    == format!(
                        "{} (key_unowned)",
                        crate::guardrails::UNTRACKED_AT_ADMISSION
                    )));
            assert_eq!(
                rows[0].action_params.injection_owner,
                "prefixd.test1.0123456789abcdef"
            );
        }

        /// A pause and resume that land after a rule was retired still answer
        /// with the retirement: the retired row uses up the event ID, so 503
        /// would ask for a resend that is only a duplicate.
        #[tokio::test]
        async fn automation_change_after_a_retired_rule_answers_the_retirement() {
            use crate::bgp::FlowSpecReader;
            use std::sync::atomic::Ordering::SeqCst;
            let _metrics = METRICS_TEST_LOCK.lock().await;
            let speaker = Arc::new(FaultyBlackholes::default());
            let mut ban = flowspec_ban("203.0.113.11");
            // Two rules: five ports, then one.
            ban["top_dst_ports"] = json!([53, 123, 161, 389, 1900, 11211]);
            // Unowned rules at both keys, from a ledger this one does not share.
            let elsewhere = Arc::new(MockRepository::new());
            let app = crate::api::create_test_router(
                flowspec_state(elsewhere, speaker.clone(), None).await,
            );
            let (status, body) = send(&app, "/v1/events", None, ban.clone()).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(speaker.inner.list_active().await.unwrap().len(), 2);

            let repo = Arc::new(MockRepository::new());
            let lease = Arc::new(crate::domain::LeaseKeeper::new(
                "prefixd.test1.0123456789abcdef".into(),
                60,
            ));
            let state = flowspec_state(repo.clone(), speaker.clone(), Some(lease)).await;
            let pop = state.settings.pop.clone();
            let app = crate::api::create_test_router(state);
            ban["event_id"] = uuid::Uuid::new_v4().to_string().into();
            speaker.block_flowspec_adds.store(true, SeqCst);
            let interleave = async {
                // The first rule is committed and its add is at the speaker.
                speaker.flowspec_add_entered.notified().await;
                repo.set_automation(&pop, true, "fixture-admin", Some("bad data"), None, None)
                    .await
                    .unwrap();
                repo.set_automation(&pop, false, "fixture-admin", None, None, None)
                    .await
                    .unwrap();
                speaker.release_flowspec_add.notify_one();
            };
            let ((status, body), ()) =
                tokio::join!(send(&app, "/v1/events", None, ban), interleave);
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert!(body.to_string().contains("key_unowned"), "{body}");
            assert_eq!(
                speaker.leased_flowspec_adds.load(SeqCst),
                1,
                "the second rule stopped at the changed pause state"
            );
        }

        /// The enforced gate on playbook save and reload: refused without the lease or
        /// the unleased opt-in, accepted in dry-run; manual blackholes are unaffected.
        #[tokio::test]
        async fn enforced_playbook_save_and_reload_need_the_lease_or_an_opt_in() {
            let _metrics = METRICS_TEST_LOCK.lock().await;
            for mode in [OperationMode::Enforced, OperationMode::DryRun] {
                let dir = tempfile::tempdir().unwrap();
                let repo = Arc::new(MockRepository::new());
                let speaker = Arc::new(FaultyBlackholes::default());
                let mut state = state(mode, repo.clone(), speaker.clone(), AuthMode::None);
                Arc::get_mut(&mut state).unwrap().config_dir = dir.path().into();
                let app = crate::api::create_test_router(state.clone());
                let mut body = serde_json::to_value(blackhole_playbooks(600)).unwrap();
                body["revision"] = serde_json::json!(state.playbooks.read().await.revision);
                let request = Request::put("/v1/config/playbooks")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                let saved = dir.path().join("playbooks.yaml");
                let enforced = mode == OperationMode::Enforced;
                if enforced {
                    assert_eq!(status, StatusCode::BAD_REQUEST);
                    let text = String::from_utf8_lossy(&bytes);
                    assert!(text.contains("rustbgpd injection lease"), "{text}");
                    assert!(!saved.exists());
                } else {
                    assert_eq!(status, StatusCode::OK);
                    assert!(saved.exists());
                }
                // Reload of the same file: refused in enforced mode, playbooks unchanged.
                blackhole_playbooks(600).save(&saved).unwrap();
                std::fs::write(
                    dir.path().join("inventory.yaml"),
                    serde_saphyr::to_string(&*state.inventory.read().await).unwrap(),
                )
                .unwrap();
                std::fs::write(
                    dir.path().join("prefixd.yaml"),
                    serde_saphyr::to_string(&state.settings).unwrap(),
                )
                .unwrap();
                let result = state.reload_config().await;
                assert_eq!(result.is_err(), enforced, "{mode:?}: {result:?}");
                assert_eq!(
                    state.playbooks.read().await.playbooks.len(),
                    usize::from(!enforced)
                );
                // A manual blackhole needs no lease in either mode.
                let (status, created) = send(
                    &app,
                    "/v1/mitigations",
                    None,
                    create("203.0.113.10", Some("203.0.113.10")),
                )
                .await;
                assert_eq!(status, StatusCode::CREATED, "{created}");
                assert_eq!(speaker.adds.load(SeqCst), usize::from(enforced));
            }
        }
    }
}

#[cfg(test)]
mod amplification_tests {
    //! ADR 028 slice 4: multi-rule playbook steps admitted per rule.
    use super::{AppError, AppState, Arc, EventResponse, RuleOutcome, handle_ban, handle_unban};
    use crate::bgp::MockAnnouncer;
    use crate::config::{
        BgpMode, DEFAULT_REFLECTOR_PORTS, Inventory, OperationMode, Playbooks, ReflectorPort,
        Settings,
    };
    use crate::db::{MitigationListParams, MockRepository, RepositoryTrait};
    use crate::domain::{
        ActionType, AdmissionCorrelation, AttackEventInput, AttackVector, FragmentMatch,
        Mitigation, MitigationStatus,
    };
    use crate::error::PrefixdError;
    use uuid::Uuid;

    const VICTIM: &str = "203.0.113.10";
    const PLAYBOOKS: &str = r#"
playbooks:
  - name: udp_flood_police
    match: { vector: udp_flood }
    steps:
      - { action: police, rate_bps: 5000000, ttl_seconds: 120 }
  - name: udp_amplification
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: from_event }
            action: discard
          - match: { fragment: non_first }
            action: police
            rate_bps: 20000000
"#;

    struct Fixture {
        state: Arc<AppState>,
        repo: Arc<MockRepository>,
        speaker: Arc<MockAnnouncer>,
    }

    fn fixture(mode: OperationMode, tweak: impl FnOnce(&mut Settings, &mut Playbooks)) -> Fixture {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MockAnnouncer::new());
        fixture_on(repo, speaker, mode, tweak)
    }

    /// A controller over existing state, as after a restart or upgrade.
    fn fixture_on(
        repo: Arc<MockRepository>,
        speaker: Arc<MockAnnouncer>,
        mode: OperationMode,
        tweak: impl FnOnce(&mut Settings, &mut Playbooks),
    ) -> Fixture {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.mode = mode;
        settings.correlation.enabled = false;
        settings.guardrails.allow_fragment_match = true;
        let mut playbooks: Playbooks = crate::config::parse_yaml(PLAYBOOKS).unwrap();
        tweak(&mut settings, &mut playbooks);
        let parsed: Inventory =
            crate::config::parse_yaml(include_str!("../../configs/inventory.yaml")).unwrap();
        let inventory = Inventory::new(parsed.customers);
        let state = AppState::new(
            settings,
            inventory,
            playbooks,
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        Fixture {
            state,
            repo,
            speaker,
        }
    }

    fn event(id: &str, vector: &str, src_ports: Option<&[u16]>) -> AttackEventInput {
        serde_json::from_value(serde_json::json!({
            "event_id": id, "timestamp": jiff::Timestamp::now(), "source": "amp-test",
            "victim_ip": VICTIM, "vector": vector, "top_src_ports": src_ports,
            "confidence": 0.9,
        }))
        .unwrap()
    }

    async fn ban(f: &Fixture, input: AttackEventInput) -> Result<EventResponse, PrefixdError> {
        let grant = crate::api::auth::SourceGrant::for_test(&input.source);
        handle_ban(f.state.clone(), &grant, input)
            .await
            .map(|(_, crate::api::error::Json(response))| response)
            .map_err(|AppError(error)| error)
    }

    async fn rows(f: &Fixture) -> Vec<Mitigation> {
        let params = MitigationListParams {
            limit: 100,
            ..Default::default()
        };
        let mut rows = f
            .repo
            .list_mitigations(None, None, None, None, &params)
            .await
            .unwrap();
        rows.sort_by_key(|m| (m.created_at, m.mitigation_id));
        rows
    }

    fn outcomes(response: &EventResponse) -> Vec<RuleOutcome> {
        response.rules.iter().map(|rule| rule.outcome).collect()
    }

    async fn get(f: &Fixture, id: Uuid) -> Mitigation {
        f.repo.get_mitigation(id).await.unwrap().unwrap()
    }

    mod add_window;
    mod not_owned;
    mod observe;
    mod preview;
    mod waiting;

    mod ban_retries {
        use super::*;
        use crate::db::{ListParams, MockPause};
        use crate::domain::{EventOutcome, EventOutcomeRecord};
        use std::sync::atomic::Ordering::SeqCst;
        use std::time::Duration;

        fn spawn_ban(
            f: &Fixture,
            input: AttackEventInput,
        ) -> tokio::task::JoinHandle<Result<EventResponse, PrefixdError>> {
            let state = f.state.clone();
            tokio::spawn(async move {
                let grant = crate::api::auth::SourceGrant::for_test(&input.source);
                handle_ban(state, &grant, input)
                    .await
                    .map(|(_, crate::api::error::Json(response))| response)
                    .map_err(|AppError(error)| error)
            })
        }

        async fn entered(pause: &MockPause) {
            tokio::time::timeout(Duration::from_secs(5), pause.entered.notified())
                .await
                .expect("request reached the controlled cancellation point");
        }

        async fn stored(f: &Fixture, id: &str) -> crate::domain::AttackEvent {
            f.repo
                .find_ban_event_by_external_id("amp-test", id)
                .await
                .unwrap()
                .unwrap()
        }

        fn duplicate(error: PrefixdError) -> EventOutcomeRecord {
            match error {
                PrefixdError::DuplicateEvent { outcome, .. } => *outcome,
                other => panic!("expected completed duplicate, got {other}"),
            }
        }

        async fn unban(f: &Fixture, id: &str) {
            let mut input = event(id, "udp_flood", None);
            input.action = "unban".into();
            let grant = crate::api::auth::SourceGrant::for_test(&input.source);
            let _ = handle_unban(f.state.clone(), &grant, input)
                .await
                .unwrap_or_else(|AppError(error)| panic!("{error}"));
        }

        #[tokio::test]
        async fn cancelled_after_insert_resumes_original_event_once() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            let pause = Arc::new(MockPause::default());
            *f.repo.after_event_insert.lock().unwrap() = Some(pause.clone());
            let first = spawn_ban(&f, event("interrupted", "udp_flood", None));
            entered(&pause).await;
            let original = stored(&f, "interrupted").await;
            assert!(rows(&f).await.is_empty());
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());

            let mut retry = event("interrupted", "syn_flood", None);
            retry.victim_ip = "203.0.113.11".into();
            let recovered = ban(&f, retry.clone()).await.unwrap();
            assert_eq!(recovered.event_id, original.event_id);
            let rows = rows(&f).await;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].victim_ip, original.victim_ip);
            assert_eq!(rows[0].triggering_event_id, original.event_id);
            assert_eq!(f.speaker.announced_count().await, 1);
            let completed = stored(&f, "interrupted").await;
            assert_eq!(completed.ingested_at, original.ingested_at);
            assert_eq!(completed.outcome.outcome, EventOutcome::Mitigated);
            assert_eq!(
                duplicate(ban(&f, retry).await.unwrap_err()),
                completed.outcome
            );
            assert_eq!(
                f.repo
                    .list_events(&ListParams {
                        limit: 100,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(f.repo.count_active_global().await.unwrap(), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn stuck_withdrawal_admits_free_sibling_after_wait_with_original_inputs() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            let seed = fixture_on(
                f.repo.clone(),
                f.speaker.clone(),
                OperationMode::Enforced,
                |_, books| {
                    books.playbooks[1].steps[0].rules.truncate(1);
                },
            );
            let first = ban(&seed, event("seed", "udp_amplification", Some(&[53])))
                .await
                .unwrap();
            let rule = get(&f, first.mitigation_ids[0]).await;
            let request = crate::domain::WithdrawalRequest::new(
                &rule,
                false,
                "operator",
                "test",
                "stuck".into(),
                false,
            )
            .unwrap();

            let pause = Arc::new(MockPause::default());
            *f.repo.after_event_insert.lock().unwrap() = Some(pause.clone());
            let interrupted = spawn_ban(&f, event("restart", "udp_amplification", Some(&[53])));
            entered(&pause).await;
            let original = stored(&f, "restart").await;
            interrupted.abort();
            assert!(interrupted.await.unwrap_err().is_cancelled());
            f.repo.begin_withdrawal(&request, None).await.unwrap();

            let mut changed = event("restart", "udp_flood", None);
            changed.victim_ip = "203.0.113.11".into();
            let start = tokio::time::Instant::now();
            let mut retry = std::pin::pin!(ban(&f, changed.clone()));
            assert!(futures_util::poll!(&mut retry).is_pending());
            assert!(f.state.mitigation_lock.try_lock().is_ok());
            let answer = tokio::time::timeout(Duration::from_secs(4), &mut retry)
                .await
                .unwrap()
                .unwrap();
            assert!(
                (Duration::from_secs(3)..Duration::from_millis(3100)).contains(&start.elapsed())
            );
            assert_eq!(answer.event_id, original.event_id);
            assert_eq!(
                outcomes(&answer),
                [RuleOutcome::Rejected, RuleOutcome::Created]
            );
            assert_eq!(
                answer.rules[0].code,
                Some(crate::error::ApiErrorCode::BanAdmissionChanged)
            );
            assert!(answer.warning.unwrap().contains("missing rules"));
            let sibling = get(&f, answer.mitigation_ids[0]).await;
            assert_eq!(sibling.victim_ip, original.victim_ip);
            assert_eq!(sibling.triggering_event_id, original.event_id);
            let completed = stored(&f, "restart").await;
            assert_eq!(completed.ingested_at, original.ingested_at);
            assert_eq!(
                completed.outcome.outcome_mitigation_ids,
                [sibling.mitigation_id]
            );
            assert_eq!(
                duplicate(ban(&f, changed).await.unwrap_err()),
                completed.outcome
            );
            assert_eq!(f.speaker.announced_count().await, 2);
        }

        async fn permanent_first_transient_later(pending_owner: bool) {
            let f = fixture(OperationMode::Enforced, |_, _| {});
            let input = event("mixed-retry", "udp_amplification", Some(&[53]));
            let pause = Arc::new(MockPause::default());
            *f.repo.after_event_insert.lock().unwrap() = Some(pause.clone());
            let interrupted = spawn_ban(&f, input.clone());
            entered(&pause).await;
            let original = stored(&f, "mixed-retry").await;
            interrupted.abort();
            assert!(interrupted.await.unwrap_err().is_cancelled());

            // A dry-run owner is a permanent refusal in enforced mode. For the
            // early-owner case the second rule also has durable deletion intent.
            let simulations = fixture_on(
                f.repo.clone(),
                f.speaker.clone(),
                OperationMode::DryRun,
                |_, playbooks| {
                    if !pending_owner {
                        playbooks.playbooks[1].steps[0].rules.truncate(1);
                    }
                },
            );
            let seeded = ban(
                &simulations,
                event("simulated", "udp_amplification", Some(&[53])),
            )
            .await
            .unwrap();
            let pending = if pending_owner {
                let second = get(&f, seeded.mitigation_ids[1]).await;
                let request = crate::domain::WithdrawalRequest::new(
                    &second,
                    false,
                    "operator",
                    "test",
                    "retire simulation".into(),
                    false,
                )
                .unwrap();
                Some(f.repo.begin_withdrawal(&request, None).await.unwrap())
            } else {
                // The later rule has no owner; its admission fails reading quota state.
                f.repo.fail_quota_reads.store(true, SeqCst);
                None
            };
            let mut retry = std::pin::pin!(ban(&f, input.clone()));
            if pending_owner {
                tokio::time::pause();
                assert!(futures_util::poll!(&mut retry).is_pending());
                assert!(f.state.mitigation_lock.try_lock().is_ok());
                let started = tokio::time::Instant::now();
                let error = tokio::time::timeout(Duration::from_secs(4), &mut retry)
                    .await
                    .expect("pending withdrawal wait must end")
                    .unwrap_err();
                assert!(matches!(error, PrefixdError::BanAdmissionChanged));
                assert!(started.elapsed() >= Duration::from_secs(3));
                tokio::time::resume();
            } else {
                let error = retry.await.unwrap_err();
                assert!(error.status_code().is_server_error(), "{error}");
            }
            let failed = stored(&f, "mixed-retry").await;
            assert_eq!(failed.event_id, original.event_id);
            assert_eq!(failed.outcome.outcome, EventOutcome::Failed);
            assert!(failed.outcome.outcome_mitigation_ids.is_empty());
            assert_eq!(f.speaker.announced_count().await, 0);
            if let Some(request) = pending {
                f.repo
                    .finish_withdrawal(&request, &[], None)
                    .await
                    .unwrap()
                    .unwrap();
            } else {
                f.repo.fail_quota_reads.store(false, SeqCst);
            }
            let recovered = ban(&f, input.clone()).await.unwrap();
            assert_eq!(recovered.event_id, original.event_id);
            assert_eq!(recovered.mitigation_ids.len(), 1);
            assert_eq!(
                outcomes(&recovered),
                [RuleOutcome::Rejected, RuleOutcome::Created]
            );
            assert_eq!(
                recovered.rules[0].code,
                Some(crate::error::ApiErrorCode::ConflictDryRunOwner)
            );
            assert!(recovered.rules[1].code.is_none());
            let completed = stored(&f, "mixed-retry").await.outcome;
            assert_eq!(completed.outcome, EventOutcome::Mitigated);
            assert!(
                completed
                    .outcome_reason
                    .as_deref()
                    .unwrap()
                    .contains("dry-run simulation")
            );
            assert_eq!(duplicate(ban(&f, input).await.unwrap_err()), completed);
            assert_eq!(f.speaker.announced_count().await, 1);
        }

        #[tokio::test]
        async fn pending_owner_after_permanent_refusal_keeps_zero_admission_retryable() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            permanent_first_transient_later(true).await;
        }

        #[tokio::test]
        async fn storage_failure_after_permanent_refusal_keeps_zero_admission_retryable() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            permanent_first_transient_later(false).await;
        }

        async fn adapter_storage_failure_recovers(webhook: bool) {
            use axum::body::Body;
            use axum::http::{Request, StatusCode};
            use serde_json::json;
            use tower::ServiceExt;
            let f = fixture(OperationMode::Enforced, |settings, _| {
                settings.http.auth.mode = crate::config::AuthMode::None;
            });
            f.state.correlation_config.write().await.webhook_adapters = vec![
                serde_json::from_value(json!({
                    "name":"storage", "enabled":true, "auth":{"type":"none"},
                    "fields":{"victim_ip":"$.ip", "vector":"$.vector", "source_id":"$.id"}
                }))
                .unwrap(),
            ];
            let app = crate::api::create_test_router(f.state.clone());
            let (path, payload) = if webhook {
                (
                    "/v1/signals/webhook/storage",
                    json!({"id":"storage-retry", "ip":VICTIM, "vector":"udp_flood"}),
                )
            } else {
                (
                    "/v1/signals/alertmanager",
                    json!({
                        "version":"4", "status":"firing", "groupLabels":{}, "commonLabels":{}, "commonAnnotations":{},
                        "externalURL":"https://alertmanager.example.com", "alerts":[{
                            "status":"firing", "fingerprint":"storage-retry", "startsAt":"2026-11-16T00:00:00Z",
                            "labels":{"victim_ip":VICTIM,"vector":"udp_flood","severity":"critical"}, "annotations":{}
                        }]
                    }),
                )
            };
            let post = || {
                let app = app.clone();
                let body = payload.to_string();
                async move {
                    let response = app
                        .oneshot(
                            Request::post(path)
                                .header("content-type", "application/json")
                                .body(Body::from(body))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let status = response.status();
                    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                        .await
                        .unwrap();
                    (
                        status,
                        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                    )
                }
            };
            f.repo.fail_ban_reads.store(true, SeqCst);
            let (status, body) = post().await;
            assert_eq!(body["results"][0]["code"], "internal_error", "{body}");
            assert_eq!(body["failed"], 1, "{body}");
            assert_eq!(status, StatusCode::OK, "{body}");
            f.repo.fail_ban_reads.store(false, SeqCst);

            f.repo.fail_safelist.store(true, SeqCst);
            let (status, body) = post().await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(body["results"][0]["code"], "storage_unavailable", "{body}");
            assert_eq!(body["failed"], 1, "{body}");
            let events = f
                .repo
                .list_events(&ListParams {
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].outcome.outcome, EventOutcome::Failed);
            assert!(events[0].outcome.outcome_mitigation_ids.is_empty());
            assert!(rows(&f).await.is_empty());
            assert_eq!(f.speaker.announced_count().await, 0);
            f.repo.fail_safelist.store(false, SeqCst);
            let (status, body) = post().await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                body["results"][0]["event_id"],
                events[0].event_id.to_string()
            );
            assert_eq!(body["failed"], 0, "{body}");
            let admitted = rows(&f).await;
            assert_eq!(admitted.len(), 1);
            let (status, body) = post().await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["results"][0]["status"], "duplicate", "{body}");
            assert_eq!(rows(&f).await, admitted);
            assert_eq!(f.speaker.announced_count().await, 1);

            // A permanent policy refusal remains an item error in a 200 response.
            f.repo
                .insert_safelist("203.0.113.11/32", "protected", None)
                .await
                .unwrap();
            let mut refused = payload.clone();
            if webhook {
                refused["id"] = "policy-refusal".into();
                refused["ip"] = "203.0.113.11".into();
            } else {
                refused["alerts"][0]["fingerprint"] = "policy-refusal".into();
                refused["alerts"][0]["labels"]["victim_ip"] = "203.0.113.11".into();
            }
            let response = app
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .body(Body::from(refused.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["failed"], 1, "{body}");
            assert!(
                body["results"][0]["error"]
                    .as_str()
                    .unwrap()
                    .contains("safelist"),
                "{body}"
            );
            assert_eq!(rows(&f).await, admitted);
            assert_eq!(f.speaker.announced_count().await, 1);
        }

        #[tokio::test]
        async fn alertmanager_ban_storage_failure_is_retryable() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            adapter_storage_failure_recovers(false).await;
        }

        #[tokio::test]
        async fn webhook_ban_storage_failure_is_retryable() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            adapter_storage_failure_recovers(true).await;
        }

        #[tokio::test]
        async fn failed_admission_retries_but_final_refusal_does_not() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            let input = event("failure", "udp_flood", None);
            f.repo.fail_safelist.store(true, SeqCst);
            assert!(ban(&f, input.clone()).await.is_err());
            let failed = stored(&f, "failure").await;
            assert_eq!(failed.outcome.outcome, EventOutcome::Failed);
            assert!(failed.outcome.outcome_mitigation_ids.is_empty());
            f.repo.fail_safelist.store(false, SeqCst);
            let recovered = ban(&f, input).await.unwrap();
            assert_eq!(recovered.event_id, failed.event_id);
            assert_eq!(
                stored(&f, "failure").await.outcome.outcome,
                EventOutcome::Mitigated
            );

            let mut refused = event("refused", "udp_flood", None);
            refused.victim_ip = "198.51.100.10".into();
            assert_eq!(ban(&f, refused.clone()).await.unwrap().mitigation_id, None);
            assert_eq!(
                duplicate(ban(&f, refused).await.unwrap_err()).outcome,
                EventOutcome::NotOwned
            );
        }

        #[tokio::test]
        async fn outcome_write_and_concurrent_retry_share_the_lifecycle_lock() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            let pause = Arc::new(MockPause::default());
            *f.repo.before_event_outcome.lock().unwrap() = Some(pause.clone());
            let input = event("concurrent", "udp_flood", None);
            let first = spawn_ban(&f, input.clone());
            entered(&pause).await;
            assert!(f.state.mitigation_lock.try_lock().is_err());
            let retry = ban(&f, input);
            tokio::pin!(retry);
            assert!(futures_util::poll!(&mut retry).is_pending());
            pause.release.notify_one();
            let completed = first.await.unwrap().unwrap();
            let outcome = duplicate(retry.await.unwrap_err());
            assert_eq!(outcome.outcome, EventOutcome::Mitigated);
            assert_eq!(outcome.outcome_mitigation_ids, completed.mitigation_ids);
            assert_eq!(rows(&f).await.len(), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn outcome_deadline_releases_lifecycle_without_erasing_admitted_ids() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            let pause = Arc::new(MockPause::default());
            *f.repo.before_event_outcome.lock().unwrap() = Some(pause.clone());
            let input = event("slow-outcome", "udp_flood", None);
            let first = spawn_ban(&f, input.clone());
            entered(&pause).await;
            let original = stored(&f, "slow-outcome").await;
            assert_eq!(original.outcome.outcome_mitigation_ids.len(), 1);
            tokio::time::advance(Duration::from_millis(4999)).await;
            assert!(!first.is_finished());
            assert!(f.state.mitigation_lock.try_lock().is_err());
            tokio::time::advance(Duration::from_millis(1)).await;
            let accepted = tokio::time::timeout(Duration::from_secs(1), first)
                .await
                .expect("outcome deadline released the lifecycle turn")
                .unwrap()
                .unwrap();
            assert_eq!(
                accepted.mitigation_ids,
                original.outcome.outcome_mitigation_ids
            );
            assert!(f.state.mitigation_lock.try_lock().is_ok());
            let replay = tokio::time::timeout(Duration::from_secs(1), ban(&f, input))
                .await
                .expect("same-ID request progresses after the deadline");
            assert_eq!(duplicate(replay.unwrap_err()), original.outcome);
            assert_eq!(rows(&f).await.len(), 1);
        }

        #[tokio::test]
        async fn interrupted_partial_admission_and_withdrawal_never_reannounce() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            let hold_publication = f.state.alerting.write().await;
            let mut feed = f.state.ws_broadcast.subscribe();
            let input = event("partial", "udp_amplification", Some(&[53, 123]));
            let first = spawn_ban(&f, input.clone());
            tokio::time::timeout(Duration::from_secs(5), feed.recv())
                .await
                .unwrap()
                .unwrap();
            // The first rule committed and announced; the second has not started.
            let before = rows(&f).await;
            assert_eq!(before.len(), 1);
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            drop(hold_publication);
            let record = stored(&f, "partial").await.outcome;
            assert_eq!(record.outcome, EventOutcome::NotRecorded);
            assert_eq!(record.outcome_mitigation_ids, [before[0].mitigation_id]);
            assert_eq!(duplicate(ban(&f, input.clone()).await.unwrap_err()), record);
            assert_eq!(
                get(&f, before[0].mitigation_id).await.expires_at,
                before[0].expires_at
            );
            assert_eq!(rows(&f).await.len(), 1);
            unban(&f, "resolve-partial").await;
            assert_eq!(f.speaker.announced_count().await, 0);
            assert_eq!(duplicate(ban(&f, input).await.unwrap_err()), record);
            assert_eq!(rows(&f).await.len(), 1);
            assert_eq!(f.repo.count_active_global().await.unwrap(), 0);
        }

        #[tokio::test]
        async fn interrupted_extension_survives_later_extensions_and_withdrawal() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            ban(&f, event("created", "udp_flood", None)).await.unwrap();
            let pause = Arc::new(MockPause::default());
            *f.repo.before_event_outcome.lock().unwrap() = Some(pause.clone());
            let input = event("extend-interrupted", "udp_flood", None);
            let extension = spawn_ban(&f, input.clone());
            entered(&pause).await;
            extension.abort();
            assert!(extension.await.unwrap_err().is_cancelled());
            let record = stored(&f, "extend-interrupted").await.outcome;
            assert_eq!(record.outcome_mitigation_ids.len(), 1);
            ban(&f, event("later-extension", "udp_flood", None))
                .await
                .unwrap();
            let before = rows(&f).await;
            assert_eq!(duplicate(ban(&f, input.clone()).await.unwrap_err()), record);
            assert_eq!(
                get(&f, before[0].mitigation_id).await.last_event_id,
                before[0].last_event_id
            );
            assert_eq!(
                get(&f, before[0].mitigation_id).await.expires_at,
                before[0].expires_at
            );
            unban(&f, "resolve-extension").await;
            assert_eq!(duplicate(ban(&f, input).await.unwrap_err()), record);
            assert_eq!(rows(&f).await.len(), 1);
            assert_eq!(f.repo.count_active_global().await.unwrap(), 0);
        }

        #[tokio::test]
        async fn failed_final_outcome_preserves_admitted_ids_and_lookup_failure_is_closed() {
            let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
                .lock()
                .await;
            let f = fixture(OperationMode::Enforced, |_, _| {});
            f.repo.fail_event_outcomes.store(true, SeqCst);
            let input = event("lost-outcome", "udp_flood", None);
            let accepted = ban(&f, input.clone()).await.unwrap();
            let record = stored(&f, "lost-outcome").await.outcome;
            assert_eq!(record.outcome, EventOutcome::NotRecorded);
            assert_eq!(record.outcome_mitigation_ids, accepted.mitigation_ids);
            f.repo.fail_event_outcomes.store(false, SeqCst);
            assert_eq!(duplicate(ban(&f, input.clone()).await.unwrap_err()), record);
            f.repo.fail_ban_reads.store(true, SeqCst);
            assert!(matches!(
                ban(&f, input).await.unwrap_err(),
                PrefixdError::Internal(_)
            ));
            assert_eq!(rows(&f).await.len(), 1);
        }
    }

    #[tokio::test]
    async fn unowned_victim_is_accepted_without_a_mitigation() {
        let f = fixture(OperationMode::DryRun, |_, _| {});
        let mut input = event("unowned", "udp_flood", None);
        input.victim_ip = "198.51.100.7".into();
        let response = ban(&f, input).await.unwrap();
        assert_eq!(response.status, "accepted_no_mitigation");
        assert_eq!(response.mitigation_id, None);
        assert!(rows(&f).await.is_empty());
    }

    #[tokio::test]
    async fn library_intersection_per_rule_admission_refresh_and_changed_set() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        use RuleOutcome::{Created, Extended};
        let f = fixture(OperationMode::Enforced, |_, _| {});
        // 4444 is not a reflector port: it is dropped, never matched.
        let first = ban(&f, event("e1", "udp_amplification", Some(&[123, 4444, 53])))
            .await
            .unwrap();
        assert_eq!(first.status, "accepted");
        assert_eq!(outcomes(&first), [Created, Created]);
        assert_eq!(first.mitigation_ids.len(), 2);
        assert_eq!(first.mitigation_id, Some(first.mitigation_ids[0]));
        let ports = get(&f, first.mitigation_ids[0]).await;
        assert_eq!(ports.vector, AttackVector::UdpAmplification);
        assert_eq!(ports.match_criteria.src_ports, [53, 123]);
        assert!(ports.match_criteria.dst_ports.is_empty());
        assert_eq!(ports.match_criteria.protocol, Some(17));
        assert_eq!(ports.action_type, ActionType::Discard);
        let fragments = get(&f, first.mitigation_ids[1]).await;
        assert_eq!(
            fragments.match_criteria.fragment,
            Some(FragmentMatch::NonFirst)
        );
        assert!(fragments.match_criteria.src_ports.is_empty());
        assert_eq!(fragments.action_type, ActionType::Police);
        assert_eq!(fragments.action_params.rate_bps, Some(20_000_000));
        assert_eq!(f.speaker.announced_count().await, 2);

        // A refresh reproducing both rules extends both.
        let refresh = ban(&f, event("e2", "udp_amplification", Some(&[53, 123])))
            .await
            .unwrap();
        assert_eq!(refresh.status, "extended");
        assert_eq!(outcomes(&refresh), [Extended, Extended]);
        assert_eq!(refresh.mitigation_ids, first.mitigation_ids);
        assert_eq!(rows(&f).await.len(), 2);

        // A changed port set is a new scope; the fragment rule is unchanged.
        let changed = ban(&f, event("e3", "udp_amplification", Some(&[123])))
            .await
            .unwrap();
        assert_eq!(outcomes(&changed), [Created, Extended]);
        assert_ne!(changed.mitigation_ids[0], first.mitigation_ids[0]);
        assert_eq!(changed.mitigation_ids[1], first.mitigation_ids[1]);
        assert_eq!(
            get(&f, changed.mitigation_ids[0])
                .await
                .match_criteria
                .src_ports,
            [123]
        );
        assert_eq!(rows(&f).await.len(), 3);
    }

    #[tokio::test]
    async fn library_ports_split_into_stable_chunks_of_max_ports() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        use RuleOutcome::{Created, Extended};
        let f = fixture(OperationMode::Enforced, |_, _| {});
        let library: Vec<u16> = DEFAULT_REFLECTOR_PORTS.iter().map(|(p, _)| *p).collect();
        assert_eq!(library.len(), 20);
        let mut reported: Vec<u16> = library.iter().rev().copied().collect();
        reported.push(4444);
        let first = ban(&f, event("c1", "udp_amplification", Some(&reported)))
            .await
            .unwrap();
        assert_eq!(
            outcomes(&first),
            [Created, Created, Created, Created, Created]
        );
        let mut chunks = Vec::new();
        for id in &first.mitigation_ids {
            let ports = get(&f, *id).await.match_criteria.src_ports;
            if !ports.is_empty() {
                chunks.push(ports);
            }
        }
        chunks.sort();
        // Sorted, then split at the default max_ports (5), FRR's per-component
        // limit: twenty library ports make four source-port rules.
        let expected: Vec<Vec<u16>> = library.chunks(5).map(<[u16]>::to_vec).collect();
        assert_eq!(chunks, expected);

        // The same set in another order and with duplicates maps to the same
        // identities: every rule extends and none is duplicated.
        let mut shuffled = library.clone();
        shuffled.rotate_left(7);
        shuffled.extend_from_slice(&[53, 123]);
        let again = ban(&f, event("c2", "udp_amplification", Some(&shuffled)))
            .await
            .unwrap();
        assert_eq!(
            outcomes(&again),
            [Extended, Extended, Extended, Extended, Extended]
        );
        let mut repeated_ids = again.mitigation_ids.clone();
        let mut original_ids = first.mitigation_ids.clone();
        repeated_ids.sort();
        original_ids.sort();
        assert_eq!(repeated_ids, original_ids);
        assert_eq!(rows(&f).await.len(), 5);
        assert_eq!(f.speaker.announced_count().await, 5);
    }

    #[tokio::test]
    async fn stored_eight_port_rules_outlive_a_lower_max_ports() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        use crate::bgp::{FlowSpecReader, FlowSpecWriter};
        use crate::scheduler::ReconciliationLoop;
        // Before the upgrade: max_ports 8 stores 8-port source lists.
        let before = fixture(OperationMode::Enforced, |settings, _| {
            settings.guardrails.max_ports = 8;
        });
        let library: Vec<u16> = DEFAULT_REFLECTOR_PORTS.iter().map(|(p, _)| *p).collect();
        let banned = ban(&before, event("old", "udp_amplification", Some(&library)))
            .await
            .unwrap();
        let mut ids = Vec::new();
        let mut fragment_ids = Vec::new();
        for id in banned.mitigation_ids {
            if get(&before, id).await.match_criteria.fragment.is_some() {
                fragment_ids.push(id);
            } else {
                ids.push(id);
            }
        }
        ids.extend(fragment_ids);
        assert_eq!(ids.len(), 4);
        assert_eq!(get(&before, ids[0]).await.match_criteria.src_ports.len(), 8);
        assert_eq!(get(&before, ids[1]).await.match_criteria.src_ports.len(), 8);

        // After the upgrade: the default cap of 5, the same database and speaker.
        let f = fixture_on(
            before.repo.clone(),
            before.speaker.clone(),
            OperationMode::Enforced,
            |_, _| {},
        );
        assert_eq!(f.state.settings.guardrails.max_ports, 5);
        let reconciler = ReconciliationLoop::new(
            f.repo.clone(),
            f.speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_app_state(f.state.clone());

        // A speaker restart loses every rule; repair re-announces them whole.
        for rule in f.speaker.list_active().await.unwrap() {
            f.speaker
                .withdraw(&rule, crate::fence::fixture::turn())
                .await
                .unwrap();
        }
        assert_eq!(f.speaker.announced_count().await, 0);
        reconciler.reconcile().await.unwrap();
        let announced = f.speaker.list_active().await.unwrap();
        assert_eq!(announced.len(), 4);
        assert_eq!(
            announced
                .iter()
                .filter(|rule| rule.nlri.src_ports.len() == 8)
                .count(),
            2
        );

        // TTL expiry withdraws an 8-port rule.
        let mut expiring = get(&f, ids[0]).await;
        expiring.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        f.repo.update_mitigation(&expiring).await.unwrap();
        reconciler.reconcile().await.unwrap();
        assert_eq!(get(&f, ids[0]).await.status, MitigationStatus::Expired);

        // An operator withdrawal removes the other 8-port rule.
        let (operator, _) = super::withdraw_one(
            &f.state,
            ids[1],
            "op",
            "upgrade",
            &f.state.fence.begin_turn().unwrap(),
            &crate::domain::SessionRead::new(&f.state.settings.blackhole),
        )
        .await
        .unwrap();
        assert_eq!(operator.status, MitigationStatus::Withdrawn);

        // The detector unban withdraws what the ban created and is still live.
        let mut unban = event("old", "udp_amplification", None);
        unban.action = "unban".into();
        let grant = crate::api::auth::SourceGrant::for_test(&unban.source);
        let (_, crate::api::error::Json(response)) = handle_unban(f.state.clone(), &grant, unban)
            .await
            .map_err(|AppError(error)| error)
            .unwrap();
        assert_eq!(response.status, "withdrawn");
        for id in &ids[2..] {
            assert_eq!(get(&f, *id).await.status, MitigationStatus::Withdrawn);
        }
        assert_eq!(f.speaker.announced_count().await, 0);
    }

    #[tokio::test]
    async fn detector_refresh_cannot_bypass_the_total_lifetime_cap() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let rejections = crate::observability::metrics::GUARDRAIL_REJECTIONS
            .with_label_values(&["LifetimeCapExceeded"]);
        let before_rejections = rejections.get();
        let too_short = fixture(OperationMode::DryRun, |settings, _| {
            settings.guardrails.max_lifetime_seconds = Some(60)
        });
        assert!(matches!(
            ban(&too_short, event("cap-creation", "udp_flood", None)).await,
            Err(PrefixdError::GuardrailViolation(
                crate::error::GuardrailError::LifetimeCapExceeded { .. }
            ))
        ));
        assert!(rows(&too_short).await.is_empty());
        let f = fixture(OperationMode::DryRun, |settings, _| {
            settings.guardrails.max_lifetime_seconds = Some(600)
        });
        let first = ban(&f, event("cap-first", "udp_flood", None))
            .await
            .unwrap();
        let id = first.mitigation_ids[0];
        let mut original = get(&f, id).await;
        original.created_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(500);
        original.expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60);
        f.repo.update_mitigation(&original).await.unwrap();
        assert!(matches!(
            ban(&f, event("cap-repeat", "udp_flood", None)).await,
            Err(PrefixdError::GuardrailViolation(
                crate::error::GuardrailError::LifetimeCapExceeded { max_seconds: 600 }
            ))
        ));
        let saved = get(&f, id).await;
        assert_eq!(saved.expires_at, original.expires_at);
        assert_eq!(saved.last_event_id, original.last_event_id);
        assert_eq!(rejections.get() - before_rejections, 2.0);
        let uncapped = fixture_on(
            f.repo.clone(),
            f.speaker.clone(),
            OperationMode::DryRun,
            |_, _| {},
        );
        let extended = ban(&uncapped, event("cap-disabled", "udp_flood", None))
            .await
            .unwrap();
        assert_eq!(outcomes(&extended), [RuleOutcome::Extended]);
        assert!(get(&uncapped, id).await.expires_at > original.expires_at);
    }

    #[tokio::test]
    async fn extended_rule_outcome_reports_the_retained_action() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let before = fixture(OperationMode::DryRun, |_, _| {});
        ban(
            &before,
            event("original-action", "udp_amplification", Some(&[123])),
        )
        .await
        .unwrap();
        let changed = fixture_on(
            before.repo.clone(),
            before.speaker.clone(),
            OperationMode::DryRun,
            |_, playbooks| {
                let rule = &mut playbooks.playbooks[1].steps[0].rules[0];
                rule.action = crate::config::PlaybookAction::Police;
                rule.rate_bps = Some(1_000_000);
            },
        );
        let extended = ban(
            &changed,
            event("changed-action", "udp_amplification", Some(&[123])),
        )
        .await
        .unwrap();
        assert_eq!(
            outcomes(&extended),
            [RuleOutcome::Extended, RuleOutcome::Extended]
        );
        assert_eq!(extended.rules[0].action_type, ActionType::Discard);
        assert_eq!(
            get(&changed, extended.mitigation_ids[0]).await.action_type,
            ActionType::Discard
        );
    }

    #[tokio::test]
    async fn flowspec_preflight_ignores_active_blackhole_capacity() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(OperationMode::DryRun, |settings, _| {
            settings.quotas.max_active_per_customer = 1;
            settings.quotas.max_active_per_pop = 1;
            settings.quotas.max_active_global = 1;
        });
        // Seed an existing blackhole as a prior admission would. Health totals
        // still include it, while every FlowSpec budget remains empty.
        let mut host = Mitigation::from_intent(
            crate::domain::MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: Some("cust_example".into()),
                service_id: None,
                pop: f.state.settings.pop.clone(),
                match_criteria: crate::domain::MatchCriteria {
                    dst_prefix: "203.0.113.11/32".into(),
                    ..Default::default()
                },
                action_type: ActionType::Blackhole,
                action_params: Default::default(),
                ttl_seconds: 600,
                reason: "existing blackhole".into(),

                unban_hold_seconds: 0,
            },
            "203.0.113.11".into(),
            AttackVector::Unknown,
        );
        host.activate();
        f.repo.insert_mitigation(&host).await.unwrap();
        assert_eq!(f.repo.count_active_global().await.unwrap(), 1);
        let response = ban(&f, event("flowspec-after-blackhole", "udp_flood", None))
            .await
            .unwrap();
        assert_eq!(outcomes(&response), [RuleOutcome::Created]);
        assert_eq!(f.repo.count_active_global().await.unwrap(), 2);
        assert_eq!(f.repo.count_active_flowspec_global().await.unwrap(), 1);
        // A second distinct FlowSpec still exhausts its own budget.
        let mut second = event("flowspec-full", "udp_flood", None);
        second.victim_ip = "203.0.113.12".into();
        assert!(matches!(
            ban(&f, second).await,
            Err(PrefixdError::GuardrailViolation(
                crate::error::GuardrailError::QuotaExceeded { .. }
            ))
        ));
        assert_eq!(f.speaker.announced_count().await, 0);
    }

    #[tokio::test]
    async fn tight_quota_keeps_dominant_chunk_and_fragments_with_refusal_evidence() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(OperationMode::Enforced, |settings, _| {
            settings.guardrails.max_ports = 2;
            settings.quotas.max_active_per_pop = 2;
        });
        let metric = crate::observability::metrics::EVENT_RULE_QUOTA_REJECTIONS
            .with_label_values(&["pop", "source_ports", "discard"]);
        let before = metric.get();
        let response = ban(
            &f,
            event(
                "priority",
                "udp_amplification",
                Some(&[389, 53, 17, 123, 19]),
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            outcomes(&response),
            [
                RuleOutcome::Created,
                RuleOutcome::Created,
                RuleOutcome::Rejected,
                RuleOutcome::Rejected
            ]
        );
        // Numeric chunking puts the highest-share port last under the old
        // admission order; with a quota of two, the old code loses both this
        // chunk and the fragment rule.
        assert_eq!(
            get(&f, response.mitigation_ids[0])
                .await
                .match_criteria
                .src_ports,
            [389]
        );
        assert_eq!(
            get(&f, response.mitigation_ids[1])
                .await
                .match_criteria
                .fragment,
            Some(FragmentMatch::NonFirst)
        );
        for (id, expected) in response
            .mitigation_ids
            .iter()
            .zip([(Some(0), 2), (Some(1), 0)])
        {
            let selection = get(&f, *id)
                .await
                .policy_record()
                .unwrap()
                .selection
                .clone();
            assert_eq!((selection.rule_index, selection.chunk_index), expected);
        }
        assert_eq!(response.rules[2].scope.src_ports, [53, 123]);
        assert_eq!(response.rules[3].scope.src_ports, [17, 19]);
        for rule in &response.rules[2..] {
            assert_eq!(rule.quota_type.as_deref(), Some("pop"));
            assert_eq!(rule.scope_hash, rule.scope.scope_hash_for(rule.action_type));
        }
        assert_eq!(metric.get(), before + 2.0);
        let audit = f
            .repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let rejected: Vec<_> = audit
            .iter()
            .filter(|entry| entry.action == "reject_rule")
            .collect();
        assert_eq!(rejected.len(), 2);
        // A partial admission still mitigated, and names the first refused rule.
        let stored = f
            .repo
            .list_events(&crate::db::ListParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            stored[0].outcome.outcome,
            crate::domain::EventOutcome::Mitigated
        );
        assert_eq!(
            stored[0].outcome.outcome_mitigation_ids,
            response.mitigation_ids
        );
        assert_eq!(stored[0].outcome.outcome_reason, response.rules[2].reason);
        for rule in &response.rules[2..] {
            assert!(
                rejected
                    .iter()
                    .any(|entry| entry.details["scope_hash"] == rule.scope_hash
                        && entry.details["quota_type"] == "pop"
                        && entry.details["scope"]["src_ports"]
                            == serde_json::json!(rule.scope.src_ports))
            );
        }
        assert_eq!(f.speaker.announced_count().await, 2);

        // Negative control: a fresh controller with enough slots admits every
        // canonical chunk and the fragment rule in the same priority order.
        let open = fixture(OperationMode::Enforced, |settings, _| {
            settings.guardrails.max_ports = 2;
        });
        let complete = ban(
            &open,
            event("open", "udp_amplification", Some(&[389, 53, 17, 123, 19])),
        )
        .await
        .unwrap();
        assert!(
            complete
                .rules
                .iter()
                .all(|rule| rule.outcome == RuleOutcome::Created)
        );
        assert_eq!(
            complete
                .rules
                .iter()
                .map(|rule| &rule.scope_hash)
                .collect::<Vec<_>>(),
            response
                .rules
                .iter()
                .map(|rule| &rule.scope_hash)
                .collect::<Vec<_>>()
        );
        assert_eq!(metric.get(), before + 2.0);
    }

    #[tokio::test]
    async fn partial_admission_reports_each_rule_and_none_admitted_returns_first_error() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        // The quota admits one rule: the second is rejected and reported.
        let f = fixture(OperationMode::Enforced, |settings, _| {
            settings.quotas.max_active_per_pop = 1;
        });
        let partial = ban(&f, event("p1", "udp_amplification", Some(&[123])))
            .await
            .unwrap();
        assert_eq!(partial.status, "accepted");
        assert_eq!(
            outcomes(&partial),
            [RuleOutcome::Created, RuleOutcome::Rejected]
        );
        assert_eq!(partial.mitigation_ids.len(), 1);
        let rejected = &partial.rules[1];
        assert!(rejected.mitigation_id.is_none());
        assert!(rejected.reason.as_deref().unwrap().contains("quota"));
        assert_eq!(rows(&f).await.len(), 1);

        // Every rule refused: the first rule's error, as for one rule.
        let f = fixture(OperationMode::Enforced, |_, _| {});
        f.repo
            .insert_safelist(&format!("{VICTIM}/32"), "test", None)
            .await
            .unwrap();
        let error = ban(&f, event("p2", "udp_amplification", Some(&[123])))
            .await
            .unwrap_err();
        assert!(
            matches!(error, PrefixdError::GuardrailViolation(_)),
            "{error}"
        );
        assert!(rows(&f).await.is_empty());
        assert_eq!(f.speaker.announced_count().await, 0);
    }

    #[tokio::test]
    async fn dry_run_persists_every_rule_and_sends_no_rpc() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(OperationMode::DryRun, |_, _| {});
        let response = ban(&f, event("d1", "udp_amplification", Some(&[123, 389])))
            .await
            .unwrap();
        assert_eq!(
            outcomes(&response),
            [RuleOutcome::Created, RuleOutcome::Created]
        );
        let saved = rows(&f).await;
        assert_eq!(saved.len(), 2);
        assert!(saved.iter().all(Mitigation::is_dry_run_origin));
        assert_eq!(saved[0].match_criteria.src_ports, [123, 389]);
        assert_eq!(f.speaker.announced_count().await, 0);
    }

    #[tokio::test]
    async fn no_usable_source_ports_or_playbook_falls_back_to_udp_flood() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let empty_library = |settings: &mut Settings, _: &mut Playbooks| {
            settings.amplification.reflector_ports = Some(Vec::new());
        };
        let no_playbook = |_: &mut Settings, playbooks: &mut Playbooks| {
            playbooks
                .playbooks
                .retain(|p| p.name != "udp_amplification");
        };
        let keep = |_: &mut Settings, _: &mut Playbooks| {};
        type Tweak = Box<dyn FnOnce(&mut Settings, &mut Playbooks)>;
        let cases: [(&str, Option<&[u16]>, Tweak, &str); 4] = [
            (
                "foreign",
                Some(&[4444, 27015]),
                Box::new(keep),
                "no reflector source ports",
            ),
            ("absent", None, Box::new(keep), "no reflector source ports"),
            (
                "disabled",
                Some(&[123]),
                Box::new(empty_library),
                "no reflector source ports",
            ),
            (
                "unconfigured",
                Some(&[123]),
                Box::new(no_playbook),
                "no matching udp_amplification playbook",
            ),
        ];
        for (name, ports, tweak, why) in cases {
            let f = fixture(OperationMode::Enforced, tweak);
            let response = ban(&f, event(name, "udp_amplification", ports))
                .await
                .unwrap();
            assert_eq!(outcomes(&response), [RuleOutcome::Created], "{name}");
            let saved = rows(&f).await;
            assert_eq!(saved.len(), 1, "{name}");
            // The portless fallback polices UDP without inventing service ports.
            let rule = &saved[0];
            assert_eq!(rule.vector, AttackVector::UdpFlood, "{name}");
            let selection = &rule.policy_record().unwrap().selection;
            assert_eq!(selection.playbook, "udp_flood_police");
            assert_eq!(selection.original_vector, AttackVector::UdpAmplification);
            assert_eq!(selection.effective_vector, AttackVector::UdpFlood);
            assert_eq!(selection.fallback_reason.unwrap().to_string(), why);
            assert_eq!(rule.action_type, ActionType::Police);
            assert_eq!(rule.action_params.rate_bps, Some(5_000_000));
            assert_eq!(rule.match_criteria.protocol, Some(17));
            assert!(rule.match_criteria.dst_ports.is_empty());
            assert!(rule.match_criteria.src_ports.is_empty());
            assert!(rule.match_criteria.fragment.is_none());
            assert!(
                rule.reason
                    .contains(&format!("udp_amplification fallback: {why}")),
                "{name}: {}",
                rule.reason
            );
        }
        // Control: a library port is matched, not fallen back from.
        let f = fixture(OperationMode::Enforced, |settings, _| {
            settings.amplification.reflector_ports = Some(vec![ReflectorPort {
                port: 123,
                name: "ntp".into(),
            }]);
        });
        ban(&f, event("library", "udp_amplification", Some(&[123])))
            .await
            .unwrap();
        assert!(
            rows(&f)
                .await
                .iter()
                .all(|m| m.vector == AttackVector::UdpAmplification)
        );
    }

    #[tokio::test]
    async fn detector_unban_withdraws_every_rule_the_ban_created() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(OperationMode::Enforced, |_, _| {});
        let banned = ban(&f, event("u1", "udp_amplification", Some(&[123])))
            .await
            .unwrap();
        let mut unban = event("u1", "udp_amplification", None);
        unban.action = "unban".into();
        let grant = crate::api::auth::SourceGrant::for_test(&unban.source);
        let (_, crate::api::error::Json(response)) = handle_unban(f.state.clone(), &grant, unban)
            .await
            .map_err(|AppError(error)| error)
            .unwrap();
        assert_eq!(response.status, "withdrawn");
        assert_eq!(response.mitigation_ids, banned.mitigation_ids);
        for id in banned.mitigation_ids {
            assert_eq!(get(&f, id).await.status, MitigationStatus::Withdrawn);
        }
    }

    #[tokio::test]
    async fn oversized_top_src_ports_is_refused_before_any_state() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(OperationMode::Enforced, |_, _| {});
        let too_many: Vec<u16> = (1..=65).collect();
        let error = ban(&f, event("big", "udp_amplification", Some(&too_many)))
            .await
            .unwrap_err();
        assert!(matches!(error, PrefixdError::InvalidRequest(_)), "{error}");
        assert_eq!(error.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert!(
            f.repo
                .find_ban_event_by_external_id("amp-test", "big")
                .await
                .unwrap()
                .is_none()
        );
        // Control: 64 entries are accepted.
        ban(&f, event("max", "udp_amplification", Some(&too_many[..64])))
            .await
            .unwrap();
    }

    fn correlated(min_sources: u32) -> impl FnOnce(&mut Settings, &mut Playbooks) {
        move |settings, _| {
            settings.correlation.enabled = true;
            settings.correlation.min_sources = min_sources;
            settings.correlation.confidence_threshold = 0.5;
        }
    }

    fn recorded_gate(m: &Mitigation) -> (u32, f32, Option<String>) {
        match &m.policy_record().unwrap().correlation {
            AdmissionCorrelation::Recorded {
                min_sources,
                confidence_threshold,
                gate_playbook,
                ..
            } => (*min_sources, *confidence_threshold, gate_playbook.clone()),
            AdmissionCorrelation::Disabled => panic!("correlation was enabled"),
        }
    }

    /// The record names the gate that admitted the event: the playbook that
    /// chose the action, after any fallback, or null when the global thresholds
    /// applied.
    #[tokio::test]
    async fn recorded_gate_is_the_selected_playbook() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        use crate::correlation::PlaybookCorrelationOverride;
        let lenient = PlaybookCorrelationOverride {
            min_sources: Some(1),
            confidence_threshold: Some(0.6),
            ..Default::default()
        };
        let strict = PlaybookCorrelationOverride {
            min_sources: Some(3),
            ..Default::default()
        };
        type Tweak = Box<dyn FnOnce(&mut Playbooks)>;
        type Gate = (u32, f32, Option<&'static str>);
        let only = |o: PlaybookCorrelationOverride| -> Tweak {
            Box::new(move |books: &mut Playbooks| books.playbooks[0].correlation = Some(o))
        };
        let cases: [(&str, Tweak, Gate); 7] = [
            (
                "empty-override",
                only(PlaybookCorrelationOverride::default()),
                (1, 0.5, None),
            ),
            (
                "decay-only-override",
                only(PlaybookCorrelationOverride {
                    confidence_decay_half_life_seconds: Some(60),
                    ..Default::default()
                }),
                (1, 0.5, None),
            ),
            (
                "min-sources-only",
                only(PlaybookCorrelationOverride {
                    min_sources: Some(1),
                    ..Default::default()
                }),
                (1, 0.5, Some("udp_flood_police")),
            ),
            (
                "threshold-only",
                only(PlaybookCorrelationOverride {
                    confidence_threshold: Some(0.6),
                    ..Default::default()
                }),
                (1, 0.6, Some("udp_flood_police")),
            ),
            (
                "no-reflector-ports",
                Box::new({
                    let (lenient, strict) = (lenient.clone(), strict.clone());
                    move |books: &mut Playbooks| {
                        books.playbooks[0].correlation = Some(lenient);
                        books.playbooks[1].correlation = Some(strict);
                    }
                }),
                (1, 0.6, Some("udp_flood_police")),
            ),
            (
                "no-amplification-playbook",
                Box::new({
                    let lenient = lenient.clone();
                    move |books: &mut Playbooks| {
                        books.playbooks[0].correlation = Some(lenient);
                        books.playbooks.retain(|p| p.name != "udp_amplification");
                    }
                }),
                (1, 0.6, Some("udp_flood_police")),
            ),
            (
                "udp-flood-without-override",
                Box::new(move |books: &mut Playbooks| {
                    books.playbooks[1].correlation = Some(strict);
                }),
                (1, 0.5, None),
            ),
        ];
        for (name, tweak, (min, threshold, gate)) in cases {
            let f = fixture(OperationMode::Enforced, |settings, books| {
                correlated(1)(settings, books);
                assert_eq!(books.playbooks[0].name, "udp_flood_police");
                assert_eq!(books.playbooks[1].name, "udp_amplification");
                tweak(books);
            });
            let response = ban(&f, event(name, "udp_amplification", None))
                .await
                .unwrap();
            assert_eq!(outcomes(&response), [RuleOutcome::Created], "{name}");
            let saved = rows(&f).await;
            assert_eq!(
                saved[0].policy_record().unwrap().selection.playbook,
                "udp_flood_police"
            );
            assert_eq!(
                recorded_gate(&saved[0]),
                (min, threshold, gate.map(String::from)),
                "{name}"
            );
        }
    }

    /// A fallback passing a lenient UDP flood gate must not let a later
    /// amplification event from the same single source past the stricter
    /// amplification gate through the group's sticky pass.
    #[tokio::test]
    async fn one_source_never_passes_the_amplification_gate_through_a_fallback() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        use crate::correlation::PlaybookCorrelationOverride;
        let f = fixture(OperationMode::Enforced, |settings, books| {
            correlated(3)(settings, books);
            books.playbooks[0].correlation = Some(PlaybookCorrelationOverride {
                min_sources: Some(1),
                ..Default::default()
            });
            books.playbooks[1].correlation = Some(PlaybookCorrelationOverride {
                min_sources: Some(3),
                ..Default::default()
            });
        });
        let mut responses = Vec::new();
        for (id, src_ports) in [
            ("fallback-1", None),
            ("fallback-2", None),
            ("amplification", Some(&[53][..])),
        ] {
            responses.push(
                ban(&f, event(id, "udp_amplification", src_ports))
                    .await
                    .unwrap(),
            );
        }
        let saved = rows(&f).await;
        assert!(
            !saved.iter().any(|m| m.action_type == ActionType::Discard),
            "one source admitted the three-source amplification gate: {saved:?}"
        );
        // Each fallback passes the UDP flood gate it is policed under. The
        // second left its pass on the group the amplification event joins.
        assert_eq!(saved.len(), 1, "{saved:?}");
        assert_eq!(saved[0].action_type, ActionType::Police);
        let statuses: Vec<_> = responses.iter().map(|r| r.status.as_str()).collect();
        assert_eq!(statuses, ["accepted", "extended", "awaiting_corroboration"]);
        let group = open_group(&f, "udp_amplification").await;
        assert!(group.corroboration_met);
        assert_eq!(group.playbook_name.as_deref(), Some("udp_flood_police"));
    }

    async fn open_group(f: &Fixture, vector: &str) -> crate::correlation::SignalGroup {
        f.repo
            .find_open_group(VICTIM, vector)
            .await
            .unwrap()
            .unwrap()
    }

    const SIZED: &str = "
playbooks:
  - name: large
    match: {vector: udp_flood, min_bps: 1000}
    correlation: {min_sources: LARGE}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 120}]
  - name: small
    match: {vector: udp_flood, min_bps: 1}
    correlation: {min_sources: SMALL}
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]
";

    fn sized(large: u32, small: u32) -> Fixture {
        fixture(OperationMode::Enforced, |settings, books| {
            correlated(9)(settings, books);
            *books = Playbooks::from_yaml(
                &SIZED
                    .replace("LARGE", &large.to_string())
                    .replace("SMALL", &small.to_string()),
            )
            .unwrap();
        })
    }

    fn sized_event(id: &str, source: &str, bps: Option<i64>) -> AttackEventInput {
        let mut input = event(id, "udp_flood", None);
        input.source = source.into();
        input.bps = bps;
        input
    }

    mod pass;

    #[tokio::test]
    async fn stricter_gate_after_refusal_requires_new_evidence() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = sized(2, 1);
        let prefix = format!("{VICTIM}/32");
        f.repo.insert_safelist(&prefix, "test", None).await.unwrap();
        ban(&f, sized_event("first", "a", Some(5)))
            .await
            .unwrap_err();
        assert!(open_group(&f, "udp_flood").await.corroboration_met);
        f.repo.remove_safelist(&prefix).await.unwrap();
        f.state.playbooks.write().await.value.playbooks[1]
            .correlation
            .as_mut()
            .unwrap()
            .min_sources = Some(2);
        let next = ban(&f, sized_event("second", "a", Some(5))).await.unwrap();
        assert_eq!(next.status, "awaiting_corroboration");
        assert!(rows(&f).await.is_empty());
        let other = ban(&f, sized_event("third", "b", Some(5))).await.unwrap();
        assert_eq!(other.status, "accepted");
    }

    /// A pass belongs to the playbook that earned it, in both directions: a
    /// group passed under `small` does not admit `large`, and `small` passing
    /// on a group named after `large` leaves that group without a pass.
    #[tokio::test]
    async fn a_group_pass_never_admits_another_playbook() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        // The safelist refuses the admission, so the group stays open.
        let f = sized(2, 1);
        f.repo
            .insert_safelist(&format!("{VICTIM}/32"), "test", None)
            .await
            .unwrap();
        ban(&f, sized_event("s1", "a", Some(5))).await.unwrap_err();
        let group = open_group(&f, "udp_flood").await;
        assert!(group.corroboration_met);
        assert_eq!(group.playbook_name.as_deref(), Some("small"));
        let refused = ban(&f, sized_event("l1", "a", Some(5000))).await.unwrap();
        assert_eq!(refused.status, "awaiting_corroboration");
        // Raising the threshold invalidates even `small`'s own pass.
        let threshold = async |value| {
            f.state
                .correlation_config
                .write()
                .await
                .confidence_threshold = value;
        };
        threshold(0.95).await;
        let next = ban(&f, sized_event("s2", "a", Some(5))).await.unwrap();
        assert_eq!(next.status, "awaiting_corroboration");
        // Control: a second source passes `large` on its own thresholds.
        threshold(0.5).await;
        ban(&f, sized_event("l2", "b", Some(5000)))
            .await
            .unwrap_err();

        let f = sized(2, 1);
        f.repo
            .insert_safelist(&format!("{VICTIM}/32"), "test", None)
            .await
            .unwrap();
        for (id, bps, waits) in [("l1", 5000, true), ("s1", 5, false), ("l2", 5000, true)] {
            let result = ban(&f, sized_event(id, "a", Some(bps))).await;
            match result {
                Ok(response) => {
                    assert!(waits, "{id}");
                    assert_eq!(response.status, "awaiting_corroboration", "{id}");
                }
                Err(error) => assert!(!waits, "{id}: {error}"),
            }
            let group = open_group(&f, "udp_flood").await;
            assert_eq!(group.playbook_name.as_deref(), Some("large"));
            assert!(!group.corroboration_met, "{id}");
        }
    }

    /// An event that no playbook selects can pass the global gate. The pass
    /// stays with the unnamed group and never reaches a playbook.
    #[tokio::test]
    async fn a_pass_without_a_playbook_never_admits_one() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = sized(2, 2);
        f.state.correlation_config.write().await.min_sources = 1;
        let response = ban(&f, sized_event("none", "a", None)).await.unwrap();
        assert_eq!(response.status, "accepted_no_playbook");
        assert!(open_group(&f, "udp_flood").await.corroboration_met);
        let response = ban(&f, sized_event("s1", "a", Some(5))).await.unwrap();
        assert_eq!(response.status, "awaiting_corroboration");
        assert_eq!(open_group(&f, "udp_flood").await.playbook_name, None);
        // Control: a second source passes the playbook's own gate.
        let response = ban(&f, sized_event("s2", "b", Some(5))).await.unwrap();
        assert_eq!(response.status, "accepted");
        let saved = rows(&f).await;
        assert_eq!(recorded_gate(&saved[0]), (2, 0.5, Some("small".into())));
    }

    /// The same rule identity extends its owner whichever playbook selects it,
    /// and the outcome names both; another identity becomes a sibling. The
    /// owner's recorded decision does not change.
    #[tokio::test]
    async fn another_playbook_extends_the_owner_or_adds_a_sibling() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(OperationMode::Enforced, |_, books| {
            *books =
                Playbooks::from_yaml(&SIZED.replace("LARGE", "1").replace("SMALL", "1")).unwrap();
        });
        let created = ban(&f, sized_event("s1", "a", Some(5))).await.unwrap();
        let owner = created.mitigation_ids[0];
        let extended = ban(&f, sized_event("l1", "a", Some(5000))).await.unwrap();
        assert_eq!(extended.status, "extended");
        assert_eq!(extended.mitigation_ids, [owner]);
        let why = "extended an owner admitted by playbook small; this event selected large";
        assert_eq!(extended.rules[0].reason.as_deref(), Some(why));
        let stored = f
            .repo
            .find_ban_event_by_external_id("a", "l1")
            .await
            .unwrap()
            .unwrap();
        let reason = stored.outcome.outcome_reason.unwrap();
        assert!(reason.contains(why), "{reason}");
        let row = get(&f, owner).await;
        assert_eq!(row.action_params.rate_bps, Some(2_000_000));
        let selection = &row.policy_record().unwrap().selection;
        assert_eq!(selection.playbook, "small");
        let floor = selection.matched.as_ref().unwrap().bps.unwrap();
        assert_eq!((floor.minimum, floor.actual), (1, 5));

        let mut ported = sized_event("l2", "a", Some(5000));
        ported.top_dst_ports = Some(vec![53]);
        let sibling = ban(&f, ported).await.unwrap();
        assert_eq!(outcomes(&sibling), [RuleOutcome::Created]);
        assert_ne!(sibling.mitigation_ids[0], owner);
        let row = get(&f, sibling.mitigation_ids[0]).await;
        assert_eq!(row.policy_record().unwrap().selection.playbook, "large");
    }

    /// An unban withdraws what the ban created even when no playbook would
    /// match the ban any more.
    #[tokio::test]
    async fn an_unban_ignores_the_current_playbooks() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(OperationMode::Enforced, |_, books| {
            *books =
                Playbooks::from_yaml(&SIZED.replace("LARGE", "1").replace("SMALL", "1")).unwrap();
        });
        let banned = ban(&f, sized_event("u1", "a", Some(5000))).await.unwrap();
        f.state.playbooks.write().await.value = Playbooks::from_yaml(
            "playbooks:\n  - name: elsewhere\n    match: {vector: udp_flood, source: other, min_bps: 9}\n    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 60}]\n",
        )
        .unwrap();
        // The unban also carries no size.
        let mut unban = sized_event("u2", "a", None);
        unban.action = "unban".into();
        let grant = crate::api::auth::SourceGrant::for_test("a");
        let (_, crate::api::error::Json(response)) = handle_unban(f.state.clone(), &grant, unban)
            .await
            .map_err(|AppError(error)| error)
            .unwrap();
        assert_eq!(response.status, "withdrawn");
        assert_eq!(response.mitigation_ids, banned.mitigation_ids);
    }

    /// A large signal group stores a bounded record: one explanation entry
    /// per source, at most `MAX_RECORDED_SOURCES` named.
    #[tokio::test]
    async fn recorded_correlation_is_bounded_for_a_large_group() {
        // Enforced admissions move process-global announcement series.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        const SOURCES: usize = 20;
        let f = fixture(OperationMode::Enforced, correlated(SOURCES as u32));
        let send = |id: String, source: String| {
            let mut input = event(&id, "udp_flood", None);
            input.source = source;
            ban(&f, input)
        };
        for repeat in 0..5 {
            send(format!("chatty-{repeat}"), "chatty".into())
                .await
                .unwrap();
        }
        let long = "s".repeat(1000);
        for source in 1..SOURCES {
            send(format!("long-{source}"), format!("{source:02}-{long}"))
                .await
                .unwrap();
        }
        let saved = rows(&f).await;
        assert_eq!(saved.len(), 1);
        let AdmissionCorrelation::Recorded {
            source_count,
            contributing_sources,
            explanation,
            ..
        } = &saved[0].policy_record().unwrap().correlation
        else {
            panic!("correlation was enabled");
        };
        assert_eq!(*source_count, SOURCES as i32);
        assert_eq!(
            contributing_sources.len(),
            crate::domain::MAX_RECORDED_SOURCES
        );
        assert_eq!(contributing_sources[0], "chatty");
        assert_eq!(explanation.matches("chatty(").count(), 1, "{explanation}");
        assert!(explanation.ends_with(", +12 more"), "{explanation}");
        let size = serde_json::to_string(saved[0].policy_decision.as_ref().unwrap())
            .unwrap()
            .len();
        assert!(size < 20_000, "{size} bytes");
    }
}

#[cfg(test)]
mod detector_scope_tests {
    use super::*;

    #[test]
    fn detector_scope_selectors_are_refused_before_ingestion() {
        let base = serde_json::json!({"timestamp":"2026-11-08T00:00:00Z", "source":"fixture",
            "victim_ip":"203.0.113.1", "vector":"udp_flood", "legacy_metadata":true});
        assert!(serde_json::from_value::<DetectorEventRequest>(base.clone()).is_ok());
        for field in [
            "scope",
            "vpn_scope",
            "vrf",
            "rd",
            "route_targets",
            "afi_safi",
            "default_scope",
        ] {
            let mut selected = base.clone();
            selected[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<DetectorEventRequest>(selected).is_err(),
                "{field}"
            );
        }
    }
}

#[cfg(test)]
mod global_manual_scope_tests {
    use super::*;

    #[test]
    fn global_manual_requests_refuse_scope_and_internal_selector_fields() {
        let base = serde_json::json!({"reason":"scope control", "victim_ip":"203.0.113.1",
            "protocol":"udp", "action":"discard", "ttl_seconds":30});
        assert!(serde_json::from_value::<CreateMitigationRequest>(base.clone()).is_ok());
        for field in [
            "scope",
            "vpn_scope",
            "source_only",
            "source_only_confirmed",
            "vrf",
            "rd",
            "route_targets",
            "afi_safi",
            "default_scope",
        ] {
            let mut scoped = base.clone();
            scoped[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<CreateMitigationRequest>(scoped).is_err(),
                "{field}"
            );
        }
        let mut legacy_extra = base;
        legacy_extra["mitigation_id"] = serde_json::json!("legacy-echo");
        legacy_extra["status"] = serde_json::json!("active");
        assert!(
            serde_json::from_value::<CreateMitigationRequest>(legacy_extra).is_ok(),
            "unrelated legacy fields stay ignored"
        );
    }
}

/// Time the actual lifecycle guard, not just the RPC it protects.
#[cfg(test)]
pub(crate) mod wedged_speaker_tests {
    use super::*;
    use crate::bgp::{FlowSpecAnnouncer, GUARDED_RPC_DEADLINE, MuteFlowSpec};
    use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings};
    use crate::db::{MockRepository, RepositoryTrait};
    use crate::domain::{
        ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
    };
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::Duration;

    fn settings(mode: OperationMode) -> Settings {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.mode = mode;
        settings
    }

    fn intent(pop: &str, prefix: &str) -> Mitigation {
        Mitigation::from_intent(
            MitigationIntent {
                event_id: Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: pop.into(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 300,
                reason: "mute speaker".into(),

                unban_hold_seconds: 0,
            },
            prefix.split('/').next().unwrap().into(),
            AttackVector::UdpFlood,
        )
    }

    /// Admission and manual creation both persist intent and announce under the
    /// lifecycle mutex. N queued bans against a mute speaker cost N bounded
    /// attempts, so a wedged speaker cannot freeze ingest for minutes.
    #[tokio::test(start_paused = true)]
    async fn queued_bans_cost_one_bounded_attempt_each() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(MuteFlowSpec::default());
        let state = AppState::new(
            settings(OperationMode::Enforced),
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap();
        // The admission, manual-create, withdraw and unban handlers hold this.
        let lifecycle = state.mitigation_lock.lock().await;
        let started = tokio::time::Instant::now();
        for suffix in 1..=3 {
            let mut mitigation = intent(&state.settings.pop, &format!("192.0.2.{suffix}/32"));
            let outcome = persist_new_mitigation(
                &state,
                state.repo.as_ref(),
                &mut mitigation,
                &CreationActor::detector("amp-test"),
                &state.fence.begin_turn().unwrap(),
                None,
                Some(&mut super::EventAdds::default()),
            )
            .await
            .unwrap();
            // A timed-out add is unconfirmed intent, never a successful install.
            assert!(matches!(outcome, Some(AnnouncementOutcome::Unconfirmed)));
            assert!(
                repo.get_mitigation(mitigation.mitigation_id)
                    .await
                    .unwrap()
                    .is_some(),
                "intent is retained for reconciliation to repair"
            );
        }
        let elapsed = started.elapsed();
        drop(lifecycle);
        assert_eq!(speaker.adds.load(SeqCst), 3, "one attempt per queued ban");
        assert!(
            elapsed >= 3 * GUARDED_RPC_DEADLINE,
            "each ban spends the interactive deadline: {elapsed:?}"
        );
        assert!(
            elapsed <= 3 * GUARDED_RPC_DEADLINE + Duration::from_millis(10),
            "{elapsed:?}"
        );
    }

    /// Both adapters exercise the same expiry queue. The second due row is a
    /// simulation so its operator withdrawal completes without another RPC.
    pub(crate) async fn queued_withdrawal(
        speaker: Arc<dyn FlowSpecAnnouncer>,
        entered: &tokio::sync::Notify,
        after_queue: impl Future<Output = ()>,
    ) {
        let mut config: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        config.mode = OperationMode::Enforced;
        if speaker.backend() == "gobgp" {
            config.bgp.mode = BgpMode::Gobgp;
            config.bgp.gobgp_grpc = "127.0.0.1:50051".into();
            config.bgp.rustbgpd = None;
        }
        let repo = Arc::new(MockRepository::new());
        let target = crate::domain::SpeakerTarget::from_config(&config.bgp).unwrap();
        let binding = repo
            .register_speaker_target(&config.pop, &target, false)
            .await
            .unwrap();
        let fence = crate::fence::fixture::fence();
        let speaker = Arc::new(crate::fence::FencedAnnouncer::new(speaker, fence.clone()));
        let state = AppState::new(
            config,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap()
        .with_fence(fence.clone())
        .unwrap()
        .with_speaker_binding(binding)
        .unwrap();
        let mut first = intent(&state.settings.pop, "192.0.2.1/32");
        let mut next = intent(&state.settings.pop, "192.0.2.2/32");
        for row in [&mut first, &mut next] {
            row.activate();
            row.expires_at = Timestamp::now() - jiff::SignedDuration::from_secs(1);
        }
        first.origin_mode = Some(OperationMode::Enforced);
        next.origin_mode = Some(OperationMode::DryRun);
        repo.insert_mitigation(&first).await.unwrap();
        repo.insert_mitigation(&next).await.unwrap();
        let pass = crate::scheduler::ReconciliationLoop::new(
            repo.clone(),
            speaker,
            30,
            false,
            fence.clone(),
        )
        .with_app_state(state.clone());
        let start = tokio::time::Instant::now();
        let operator = async {
            tokio::time::timeout(Duration::from_secs(5), entered.notified())
                .await
                .expect("first expiry reached the speaker");
            let turn = fence.begin_turn().unwrap();
            let reads = repo.lifecycle_read_counts().0;
            let sessions = SessionRead::new(&state.settings.blackhole);
            let mut call = std::pin::pin!(withdraw_one(
                &state,
                next.mitigation_id,
                "admin",
                "resolved",
                &turn,
                &sessions
            ));
            assert!(futures_util::poll!(&mut call).is_pending());
            assert_eq!(repo.lifecycle_read_counts().0, reads);
            after_queue.await;
            let (done, pending) = call.await.unwrap();
            assert!(repo.lifecycle_read_counts().0 > reads);
            assert!(
                start.elapsed() <= Duration::from_millis(30_001),
                "{:?}",
                start.elapsed()
            );
            assert!(pending.is_none());
            assert_eq!(done.status, crate::domain::MitigationStatus::Withdrawn);
        };
        // Poll expiry first on every wake. FIFO must still let the queued
        // operator win the second key, rather than expiring it.
        let (result, ()) = tokio::join!(biased; pass.expire_mitigations(), operator);
        assert!(result.is_err());
        let pending = repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].mitigation_id, first.mitigation_id);
    }
}

#[cfg(test)]
mod unban_hold_tests {
    //! ADR 036 end to end through ingest, persistence, expiry and audit.
    use super::*;

    mod turns;

    use crate::bgp::FaultyBlackholes;
    use crate::bgp::FlowSpecWriter;
    use crate::clock::ManualClock;
    use crate::config::{BgpMode, Inventory, OperationMode, Playbooks, Settings};
    use crate::db::{ListParams, MitigationListParams, MockRepository, RepositoryTrait};
    use crate::domain::LeaseKeeper;
    use std::sync::atomic::Ordering::SeqCst;

    const SOURCE: &str = "hold-test";
    const VICTIM: &str = "203.0.113.10";

    struct Fixture {
        state: Arc<AppState>,
        repo: Arc<MockRepository>,
        speaker: Arc<FaultyBlackholes>,
        clock: Arc<ManualClock>,
        start: jiff::Timestamp,
    }

    fn fixture(hold: u32, ttl: u32) -> Fixture {
        fixture_with(hold, ttl, |_| {})
    }

    fn fixture_with(hold: u32, ttl: u32, adjust: impl FnOnce(&mut Settings)) -> Fixture {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.mode = OperationMode::Enforced;
        settings.correlation.enabled = false;
        settings.timers.unban_hold_seconds = hold;
        // Its own POP label: other tests compare exact creation counts.
        settings.pop = "unban-hold".into();
        adjust(&mut settings);
        let playbooks: Playbooks = crate::config::parse_yaml(&format!(
            "playbooks:\n  - name: drop\n    match: {{vector: udp_flood}}\n    steps:\n      - {{action: discard, ttl_seconds: {ttl}}}\n"
        ))
        .unwrap();
        let parsed: Inventory =
            crate::config::parse_yaml(include_str!("../../configs/inventory.yaml")).unwrap();
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let start = Timestamp::now();
        let clock = Arc::new(ManualClock::new(start));
        let state = AppState::new(
            settings,
            Inventory::new(parsed.customers),
            playbooks,
            repo.clone(),
            speaker.clone(),
            ".".into(),
        )
        .unwrap()
        .with_clock(clock.clone())
        .unwrap();
        Fixture {
            state,
            repo,
            speaker,
            clock,
            start,
        }
    }

    fn ban_input(id: &str) -> AttackEventInput {
        serde_json::from_value(serde_json::json!({
            "event_id": id,
            "timestamp": "2026-12-14T12:00:00Z",
            "source": SOURCE,
            "victim_ip": VICTIM,
            "vector": "udp_flood",
            "top_dst_ports": [53],
        }))
        .unwrap()
    }

    fn unban_input(id: &str) -> AttackEventInput {
        let mut input = ban_input(id);
        input.action = "unban".into();
        input
    }

    async fn ban(f: &Fixture, id: &str) -> EventResponse {
        let input = ban_input(id);
        let grant = crate::api::auth::SourceGrant::for_test(&input.source);
        handle_ban(f.state.clone(), &grant, input)
            .await
            .unwrap_or_else(|AppError(error)| panic!("{error}"))
            .1
            .0
    }

    async fn unban(f: &Fixture, id: &str) -> EventResponse {
        let input = unban_input(id);
        let grant = crate::api::auth::SourceGrant::for_test(&input.source);
        handle_unban(f.state.clone(), &grant, input)
            .await
            .unwrap_or_else(|AppError(error)| panic!("{error}"))
            .1
            .0
    }

    async fn only_row(f: &Fixture) -> Mitigation {
        let mut rows = f
            .repo
            .list_mitigations(
                None,
                None,
                None,
                None,
                &MitigationListParams {
                    limit: 10,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        rows.sort_by_key(|m| m.created_at);
        rows.first().cloned().expect("a mitigation")
    }

    async fn audit(f: &Fixture) -> Vec<crate::observability::AuditEntry> {
        f.repo
            .list_audit(&ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
    }

    fn reconciler(f: &Fixture) -> crate::scheduler::ReconciliationLoop {
        crate::scheduler::ReconciliationLoop::new(
            f.repo.clone(),
            f.speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_alerting(f.state.alerting.clone())
        .with_app_state(f.state.clone())
    }

    #[tokio::test]
    async fn standby_cannot_shorten_a_held_rule() {
        let f = fixture(60, 300);
        ban(&f, "b1").await;
        let before = only_row(&f).await;
        let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
        let guard = f.state.mitigation_lock.lock().await;
        let request = handle_unban(f.state.clone(), &grant, unban_input("u1"));
        tokio::pin!(request);
        tokio::select! {
            biased;
            _ = &mut request => panic!("unban bypassed lifecycle lock"),
            _ = std::future::ready(()) => {}
        }
        f.state.fence.set(false);
        drop(guard);
        assert!(matches!(
            request.await,
            Err(AppError(PrefixdError::FenceLost))
        ));
        let after = only_row(&f).await;
        assert_eq!(after.expires_at, before.expires_at);
        assert!(after.deferred_by.is_none());
    }

    #[tokio::test]
    async fn ban_unban_ban_defers_clears_and_keeps_one_speaker_add() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        // The hold is shorter than the TTL, so the deferral lowers the deadline.
        let f = fixture_with(300, 600, |settings| settings.pop = "hold-flap".into());
        let metric = crate::observability::metrics::UNBANS_DEFERRED.with_label_values(&[f
            .state
            .settings
            .pop
            .as_str()]);
        assert_eq!(ban(&f, "b1").await.status, "accepted");
        let before = only_row(&f).await;
        let mut updates = f.state.ws_broadcast.subscribe();
        let deferred = unban(&f, "u1").await;
        assert_eq!(deferred.status, "unban_deferred");
        let row = only_row(&f).await;
        let hold = row
            .unban_hold_requested_until
            .expect("hold recorded at ban");
        let deferred_by = row.deferred_by.clone().expect("deferral recorded");
        let crate::ws::WsMessage::MitigationUpdated { mitigation } = updates.try_recv().unwrap()
        else {
            panic!("expected a committed deferral update");
        };
        assert_eq!(mitigation.expires_at, crate::time::rfc3339(row.expires_at));
        assert_eq!(
            mitigation.deferred_by.unwrap().operation_id,
            deferred_by.operation_id
        );
        assert_eq!(metric.get(), 1.0);
        assert_eq!(row.expires_at, hold);
        assert_eq!(
            before.expires_at,
            hold + jiff::SignedDuration::from_secs(300)
        );
        assert_eq!(
            deferred.mitigation_ids.first().copied(),
            Some(row.mitigation_id)
        );
        assert_eq!(f.speaker.inner.announced_count().await, 1);
        assert!(
            audit(&f)
                .await
                .iter()
                .any(|entry| entry.action == "unban_deferred"
                    && entry.details["operation_id"] == deferred_by.operation_id.to_string())
        );

        f.clock.advance(jiff::SignedDuration::from_secs(30));
        assert_eq!(ban(&f, "b2").await.status, "extended");
        let row = only_row(&f).await;
        assert!(row.deferred_by.is_none());
        assert_eq!(
            row.expires_at,
            f.start + jiff::SignedDuration::from_secs(630),
            "the re-ban restored the TTL"
        );
        // The old deferred deadline passes without a withdrawal.
        f.clock.set(hold);
        reconciler(&f).reconcile().await.unwrap();
        assert!(only_row(&f).await.is_active());
        assert_eq!(f.speaker.flowspec_adds.load(SeqCst), 1, "one add in all");
        assert!(f.speaker.flowspec_delete_owners.lock().unwrap().is_empty());
        assert!(audit(&f).await.iter().any(|entry| {
            entry.action == "unban_deferral_cleared"
                && entry.details["operation_id"] == deferred_by.operation_id.to_string()
                && entry.details["cleared_by"] == "ban"
        }));
    }

    #[tokio::test]
    async fn expiry_at_the_hold_withdraws_with_detector_attribution() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture_with(300, 600, |settings| settings.pop = "hold-expiry".into());
        let metrics = || {
            use crate::observability::metrics::{MITIGATIONS_EXPIRED, MITIGATIONS_WITHDRAWN};
            let pop = f.state.settings.pop.as_str();
            (
                MITIGATIONS_WITHDRAWN
                    .with_label_values(&["discard", pop, "detector_unban"])
                    .get(),
                MITIGATIONS_EXPIRED
                    .with_label_values(&["discard", pop])
                    .get(),
            )
        };
        assert_eq!(ban(&f, "b1").await.status, "accepted");
        f.clock.advance(jiff::SignedDuration::from_secs(10));
        assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
        let row = only_row(&f).await;
        let hold = row.unban_hold_requested_until.unwrap();
        assert_eq!(metrics(), (0.0, 0.0), "a deferral withdraws nothing");
        let operation_id = row.deferred_by.clone().unwrap().operation_id;

        f.clock.set(hold - jiff::SignedDuration::from_secs(1));
        reconciler(&f).reconcile().await.unwrap();
        assert!(only_row(&f).await.is_active());
        assert_eq!(f.speaker.inner.announced_count().await, 1);

        f.clock.set(hold);
        reconciler(&f).reconcile().await.unwrap();
        let row = only_row(&f).await;
        assert_eq!(row.status, crate::domain::MitigationStatus::Withdrawn);
        assert_eq!(metrics(), (1.0, 0.0), "an unban, not a TTL expiry");
        assert_eq!(f.speaker.inner.announced_count().await, 0);
        let completion = audit(&f)
            .await
            .into_iter()
            .find(|entry| entry.action == "withdraw")
            .expect("completion audit");
        assert_eq!(
            completion.actor_type,
            crate::observability::ActorType::Detector
        );
        assert_eq!(completion.details["operation_id"], operation_id.to_string());
        assert!(completion.details["deferred_at"].is_string());
        let alert = f.state.alerting.read().await.lock_notified().pop().unwrap();
        assert_eq!(
            alert.event_type,
            crate::alerting::AlertEventType::MitigationWithdrawn
        );
        assert_eq!(alert.actor_type.as_deref(), Some("detector"));
        assert_eq!(
            alert.actor_id.as_deref(),
            completion.details["source"].as_str()
        );
    }

    #[tokio::test]
    async fn hold_zero_keeps_the_immediate_path() {
        let f = fixture(0, 300);
        assert_eq!(ban(&f, "b1").await.status, "accepted");
        assert_eq!(unban(&f, "u1").await.status, "withdrawn");
        assert!(only_row(&f).await.deferred_by.is_none());
        assert_eq!(f.speaker.inner.announced_count().await, 0);
        let entry = audit(&f)
            .await
            .into_iter()
            .find(|entry| entry.action == "withdraw")
            .unwrap();
        let alert = f.state.alerting.read().await.lock_notified().pop().unwrap();
        assert_eq!(
            alert.event_type,
            crate::alerting::AlertEventType::MitigationWithdrawn
        );
        assert_eq!(alert.actor_type.as_deref(), Some("detector"));
        assert_eq!(alert.actor_id.as_deref(), entry.details["source"].as_str());
        f.clock.advance(jiff::SignedDuration::from_secs(5));
        assert_eq!(ban(&f, "b2").await.status, "accepted");
        let rows = f
            .repo
            .list_mitigations(
                None,
                None,
                None,
                None,
                &MitigationListParams {
                    limit: 10,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 2, "withdrawn row plus the fresh ban");
        assert_eq!(f.speaker.inner.announced_count().await, 1);
    }

    #[tokio::test]
    async fn repeats_and_replays_keep_the_first_operation() {
        let f = fixture(300, 600);
        assert_eq!(ban(&f, "b1").await.status, "accepted");
        f.clock.advance(jiff::SignedDuration::from_secs(10));
        assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
        let operation_id = only_row(&f).await.deferred_by.unwrap().operation_id;

        assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
        assert_eq!(
            only_row(&f).await.deferred_by.unwrap().operation_id,
            operation_id
        );
        assert_eq!(unban(&f, "u2").await.status, "unban_deferred");
        assert_eq!(
            only_row(&f).await.deferred_by.unwrap().operation_id,
            operation_id
        );
        let replay = f
            .repo
            .find_unban_replay(&f.state.settings.pop, SOURCE, "u2")
            .await
            .unwrap()
            .unwrap();
        let target = only_row(&f).await.mitigation_id;
        assert_eq!(replay.deferred_ids, vec![target]);

        f.clock.advance(jiff::SignedDuration::from_secs(40));
        assert_eq!(ban(&f, "b2").await.status, "extended");
        assert!(only_row(&f).await.deferred_by.is_none());
        // A replay after the re-ban skips the reclaimed target without a 409.
        assert_eq!(unban(&f, "u1").await.status, "withdrawn");
    }

    #[tokio::test]
    async fn operator_withdrawal_inside_the_hold_supersedes_the_deferral() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(300, 600);
        assert_eq!(ban(&f, "b1").await.status, "accepted");
        f.clock.advance(jiff::SignedDuration::from_secs(10));
        assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
        let row = only_row(&f).await;
        let operation_id = row.deferred_by.clone().unwrap().operation_id;
        let (withdrawn, _) = super::withdraw_one(
            &f.state,
            row.mitigation_id,
            "alice",
            "operator review",
            &f.state.fence.begin_turn().unwrap(),
            &SessionRead::new(&f.state.settings.blackhole),
        )
        .await
        .unwrap();
        assert_eq!(withdrawn.status, crate::domain::MitigationStatus::Withdrawn);
        assert!(audit(&f).await.iter().any(|entry| {
            entry.action == "withdraw"
                && entry.details["superseded_deferral"] == operation_id.to_string()
        }));
        assert_eq!(f.speaker.flowspec_delete_owners.lock().unwrap().len(), 1);
        // Past the superseded deadline nothing is left to withdraw.
        f.clock.advance(jiff::SignedDuration::from_secs(600));
        reconciler(&f).reconcile().await.unwrap();
        assert_eq!(
            f.speaker.flowspec_delete_owners.lock().unwrap().len(),
            1,
            "no second delete"
        );
    }

    #[tokio::test]
    async fn the_hold_never_raises_expiry() {
        let f = fixture(300, 60);
        assert_eq!(ban(&f, "b1").await.status, "accepted");
        let row = only_row(&f).await;
        assert_eq!(
            row.expires_at,
            f.start + jiff::SignedDuration::from_secs(60)
        );
        assert_eq!(row.effective_unban_hold_until(), Some(row.expires_at));
        assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
        assert_eq!(only_row(&f).await.expires_at, row.expires_at);
    }

    /// The hold ends at its deadline: an unban one second before it is deferred,
    /// and one at it withdraws at once, although the rule has TTL left.
    #[tokio::test]
    async fn an_unban_after_the_hold_withdraws_before_the_ttl() {
        for (elapsed, status, deletes) in [(299, "unban_deferred", 0), (300, "withdrawn", 1)] {
            let f = fixture(300, 600);
            ban(&f, "b1").await;
            let row = only_row(&f).await;
            f.clock.advance(jiff::SignedDuration::from_secs(elapsed));
            assert_eq!(unban(&f, "u1").await.status, status);
            let after = stored(&f, row.mitigation_id).await;
            assert_eq!(after.is_active(), deletes == 0);
            assert_eq!(after.deferred_by.is_some(), deletes == 0);
            assert_eq!(
                f.speaker.flowspec_delete_owners.lock().unwrap().len(),
                deletes
            );
        }
    }

    const LEASE_OWNER: &str = "prefixd.hold-test.0123456789abcdef";

    /// One leased rule held for 300 of its 1800 seconds, and the keeper that
    /// renews it. `longer` adds another leased rule of the same owner.
    async fn leased_fixture(longer: bool) -> (Fixture, Arc<LeaseKeeper>, Mitigation, Mitigation) {
        let mut f = fixture(300, 1800);
        let lease = Arc::new(LeaseKeeper::new(LEASE_OWNER.into(), 60).with_reconcile_interval(30));
        f.state = f.state.with_lease(lease.clone()).unwrap();
        ban(&f, "b1").await;
        let mut row = only_row(&f).await;
        row.action_params.injection_owner = LEASE_OWNER.into();
        f.repo.update_mitigation(&row).await.unwrap();
        lease.observe_leased_write(&row);
        let mut other = row.clone();
        other.mitigation_id = Uuid::new_v4();
        other.triggering_event_id = Uuid::new_v4();
        other.victim_ip = "203.0.113.11".into();
        other.match_criteria.dst_prefix = "203.0.113.11/32".into();
        other.scope_hash = other.match_criteria.compute_scope_hash();
        other.expires_at = row.expires_at - jiff::SignedDuration::from_secs(600);
        if longer {
            f.repo.insert_mitigation(&other).await.unwrap();
            lease.observe_leased_write(&other);
        }
        assert_eq!(lease.health().renew_until, Some(row.expires_at));
        (f, lease, row, other)
    }

    fn spawn_unban(
        f: &Fixture,
        id: &str,
    ) -> tokio::task::JoinHandle<Result<(StatusCode, Json<EventResponse>), AppError>> {
        let (state, input) = (f.state.clone(), unban_input(id));
        tokio::spawn(async move {
            let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
            handle_unban(state, &grant, input).await
        })
    }

    async fn stored(f: &Fixture, id: Uuid) -> Mitigation {
        f.repo.get_mitigation(id).await.unwrap().unwrap()
    }

    /// The client disconnects after the commit and before its
    /// acknowledgement. The detached task keeps the lifecycle lock until it has
    /// published the lower bound, so a database outage that starts now cannot
    /// renew the route to its original TTL.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_unban_still_publishes_the_committed_bound_under_the_lock() {
        let (f, lease, row, _) = leased_fixture(false).await;
        let pause = Arc::new(crate::db::MockPause::default());
        *f.repo.after_unban_commit.lock().unwrap() = Some(pause.clone());
        let mut updates = f.state.ws_broadcast.subscribe();
        let request = spawn_unban(&f, "u1");
        pause.entered.notified().await;
        assert!(stored(&f, row.mitigation_id).await.deferred_by.is_some());
        request.abort();
        assert!(request.await.is_err_and(|error| error.is_cancelled()));
        assert!(
            f.state.mitigation_lock.try_lock().is_err(),
            "the commit task still owns the lifecycle lock"
        );
        f.repo.fail_active_reads.store(true, SeqCst);
        pause.release.notify_one();
        let _next_writer = f.state.mitigation_lock.lock().await;
        assert_eq!(lease.health().renew_until, row.unban_hold_requested_until);
        assert!(matches!(
            updates.try_recv(),
            Ok(crate::ws::WsMessage::MitigationUpdated { .. })
        ));
    }

    /// PostgreSQL commits but the acknowledgement is lost, then every read
    /// fails. The keeper stops at the hold, or at the owner's other rule when
    /// that one lives longer.
    #[tokio::test(start_paused = true)]
    async fn a_lost_commit_acknowledgement_keeps_the_conservative_bound() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for longer in [false, true] {
            let (f, lease, row, other) = leased_fixture(longer).await;
            let hold = row.unban_hold_requested_until.unwrap();
            f.repo.lose_unban_ack.store(true, SeqCst);
            let refused = spawn_unban(&f, "u1").await.unwrap();
            assert!(matches!(
                refused,
                Err(AppError(PrefixdError::UnbanStorageUnavailable))
            ));
            assert_eq!(stored(&f, row.mitigation_id).await.expires_at, hold);
            let bound = if longer { other.expires_at } else { hold };
            assert_eq!(lease.health().renew_until, Some(bound));
            f.repo.fail_active_reads.store(true, SeqCst);
            assert!(reconciler(&f).reconcile().await.is_err());
            assert_eq!(lease.health().renew_until, Some(bound));

            // The resend finds the committed replay record.
            f.repo.lose_unban_ack.store(false, SeqCst);
            assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
        }
    }

    /// A failure before COMMIT was sent stored nothing: the keeper renews to
    /// the original TTL even if the database stays away. A COMMIT that failed
    /// without saying why may have landed, so the keeper takes the lower bound
    /// until a read proves the rollback, and a long outage ends renewal early.
    #[tokio::test(start_paused = true)]
    async fn only_an_uncertain_commit_lowers_the_bound() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for sent in [false, true] {
            for longer in [false, true] {
                let (f, lease, row, other) = leased_fixture(longer).await;
                let flag = if sent {
                    &f.repo.fail_unban_commit
                } else {
                    &f.repo.fail_unban_records
                };
                flag.store(true, SeqCst);
                assert!(spawn_unban(&f, "u1").await.unwrap().is_err());
                assert_eq!(stored(&f, row.mitigation_id).await, row);
                let hold = row.unban_hold_requested_until.unwrap();
                let bound = match (sent, longer) {
                    (false, _) => row.expires_at,
                    (true, true) => other.expires_at,
                    (true, false) => hold,
                };
                assert_eq!(lease.health().renew_until, Some(bound));
                f.repo.fail_active_reads.store(true, SeqCst);
                assert!(reconciler(&f).reconcile().await.is_err());
                assert_eq!(lease.health().renew_until, Some(bound));

                // Renewal runs to the bound and stops inside its 60 s margin.
                let rule = crate::domain::mitigation_rule(&row).unwrap();
                f.speaker.inner.restart().await;
                lease.take_readd();
                lease.observe_add(
                    f.speaker
                        .announce_leased(&rule, 60, crate::fence::fixture::auth())
                        .await
                        .unwrap(),
                );
                let seconds = (bound - f.start).as_secs();
                let mut last_renewed = 0;
                for elapsed in (10..=seconds + 120).step_by(10) {
                    tokio::time::advance(std::time::Duration::from_secs(10)).await;
                    let before = f.speaker.renewals.load(SeqCst);
                    lease.renew_once(f.speaker.as_ref()).await;
                    if f.speaker.renewals.load(SeqCst) > before {
                        last_renewed = elapsed;
                    }
                }
                assert!(
                    (seconds..=seconds + 60).contains(&last_renewed),
                    "sent {sent}, longer {longer}: last renewal {last_renewed}, bound {seconds}"
                );

                f.repo.fail_active_reads.store(false, SeqCst);
                // Later stages may fail on this synthetic row; the read runs first.
                let _ = reconciler(&f).reconcile().await;
                assert_eq!(lease.health().renew_until, Some(row.expires_at));
            }
        }
    }

    /// A COMMIT that never answers cannot hold the request or the lifecycle
    /// lock past the storage deadline, and its outcome counts as unknown.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_unban_commit_is_bounded_and_keeps_the_conservative_bound() {
        let (f, lease, row, _) = leased_fixture(false).await;
        let pause = Arc::new(crate::db::MockPause::default());
        *f.repo.after_unban_commit.lock().unwrap() = Some(pause.clone());
        let started = tokio::time::Instant::now();
        let mut request = spawn_unban(&f, "u1");
        pause.entered.notified().await;
        let almost = UNBAN_STORAGE_TIMEOUT - std::time::Duration::from_millis(1);
        assert!(
            tokio::time::timeout(almost, &mut request).await.is_err(),
            "the request waits for the commit"
        );
        assert!(f.state.mitigation_lock.try_lock().is_err());
        assert!(matches!(
            request.await.unwrap(),
            Err(AppError(PrefixdError::UnbanStorageUnavailable))
        ));
        assert_eq!(started.elapsed(), UNBAN_STORAGE_TIMEOUT);
        assert!(f.state.mitigation_lock.try_lock().is_ok());
        assert_eq!(lease.health().renew_until, row.unban_hold_requested_until);
    }

    /// Another AppState on the same database, as a controller that held the
    /// fence in between.
    fn peer(f: &Fixture) -> Arc<AppState> {
        AppState::new(
            f.state.settings.clone(),
            f.state.inventory.try_read().unwrap().clone(),
            f.state.playbooks.try_read().unwrap().clone(),
            f.repo.clone(),
            f.speaker.clone(),
            ".".into(),
        )
        .unwrap()
        .with_clock(f.clock.clone())
        .unwrap()
    }

    /// One controller reads that `u1` is new. Another records `u1` with nothing
    /// to withdraw, then admits a ban. The first controller's plan now selects
    /// that ban's rule, so only the recheck under the commit's lock keeps it.
    #[tokio::test]
    async fn a_replay_recorded_after_the_lookup_discards_the_plan() {
        for hold in [0, 300] {
            let f = fixture(hold, 600);
            let pause = Arc::new(crate::db::MockPause::default());
            *f.repo.after_unban_lookup.lock().unwrap() = Some(pause.clone());
            let late = spawn_unban(&f, "u1");
            pause.entered.notified().await;

            let other = peer(&f);
            let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
            let winner = handle_unban(other.clone(), &grant, unban_input("u1"))
                .await
                .unwrap_or_else(|AppError(error)| panic!("{error}"))
                .1
                .0;
            assert_eq!(winner.status, "no_active_mitigation");
            let banned = handle_ban(other, &grant, ban_input("b1")).await;
            assert!(banned.is_ok());
            let row = only_row(&f).await;

            pause.release.notify_one();
            let answer = late
                .await
                .unwrap()
                .unwrap_or_else(|AppError(e)| panic!("{e}"));
            assert_eq!(answer.1.status, "no_active_mitigation", "hold {hold}");
            assert_eq!(answer.1.event_id, winner.event_id);
            assert_eq!(only_row(&f).await, row);
            assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
            assert!(f.speaker.flowspec_delete_owners.lock().unwrap().is_empty());
        }
    }

    /// Losing the fence and taking it back between the plan's first read and
    /// its COMMIT refuses the plan, though the controller is active again.
    #[tokio::test]
    async fn a_fence_lost_and_regained_during_preparation_refuses_the_unban() {
        for before_commit in [false, true] {
            let (f, lease, row, _) = leased_fixture(false).await;
            let fence = f.state.fence.clone();
            let flip = move || {
                fence.set(false);
                fence.set(true);
            };
            let request = if before_commit {
                *f.repo.before_unban_commit.lock().unwrap() = Some(Box::new(flip));
                spawn_unban(&f, "u1")
            } else {
                let pause = Arc::new(crate::db::MockPause::default());
                *f.repo.after_unban_lookup.lock().unwrap() = Some(pause.clone());
                let request = spawn_unban(&f, "u1");
                pause.entered.notified().await;
                flip();
                pause.release.notify_one();
                request
            };
            assert!(matches!(
                request.await.unwrap(),
                Err(AppError(PrefixdError::FenceLost))
            ));
            assert!(f.state.fence.is_active());
            assert_eq!(stored(&f, row.mitigation_id).await, row);
            assert_eq!(lease.health().renew_until, Some(row.expires_at));
            assert!(
                f.repo
                    .find_unban_replay(&f.state.settings.pop, SOURCE, "u1")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    /// Everything an unban can write, as one comparable value.
    async fn ledger(f: &Fixture) -> String {
        let params = ListParams {
            limit: 100,
            ..Default::default()
        };
        format!(
            "{:?}",
            (
                f.repo.list_mitigations_by_ip(VICTIM, 100).await.unwrap(),
                f.repo.pending_withdrawals(None).await.unwrap(),
                f.repo.list_events(&params).await.unwrap(),
                audit(f).await,
                f.speaker.flowspec_delete_owners.lock().unwrap().clone(),
            )
        )
    }

    /// Another controller commits the decision for `u1` and stops there.
    async fn commit_elsewhere(f: &Fixture) {
        let committed = Arc::new(crate::db::MockPause::default());
        *f.repo.after_unban_commit.lock().unwrap() = Some(committed.clone());
        let other = peer(f);
        let stopped = tokio::spawn(async move {
            let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
            handle_unban(other, &grant, unban_input("u1")).await
        });
        committed.entered.notified().await;
        stopped.abort();
    }

    /// After losing the fence, a controller answers no unban, completes no
    /// withdrawal and records no outcome or refusal, even if it has the fence
    /// back. The saved intent waits for whoever holds the fence.
    #[tokio::test]
    async fn a_stale_controller_answers_and_writes_nothing_for_an_unban() {
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Path {
            Replay,
            AlreadyRecorded,
            AfterCommit,
        }
        for path in [Path::Replay, Path::AlreadyRecorded, Path::AfterCommit] {
            for target in ["pending", "deferred", "empty", "refused", "legacy"] {
                if target == "legacy" && path == Path::AfterCommit {
                    continue;
                }
                for regained in [false, true] {
                    let case = format!("{path:?}, {target}, regained {regained}");
                    let f = fixture(if target == "deferred" { 300 } else { 0 }, 600);
                    if target != "empty" {
                        ban(&f, "b1").await;
                    }
                    if target == "refused" {
                        let mut owner = only_row(&f).await;
                        owner.mitigation_id = Uuid::new_v4();
                        owner.triggering_event_id = Uuid::new_v4();
                        f.repo.insert_mitigation(&owner).await.unwrap();
                    }
                    let lookup = Arc::new(crate::db::MockPause::default());
                    let committed = Arc::new(crate::db::MockPause::default());
                    let park = || {
                        *f.repo.after_unban_lookup.lock().unwrap() = Some(lookup.clone());
                        spawn_unban(&f, "u1")
                    };
                    let record = async {
                        if target == "legacy" {
                            let event = AttackEvent::from_input(unban_input("u1"));
                            let ids = [only_row(&f).await.mitigation_id];
                            f.repo
                                .insert_legacy_unban_for_test(&event, &f.state.settings.pop, &ids)
                                .await
                                .unwrap();
                            return;
                        }
                        commit_elsewhere(&f).await;
                    };
                    let (stale, pause) = match path {
                        Path::Replay => {
                            record.await;
                            let stale = park();
                            lookup.entered.notified().await;
                            (stale, &lookup)
                        }
                        Path::AlreadyRecorded => {
                            let stale = park();
                            lookup.entered.notified().await;
                            record.await;
                            (stale, &lookup)
                        }
                        Path::AfterCommit => {
                            *f.repo.after_unban_commit.lock().unwrap() = Some(committed.clone());
                            let stale = spawn_unban(&f, "u1");
                            committed.entered.notified().await;
                            (stale, &committed)
                        }
                    };
                    let before = ledger(&f).await;
                    f.state.fence.set(false);
                    f.state.fence.set(regained);
                    pause.release.notify_one();
                    let answer = stale.await.unwrap();
                    assert!(
                        matches!(answer, Err(AppError(PrefixdError::FenceLost))),
                        "{case}: {:?}",
                        answer.map(|(status, _)| status).map_err(|AppError(e)| e)
                    );
                    assert_eq!(ledger(&f).await, before, "{case}");
                    let pending = f.repo.pending_withdrawals(None).await.unwrap().len();
                    assert_eq!(pending, usize::from(target == "pending"), "{case}");

                    f.state.fence.set(true);
                    let resend = spawn_unban(&f, "u1").await.unwrap();
                    let status = match &resend {
                        Ok((_, body)) => body.status.as_str(),
                        Err(AppError(error)) => {
                            assert_eq!(error.status_code(), StatusCode::CONFLICT, "{case}");
                            "conflict"
                        }
                    };
                    let expected = match target {
                        "pending" => "withdrawn",
                        "deferred" => "unban_deferred",
                        "legacy" => "conflict",
                        _ => "no_active_mitigation",
                    };
                    assert_eq!(status, expected, "{case}");
                }
            }
        }
    }

    /// Losing the fence while a replay's outcome is written stores no outcome
    /// and answers `503`, whether that write succeeds, fails or times out.
    #[tokio::test]
    async fn a_fence_lost_during_the_outcome_write_answers_no_replay() {
        for write in ["succeeds", "fails", "times out"] {
            for (hold, status) in [(0, "no_active_mitigation"), (300, "unban_deferred")] {
                for regained in [false, true] {
                    let case = format!("the write {write}, {status}, regained {regained}");
                    let f = fixture(hold, 600);
                    if hold > 0 {
                        ban(&f, "b1").await;
                    }
                    commit_elsewhere(&f).await;
                    let before = ledger(&f).await;
                    let pause = Arc::new(crate::db::MockPause::default());
                    *f.repo.before_event_outcome.lock().unwrap() = Some(pause.clone());
                    let replay = spawn_unban(&f, "u1");
                    pause.entered.notified().await;
                    f.state.fence.set(false);
                    f.state.fence.set(regained);
                    f.repo.fail_event_outcomes.store(write == "fails", SeqCst);
                    let timeout = write == "times out";
                    if timeout {
                        // Nothing releases the write, so time moves to its deadline.
                        tokio::time::pause();
                    } else {
                        pause.release.notify_one();
                    }
                    let answer = replay.await.unwrap();
                    if timeout {
                        tokio::time::resume();
                    }
                    assert!(
                        matches!(answer, Err(AppError(PrefixdError::FenceLost))),
                        "{case}: {:?}",
                        answer.map(|(status, _)| status).map_err(|AppError(e)| e)
                    );
                    assert_eq!(ledger(&f).await, before, "{case}");

                    f.state.fence.set(true);
                    f.repo.fail_event_outcomes.store(false, SeqCst);
                    assert_eq!(unban(&f, "u1").await.status, status, "{case}");
                    let params = ListParams {
                        limit: 100,
                        ..Default::default()
                    };
                    let events = f.repo.list_events(&params).await.unwrap();
                    let stored = events.iter().find(|event| event.action == "unban").unwrap();
                    assert_eq!(stored.outcome.outcome.as_str(), status, "{case}");
                }
            }
        }
    }

    /// A refusal answers `503` if the fence is lost while its outcome or its
    /// audit entry is written. Only the first stops the audit entry.
    #[tokio::test]
    async fn a_fence_lost_while_recording_a_refusal_answers_standby() {
        for during_audit in [false, true] {
            for regained in [false, true] {
                let f = fixture(0, 600);
                ban(&f, "b1").await;
                let mut owner = only_row(&f).await;
                owner.mitigation_id = Uuid::new_v4();
                owner.triggering_event_id = Uuid::new_v4();
                f.repo.insert_mitigation(&owner).await.unwrap();
                let fence = f.state.fence.clone();
                let flip = move || {
                    fence.set(false);
                    fence.set(regained);
                };
                let request = if during_audit {
                    *f.repo.on_audit.lock().unwrap() = Some(Box::new(flip));
                    spawn_unban(&f, "u1")
                } else {
                    let pause = Arc::new(crate::db::MockPause::default());
                    *f.repo.before_event_outcome.lock().unwrap() = Some(pause.clone());
                    let request = spawn_unban(&f, "u1");
                    pause.entered.notified().await;
                    flip();
                    pause.release.notify_one();
                    request
                };
                let answer = request.await.unwrap();
                assert!(
                    matches!(answer, Err(AppError(PrefixdError::FenceLost))),
                    "during audit {during_audit}, regained {regained}"
                );
                let audited = audit(&f).await.iter().any(|entry| entry.action == "reject");
                assert_eq!(audited, during_audit);
            }
        }
    }

    /// A replay answers only from its own stored decision. Here the stored
    /// unban withdrew the target at once, or predates the deferral set, and
    /// left no intent. A later unban's deferral does not answer for it.
    #[tokio::test]
    async fn a_later_deferral_does_not_answer_an_earlier_immediate_unban() {
        let f = fixture(300, 600);
        ban(&f, "b1").await;
        let id = only_row(&f).await.mitigation_id;
        f.repo
            .insert_legacy_unban_for_test(
                &AttackEvent::from_input(unban_input("u0")),
                &f.state.settings.pop,
                &[id],
            )
            .await
            .unwrap();
        assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
        let deferred = only_row(&f).await;
        let AppError(error) = spawn_unban(&f, "u0").await.unwrap().unwrap_err();
        assert_eq!(error.status_code(), StatusCode::CONFLICT);
        assert!(error.to_string().contains("no recorded withdrawal intent"));
        assert_eq!(only_row(&f).await, deferred);
    }

    /// Past the hold and before expiry runs, an unban completes the stored
    /// deferral. A rule another live owner shares is refused and audited, as
    /// for an immediate unban, and the unban's other target still goes.
    #[tokio::test]
    async fn an_overdue_deferral_checks_ownership_like_its_siblings() {
        for shared in [false, true] {
            let f = fixture(300, 600);
            ban(&f, "b1").await;
            let row = only_row(&f).await;
            let mut sibling = row.clone();
            sibling.mitigation_id = Uuid::new_v4();
            sibling.match_criteria.dst_ports = vec![123];
            sibling.scope_hash = sibling.match_criteria.compute_scope_hash();
            f.repo.insert_mitigation(&sibling).await.unwrap();
            assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
            let deferral = stored(&f, row.mitigation_id).await.deferred_by.unwrap();
            f.clock.advance(jiff::SignedDuration::from_secs(301));
            if shared {
                let mut owner = row.clone();
                owner.mitigation_id = Uuid::new_v4();
                owner.triggering_event_id = Uuid::new_v4();
                f.repo.insert_mitigation(&owner).await.unwrap();
            }
            let answer = spawn_unban(&f, "u2").await.unwrap();
            let gone = stored(&f, sibling.mitigation_id).await;
            assert_eq!(gone.status, crate::domain::MitigationStatus::Withdrawn);
            let target = stored(&f, row.mitigation_id).await;
            let refusals = audit(&f)
                .await
                .into_iter()
                .filter(|entry| entry.action == "reject")
                .count();
            if shared {
                let AppError(error) = answer.unwrap_err();
                assert!(
                    error.to_string().contains("another active owner"),
                    "{error}"
                );
                assert!(target.is_active());
                assert_eq!(refusals, 1);
            } else {
                assert_eq!(
                    answer.unwrap_or_else(|AppError(e)| panic!("{e}")).1.status,
                    "withdrawn"
                );
                assert_eq!(target.status, crate::domain::MitigationStatus::Withdrawn);
                assert!(target.deferred_by.is_some(), "kept as history");
                assert!(MitigationResponse::from(&target).deferred_by.is_none());
                assert!(
                    audit(&f)
                        .await
                        .iter()
                        .any(|entry| entry.action == "withdraw"
                            && entry.details["operation_id"] == deferral.operation_id.to_string())
                );
                assert_eq!(refusals, 0);
            }
            assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
        }
    }

    /// A pass whose controller lost the fence since it read its candidates
    /// writes nothing, for an ordinary and a deferred expiry, and also when the
    /// controller has the fence back. The next pass completes the expiry.
    #[tokio::test]
    async fn a_stale_expiry_pass_records_no_withdrawal() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Loss {
            WaitingForTheLock,
            BeforePersisting,
            BeforeCommit,
        }
        for deferred in [false, true] {
            for regained in [false, true] {
                for loss in [
                    Loss::WaitingForTheLock,
                    Loss::BeforePersisting,
                    Loss::BeforeCommit,
                ] {
                    let case = format!("deferred {deferred}, regained {regained}, {loss:?}");
                    let f = fixture(300, 600);
                    ban(&f, "b1").await;
                    if deferred {
                        assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
                    }
                    let row = only_row(&f).await;
                    f.clock.set(row.expires_at);
                    let fence = f.state.fence.clone();
                    let flip = move || {
                        fence.set(false);
                        fence.set(regained);
                    };
                    let reconciler = reconciler(&f);
                    let result = if loss == Loss::WaitingForTheLock {
                        let guard = f.state.mitigation_lock.lock().await;
                        let reads = f.repo.lifecycle_read_counts();
                        let mut pass = Box::pin(reconciler.reconcile());
                        assert!(futures_util::poll!(&mut pass).is_pending());
                        // The pass has read its candidates and waits for `guard`.
                        assert_eq!(
                            f.repo.lifecycle_read_counts(),
                            (reads.0, reads.1 + 1),
                            "{case}"
                        );
                        flip();
                        drop(guard);
                        pass.await
                    } else {
                        let hook = match loss {
                            Loss::BeforeCommit => &f.repo.before_withdrawal_commit,
                            _ => &f.repo.on_owner_read,
                        };
                        *hook.lock().unwrap() = Some(Box::new(flip));
                        reconciler.reconcile().await
                    };
                    assert!(result.is_err(), "{case}");
                    assert!(
                        f.repo.pending_withdrawals(None).await.unwrap().is_empty(),
                        "{case}"
                    );
                    assert_eq!(only_row(&f).await, row, "{case}");
                    assert!(f.speaker.flowspec_delete_owners.lock().unwrap().is_empty());
                    f.state.fence.set(true);
                    reconciler.reconcile().await.unwrap();
                    assert!(!only_row(&f).await.is_active(), "{case}");
                }
            }
        }
    }

    /// At the deadline the speaker has lost the rule and the withdrawal cannot
    /// be stored, so expiry leaves the row active. Repair must not add it again.
    /// The clock runs an hour behind the host's, so wall time cannot pass.
    #[tokio::test]
    async fn repair_never_adds_a_rule_at_its_deadline() {
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        let f = fixture(300, 600);
        f.clock.set(f.start - jiff::SignedDuration::from_hours(1));
        ban(&f, "b1").await;
        assert_eq!(f.speaker.flowspec_adds.load(SeqCst), 1);
        let row = only_row(&f).await;
        f.speaker.inner.restart().await;

        // Still live on the controller clock, whatever the host clock says.
        f.clock
            .set(row.expires_at - jiff::SignedDuration::from_secs(1));
        reconciler(&f).reconcile().await.unwrap();
        assert_eq!(f.speaker.flowspec_adds.load(SeqCst), 2);
        f.speaker.inner.restart().await;

        f.clock.set(row.expires_at);
        *f.repo.fail_withdrawal_begin.lock().unwrap() = Some(row.mitigation_id);
        assert!(reconciler(&f).reconcile().await.is_err());
        assert!(only_row(&f).await.is_active());
        assert_eq!(f.speaker.flowspec_adds.load(SeqCst), 2);
        assert_eq!(f.speaker.inner.announced_count().await, 0);

        *f.repo.fail_withdrawal_begin.lock().unwrap() = None;
        reconciler(&f).reconcile().await.unwrap();
        assert_eq!(
            only_row(&f).await.status,
            crate::domain::MitigationStatus::Expired
        );
    }

    /// A new rule whose TTL ran out while it was persisted is not announced.
    /// The controller clock is an hour ahead, so host time says it is live.
    #[tokio::test]
    async fn a_rule_that_expired_during_persistence_is_not_announced() {
        let f = fixture(0, 600);
        ban(&f, "b1").await;
        let mut late = only_row(&f).await;
        late.mitigation_id = Uuid::new_v4();
        late.match_criteria.dst_ports = vec![123];
        late.scope_hash = late.match_criteria.compute_scope_hash();
        late.expires_at = f.start + jiff::SignedDuration::from_hours(1);
        f.clock.set(late.expires_at);
        let outcome = persist_new_mitigation(
            &f.state,
            f.state.repo.as_ref(),
            &mut late,
            &CreationActor::Operator("admin".into()),
            &f.state.fence.begin_turn().unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, Some(AnnouncementOutcome::Unconfirmed)));
        assert_eq!(f.speaker.flowspec_adds.load(SeqCst), 1);
    }

    /// Every read before the commit shares one deadline, so a stalled replay
    /// lookup holds neither the request nor the lifecycle lock, and the sender
    /// gets a 503 to retry.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_unban_lookup_is_bounded_and_writes_nothing() {
        let (f, lease, row, _) = leased_fixture(false).await;
        let pause = Arc::new(crate::db::MockPause::default());
        *f.repo.after_unban_lookup.lock().unwrap() = Some(pause.clone());
        let started = tokio::time::Instant::now();
        let request = spawn_unban(&f, "u1");
        pause.entered.notified().await;
        assert!(f.state.mitigation_lock.try_lock().is_err());
        let answer = tokio::time::timeout(UNBAN_STORAGE_TIMEOUT * 2, request)
            .await
            .expect("the reads are bounded");
        assert!(matches!(
            answer.unwrap(),
            Err(AppError(PrefixdError::UnbanStorageUnavailable))
        ));
        assert_eq!(started.elapsed(), UNBAN_STORAGE_TIMEOUT);
        assert!(f.state.mitigation_lock.try_lock().is_ok());
        assert_eq!(stored(&f, row.mitigation_id).await, row);
        assert_eq!(lease.health().renew_until, Some(row.expires_at));
    }

    /// One unban with an immediate and a deferred target. The immediate delete
    /// fails, the replay retries only that request, and the deferred rule stays.
    #[tokio::test]
    async fn a_mixed_unban_replays_its_failed_delete_and_keeps_its_deferral() {
        let f = fixture(300, 600);
        ban(&f, "b1").await;
        let held = only_row(&f).await;
        let mut immediate = held.clone();
        immediate.mitigation_id = Uuid::new_v4();
        immediate.match_criteria.dst_ports = vec![123];
        immediate.scope_hash = immediate.match_criteria.compute_scope_hash();
        immediate.unban_hold_requested_until = None;
        f.repo.insert_mitigation(&immediate).await.unwrap();
        f.speaker.fail_flowspec_deletes.store(true, SeqCst);
        for _ in 0..2 {
            let AppError(error) = spawn_unban(&f, "u1").await.unwrap().unwrap_err();
            assert!(matches!(error, PrefixdError::WithdrawalIncomplete(_)));
            let pending = f.repo.pending_withdrawals(None).await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].mitigation_id, immediate.mitigation_id);
        }
        f.speaker.fail_flowspec_deletes.store(false, SeqCst);
        let answer = unban(&f, "u1").await;
        assert_eq!(answer.status, "unban_deferred");
        assert_eq!(answer.mitigation_ids.len(), 2);
        assert!(stored(&f, held.mitigation_id).await.deferred_by.is_some());
        assert_eq!(
            stored(&f, immediate.mitigation_id).await.status,
            crate::domain::MitigationStatus::Withdrawn
        );
        assert_eq!(f.speaker.flowspec_delete_owners.lock().unwrap().len(), 3);
    }

    /// A re-ban that would pass the lifetime cap is refused and keeps the
    /// deferral. A short one is accepted, clears it, and the rule then ends as
    /// an ordinary TTL expiry.
    #[tokio::test]
    async fn a_refused_reban_keeps_the_deferral_and_a_short_one_clears_it() {
        // Another test counts this refusal exactly.
        let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
            .lock()
            .await;
        for cap in [Some(600), None] {
            let f = fixture_with(300, 600, |settings| {
                settings.guardrails.max_lifetime_seconds = cap;
                settings.pop = format!("hold-reban-{}", cap.is_some());
            });
            ban(&f, "b1").await;
            assert_eq!(unban(&f, "u1").await.status, "unban_deferred");
            let deferred = only_row(&f).await;
            f.clock.advance(jiff::SignedDuration::from_secs(10));
            if cap.is_some() {
                let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
                let AppError(error) = handle_ban(f.state.clone(), &grant, ban_input("b2"))
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, PrefixdError::GuardrailViolation(_)),
                    "{error}"
                );
                assert_eq!(only_row(&f).await, deferred);
                continue;
            }
            // The re-ban's own TTL ends before the rule's current deadline.
            f.state.playbooks.write().await.playbooks[0].steps[0].ttl_seconds = 60;
            assert_eq!(ban(&f, "b2").await.status, "extended");
            let row = only_row(&f).await;
            assert!(row.deferred_by.is_none());
            assert_eq!(row.expires_at, deferred.expires_at);
            let pop = f.state.settings.pop.as_str();
            let expired = crate::observability::metrics::MITIGATIONS_EXPIRED
                .with_label_values(&["discard", pop]);
            let before = expired.get();
            f.clock.set(row.expires_at);
            reconciler(&f).reconcile().await.unwrap();
            assert_eq!(
                only_row(&f).await.status,
                crate::domain::MitigationStatus::Expired
            );
            assert_eq!(expired.get(), before + 1.0);
        }
    }
}
