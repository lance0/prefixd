use utoipa::OpenApi;

use super::handlers::{
    AddSafelistRequest, AddSafelistResponse, AlertingTestResponse, AlertingTestResult,
    AlertingTestStatus, AlertmanagerAlert, AlertmanagerAlertResult, AlertmanagerWebhookPayload,
    AlertmanagerWebhookResponse, AnnouncementOutcome, AuditListResponse, BatchEventRequest,
    BatchEventResponse, BatchEventResult, BlackholeRouteResponse, BulkAcknowledgeRequest,
    BulkAcknowledgeResponse, BulkAcknowledgeResult, BulkWithdrawRequest, BulkWithdrawResponse,
    BulkWithdrawResult, ChangePasswordRequest, ConfigAlertingResponse, ConfigCorrelationResponse,
    ConfigInventoryResponse, ConfigPlaybooksResponse, ConfigSettingsResponse, CorrelationContext,
    CreateMitigationRequest, CreateOperatorRequest, DiversionWithdrawalError, ErrorResponse,
    EventResponse, EventsListResponse, FastNetMonAttackDetails, FastNetMonPayload, HealthResponse,
    IpHistoryResponse, LoginRequest, LoginResponse, MitigationResponse, MitigationsListResponse,
    OperationsHealth, OperatorInfo, OperatorListResponse, PeerSessionEntry, PeerSessionsResponse,
    PendingWithdrawalAnswer, PublicHealthResponse, ReloadRequest, ReloadResponse,
    SignalGroupDetailResponse, SignalGroupsListResponse, TimeseriesResponse, UpdateAlertingRequest,
    UpdateCorrelationRequest, UpdatePlaybooksRequest, UpstreamResponse, WebhookEventResult,
    WebhookResponse, WithdrawalBacklogHealth, WithdrawalError, WithdrawalPendingResponse,
};
use crate::correlation::config::{CorrelationConfig, SourceConfig};
use crate::correlation::engine::{
    CorrelationExplanation, SignalGroup, SignalGroupEvent, SignalGroupStatus, SourceContribution,
};
use crate::correlation::webhook::{WebhookAdapter, WebhookAuth, WebhookFieldMap};
use crate::db::{GlobalStats, NotificationPreferences, PopInfo, PopStats, SafelistEntry};
use crate::error::ApiErrorCode;

#[derive(OpenApi)]
#[openapi(
    modifiers(&StandbyResponses, &TokenResponses, &ErrorResponseBodies),
    info(
        title = "prefixd API",
        description = "BGP FlowSpec routing policy daemon for automated DDoS mitigation",
        license(name = "MIT"),
        contact(name = "prefixd")
    ),
    servers(
        (url = "/", description = "Local server")
    ),
    paths(
        crate::scrubber::api::profiles,
        crate::scrubber::api::arm,
        crate::scrubber::api::preview,
        crate::scrubber::api::create,
        crate::scrubber::api::preview_vpn,
        crate::scrubber::api::create_vpn,
        crate::scrubber::api::list,
        crate::scrubber::api::get,
        crate::scrubber::api::withdraw,
        super::handlers::health,
        super::handlers::health_detail,
        super::handlers::heartbeat::heartbeat,
        super::handlers::health_peers,
        super::handlers::doctor,
        super::handlers::ready,
        super::handlers::list_speaker_routes,
        super::handlers::ingest_event,
        super::handlers::event_preview::preview_event,
        super::handlers::ingest_events_batch,
        super::handlers::list_mitigations,
        super::handlers::create_mitigation,
        super::handlers::create_vpn_mitigation,
        super::handlers::preview_vpn_mitigation,
        super::handlers::create_source_only_vpn,
        super::handlers::preview_source_only_vpn,
        super::handlers::preview_manual_flowspec,
        super::handlers::extend_mitigation,
        super::handlers::change_upstreams,
        super::handlers::get_mitigation,
        super::handlers::withdraw_mitigation,
        super::handlers::bulk_withdraw_mitigations,
        super::handlers::bulk_acknowledge_mitigations,
        super::handlers::list_events,
        super::handlers::get_event,
        super::handlers::attack_rates,
        super::handlers::observed_totals,
        super::handlers::list_observed_rules,
        super::handlers::list_audit,
        super::handlers::get_stats,
        super::handlers::list_pops,
        super::handlers::reload_config,
        super::handlers::get_config_settings,
        super::handlers::get_config_inventory,
        super::handlers::get_config_playbooks,
        super::handlers::update_playbooks,
        super::handlers::get_alerting_config,
        super::handlers::update_alerting_config,
        super::handlers::test_alerting,
        super::handlers::get_timeseries,
        super::handlers::get_ip_history,
        super::handlers::get_notification_preferences,
        super::handlers::update_notification_preferences,
        super::handlers::generate_incident_report,
        super::handlers::outgoing_report,
        super::handlers::list_signal_groups,
        super::handlers::get_signal_group,
        super::handlers::ingest_alertmanager,
        super::handlers::ingest_fastnetmon,
        super::handlers::ingest_webhook,
        super::handlers::ingest_corroborator,
        super::handlers::get_corroborator_activity,
        super::handlers::list_cached_corroborators_handler,
        super::handlers::get_correlation_config,
        super::handlers::update_correlation_config,
        super::handlers::login,
        crate::auth::oidc::start,
        crate::auth::oidc::callback,
        super::handlers::logout,
        super::handlers::get_me,
        super::handlers::list_operators,
        super::handlers::create_operator,
        super::handlers::delete_operator,
        super::handlers::change_password,
        super::handlers::list_sso_accounts,
        super::handlers::delete_sso_account,
        super::handlers::create_token,
        super::handlers::list_tokens,
        super::handlers::rotate_token,
        super::handlers::revoke_token,
        super::handlers::get_automation,
        super::handlers::pause_automation,
        super::handlers::resume_automation,
        super::handlers::review_automation,
        super::handlers::list_safelist,
        super::handlers::add_safelist,
        super::handlers::remove_safelist,
        crate::ws::ws_handler,
    ),
    components(
        schemas(
            EventResponse,
            super::handlers::EventRuleOutcome,
            super::handlers::ChartWindow,
            super::handlers::RuleOutcome,
            AnnouncementOutcome,
            CreateMitigationRequest,
            super::handlers::FlowSpecAdmissionPreview,
            super::handlers::FlowSpecAdmissionCandidate,
            super::handlers::FlowSpecAdmissionCheck,
            super::handlers::FlowSpecAdmissionOutcome,
            super::handlers::ExtendMitigationRequest,
            super::handlers::ChangeUpstreamsRequest,
            super::handlers::ExtendMitigationResponse,
            super::handlers::WithdrawRequest,
            MitigationResponse,
            super::handlers::PolicyDecisionResponse,
            super::handlers::RecordedPolicyDecision,
            crate::domain::DecisionVersion,
            crate::domain::PolicySelection,
            crate::domain::PolicyFallback,
            crate::domain::MatchedConstraints,
            crate::domain::MatchedFloor,
            crate::domain::AdmissionCorrelation,
            WithdrawalPendingResponse,
            PendingWithdrawalAnswer,
            WithdrawalError,
            DiversionWithdrawalError,
            crate::error::WithdrawalOutcome,
            BlackholeRouteResponse,
            UpstreamResponse,
            crate::domain::UpstreamState,
            MitigationsListResponse,
            PublicHealthResponse,
            super::handlers::SsoAccountListResponse,
            crate::domain::SsoAccount,
            HealthResponse,
            PeerSessionsResponse,
            PeerSessionEntry,
            crate::BuildIdentity,
            crate::doctor::DoctorReport,
            crate::doctor::DoctorCheck,
            crate::doctor::DoctorState,
            OperationsHealth,
            crate::domain::OperationsIncident,
            crate::domain::OperationsIncidentKind,
            super::handlers::SchemaHealth,
            WithdrawalBacklogHealth,
            super::handlers::AutomationState,
            super::handlers::AutomationStatus,
            super::handlers::PauseAutomationRequest,
            super::handlers::ResumeAutomationRequest,
            super::handlers::LocalDrain,
            super::handlers::AutomationChangeResponse,
            super::handlers::AutomationReview,
            super::handlers::ReviewMitigation,
            super::handlers::UnprotectedAttack,
            crate::domain::PausedEvent,
            super::handlers::ReadinessResponse,
            super::handlers::ReadinessStatus,
            super::handlers::SpeakerHealth,
            super::handlers::SpeakerRoutesResponse,
            super::handlers::FlowSpecObservationScope,
            crate::domain::FlowSpecRule,
            crate::domain::FlowSpecNlri,
            crate::domain::FlowSpecAction,
            crate::domain::FlowSpecActionType,
            crate::domain::MitigationStatus,
            crate::domain::OperatorRole,
            crate::config::OperationMode,
            super::handlers::RouterSessionsStatus,
            super::handlers::PeerSessionsStatus,
            super::handlers::DaemonHealthStatus,
            super::handlers::OperationsStatus,
            super::handlers::OperationsReason,
            super::handlers::FlowSpecSpeakerState,
            super::handlers::FlowSpecDestinationKind,
            super::handlers::SourceOnlyAction,
            super::handlers::event_preview::InventoryStatus,
            super::handlers::event_preview::PolicyKind,
            super::handlers::event_preview::PolicyPreviewStatus,
            super::handlers::event_preview::DisallowedProtocol,
            super::handlers::event_preview::PreviewCheck,
            super::handlers::event_preview::ObservedPreviewStatus,
            crate::policy::MatchResult,
            super::handlers::DaemonHealthObservation,
            crate::domain::LeaseHealth,
            crate::domain::BlackholeExportEvidence,
            crate::domain::BlackholeExportSummary,
            crate::domain::FlowSpecExportSummary,
            crate::domain::ExportObservation,
            crate::domain::ExportWarning,
            crate::domain::DispositionCounts,
            crate::domain::NotEstablishedPeer,
            crate::domain::UnexportedBlackhole,
            crate::bgp::PeerExport,
            crate::bgp::ExportDisposition,
            crate::domain::LeaseState,
            crate::bgp::LeaseGeneration,
            crate::scrubber::api::CreateDiversion,
            crate::scrubber::api::VpnDiversionRequest,
            crate::scrubber::api::ArmProfile,
            crate::scrubber::api::DiversionPreview,
            crate::scrubber::api::WithdrawDiversion,
            crate::scrubber::api::ScrubberProfiles,
            crate::scrubber::api::ConfiguredProfile,
            crate::scrubber::Diversion,
            crate::scrubber::DiversionStatus,
            crate::scrubber::ProfileSnapshot,
            crate::scrubber::ReturnLeg,
            crate::scrubber::ReturnTcpFlags,
            crate::scrubber::ProfileState,
            crate::scrubber::ReadinessState,
            crate::scrubber::DiversionExportObservation,
            crate::bgp::GuardedRule,
            crate::bgp::GuardedStamp,
            ErrorResponse,
            ApiErrorCode,
            ReloadRequest,
            crate::ProtectionReview,
            crate::config::protection::Impact,
            crate::config::protection::Delta,
            crate::config::protection::Sample,
            ReloadResponse,
            ConfigPlaybooksResponse,
            ConfigAlertingResponse,
            crate::alerting::ApiAlertDestination,
            ConfigCorrelationResponse,
            ConfigSettingsResponse,
            ConfigInventoryResponse,
            crate::config::Customer,
            crate::config::Service,
            crate::config::Asset,
            crate::config::AllowedPorts,
            AlertingTestResponse,
            AlertingTestResult,
            AlertingTestStatus,
            crate::config::PlaybookRuleAction,
            UpdatePlaybooksRequest,
            UpdateAlertingRequest,
            UpdateCorrelationRequest,
            GlobalStats,
            PopStats,
            PopInfo,
            SafelistEntry,
            AddSafelistRequest,
            AddSafelistResponse,
            LoginRequest,
            LoginResponse,
            CreateOperatorRequest,
            ChangePasswordRequest,
            OperatorInfo,
            OperatorListResponse,
            crate::auth::token::NewToken,
            crate::auth::token::RotateToken,
            crate::domain::ApiToken,
            crate::domain::TokenScope,
            super::handlers::CreatedToken,
            super::handlers::TokenListResponse,
            TimeseriesResponse,
            IpHistoryResponse,
            BulkWithdrawRequest,
            BulkWithdrawResponse,
            BulkWithdrawResult,
            BulkAcknowledgeRequest,
            BulkAcknowledgeResponse,
            BulkAcknowledgeResult,
            BatchEventRequest,
            BatchEventResponse,
            BatchEventResult,
            EventsListResponse,
            super::handlers::ListedEvent,
            super::handlers::DetailedEvent,
            super::handlers::DetailedRule,
            crate::domain::RenewalBlockedReason,
            AuditListResponse,
            crate::db::TimeseriesBucket,
            NotificationPreferences,
            CorrelationContext,
            SignalGroupsListResponse,
            SignalGroupDetailResponse,
            AlertmanagerWebhookPayload,
            AlertmanagerAlert,
            AlertmanagerWebhookResponse,
            AlertmanagerAlertResult,
            FastNetMonPayload,
            FastNetMonAttackDetails,
            SignalGroup,
            SignalGroupEvent,
            SignalGroupStatus,
            CorrelationExplanation,
            SourceContribution,
            CorrelationConfig,
            SourceConfig,
            WebhookAdapter,
            WebhookAuth,
            WebhookFieldMap,
            WebhookResponse,
            WebhookEventResult,
            super::handlers::CorroboratorInput,
            super::handlers::CorroboratorResponse,
            super::handlers::CorroboratorActivityResponse,
            super::handlers::CorroboratorActivityEntry,
            super::handlers::CachedCorroboratorsResponse,
            super::handlers::CachedCorroboratorBySource,
            crate::correlation::PrimaryDimensions,
            crate::correlation::MatchDimension,
            crate::correlation::SourceMode,
            crate::ws::WsMessage,
            crate::ws::OperationsIncidentEvent,
            crate::ws::OperationsIncidentStatus,
            crate::ws::OperationsIncidentCause,
        )
    ),
    tags(
        (name = "health", description = "Health and status endpoints"),
        (name = "detectors", description = "Detector heartbeats"),
        (name = "speaker", description = "Read-only local speaker observation"),
        (name = "events", description = "Attack event ingestion"),
        (name = "automation", description = "Pause automatic mitigations at this POP"),
        (name = "auth", description = "Authentication and session management"),
        (name = "operators", description = "Operator account management"),
        (name = "tokens", description = "API token management (Admin session only)"),
        (name = "mitigations", description = "Mitigation management"),
        (name = "safelist", description = "Safelist management"),
        (name = "config", description = "Configuration management"),
        (name = "multi-pop", description = "Multi-POP coordination"),
        (name = "stats", description = "Statistics and timeseries"),
        (name = "ip-history", description = "IP history and context"),
        (name = "preferences", description = "Notification preferences"),
        (name = "reports", description = "Incident reports"),
        (name = "signal-groups", description = "Signal group correlation management"),
        (name = "signals", description = "Signal adapter webhook endpoints"),
        (name = "websocket", description = "Real-time WebSocket feed"),
    )
)]
pub struct ApiDoc;

/// Every state-changing API operation can return 503 from a standby controller
/// (ADR 027). Login and logout are outside the fenced routes.
struct StandbyResponses;

impl utoipa::Modify for StandbyResponses {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        for (path, item) in openapi.paths.paths.iter_mut() {
            if path.starts_with("/v1/auth/") {
                continue;
            }
            for operation in [
                &mut item.post,
                &mut item.put,
                &mut item.delete,
                &mut item.patch,
            ]
            .into_iter()
            .flatten()
            {
                operation
                    .responses
                    .responses
                    .entry("503".into())
                    .or_insert_with(|| {
                        utoipa::openapi::Response::new(
                            "Controller is in standby: another controller holds this POP's fence",
                        )
                        .into()
                    });
            }
        }
    }
}

/// Every operation that accepts an API token can refuse it before the handler
/// runs: 503 when the token store cannot be read, and 403 when the token is
/// bound to another POP. That covers every `/v1` operation except the public
/// liveness and readiness probes and the session-only `/v1/ws/feed` and
/// `/v1/auth/*` routes.
struct TokenResponses;

impl utoipa::Modify for TokenResponses {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        const UNAVAILABLE: &str = "API token store unavailable (`credential store unavailable; retry`) or session lookup unavailable";
        const OTHER_POP: &str = "API token bound to another POP";
        for (path, item) in openapi.paths.paths.iter_mut() {
            if !path.starts_with("/v1/")
                || matches!(path.as_str(), "/v1/health" | "/v1/ready" | "/v1/ws/feed")
                || path.starts_with("/v1/auth/")
            {
                continue;
            }
            for operation in [
                &mut item.get,
                &mut item.post,
                &mut item.put,
                &mut item.delete,
                &mut item.patch,
            ]
            .into_iter()
            .flatten()
            {
                let unavailable = if path == "/v1/detectors/heartbeat" {
                    "API token store unavailable"
                } else {
                    UNAVAILABLE
                };
                for (status, text) in [("503", unavailable), ("403", OTHER_POP)] {
                    match operation.responses.responses.entry(status.into()) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(utoipa::openapi::Response::new(text).into());
                        }
                        std::collections::btree_map::Entry::Occupied(mut entry) => {
                            if let utoipa::openapi::RefOr::T(response) = entry.get_mut()
                                && !response.description.contains(text)
                            {
                                response.description =
                                    format!("{}; or {text}", response.description);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Every `/v1` error answer has a JSON body. Routes with their own schema keep
/// it; an answer with none is documented as `ErrorResponse`, the shape the
/// boundary gives every empty or non-JSON failure.
struct ErrorResponseBodies;

impl utoipa::Modify for ErrorResponseBodies {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::{Content, Ref, RefOr, Schema};

        for (path, item) in openapi.paths.paths.iter_mut() {
            if !path.starts_with("/v1/") {
                continue;
            }
            for operation in [
                &mut item.get,
                &mut item.put,
                &mut item.post,
                &mut item.delete,
                &mut item.options,
                &mut item.head,
                &mut item.patch,
                &mut item.trace,
            ]
            .into_iter()
            .flatten()
            {
                for (status, response) in operation.responses.responses.iter_mut() {
                    if !status
                        .parse::<u16>()
                        .is_ok_and(|code| (400..=599).contains(&code))
                    {
                        continue;
                    }
                    let RefOr::T(response) = response else {
                        continue;
                    };
                    if response.content.values().any(|content| match content {
                        RefOr::T(content) => {
                            content.schema.is_some() || content.item_schema.is_some()
                        }
                        RefOr::Ref(_) => true,
                    }) {
                        continue;
                    }
                    let schema: RefOr<Schema> = Ref::from_schema_name("ErrorResponse").into();
                    if let Some(entry) = response.content.get_mut("application/json") {
                        if let RefOr::T(content) = entry {
                            content.schema = Some(schema);
                        }
                    } else {
                        response
                            .content
                            .insert("application/json".into(), Content::new(Some(schema)).into());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const METHODS: &[&str] = &[
        "get", "post", "put", "delete", "patch", "head", "options", "trace",
    ];

    /// Text between a call's opening parenthesis (already consumed) and its
    /// matching close.
    fn call_args(rest: &str) -> &str {
        let mut depth = 1;
        for (i, c) in rest.char_indices() {
            match c {
                '(' => depth += 1,
                ')' if depth == 1 => return &rest[..i],
                ')' => depth -= 1,
                _ => {}
            }
        }
        panic!("unbalanced call in routes.rs");
    }

    /// `(path, method)` for every `/v1` route registered in `routes.rs`. axum
    /// cannot list a router's routes, so this reads the `.route(..)` calls in
    /// the shared route functions.
    fn routed_operations() -> BTreeSet<(String, String)> {
        let source = include_str!("routes.rs");
        for unread in [
            ".nest(",
            ".nest_service(",
            ".route_service(",
            ".fallback(",
            ".fallback_service(",
        ] {
            assert!(
                !source.contains(unread),
                "routes.rs uses `{unread}..)`, which this test does not read; teach it"
            );
        }
        for (start, _) in source.match_indices(".merge(") {
            let args = call_args(&source[start + ".merge(".len()..]);
            let callee = args.split('(').next().unwrap().trim();
            assert!(
                source.contains(&format!("fn {callee}(")),
                "routes merged from `{callee}` live outside routes.rs; teach this test to read them"
            );
        }

        let call = regex::Regex::new(r"\b([a-z_][a-z0-9_]*)\(").unwrap();
        let mut operations = BTreeSet::new();
        for (start, _) in source.match_indices(".route(") {
            let args = call_args(&source[start + ".route(".len()..]);
            let path = args.split('"').nth(1).expect("route path literal");
            if !path.starts_with("/v1/") {
                continue;
            }
            // axum's `{*prefix}` wildcard is the OpenAPI `{prefix}` parameter.
            let path = path.replace("{*", "{");
            let mut methods = call.captures_iter(args).peekable();
            assert!(methods.peek().is_some(), "{path}: no method router");
            for method in methods {
                let method = &method[1];
                assert!(
                    METHODS.contains(&method),
                    "{path}: unrecognized method router `{method}`; teach this test"
                );
                assert!(
                    operations.insert((path.clone(), method.to_string())),
                    "{path}: {method} routed twice"
                );
            }
        }
        operations
    }

    #[test]
    fn openapi_api_error_code_enum_matches_rust_registry() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let openapi: BTreeSet<String> = doc["components"]["schemas"]["ApiErrorCode"]["enum"]
            .as_array()
            .expect("ApiErrorCode schema has an enum")
            .iter()
            .map(|value| value.as_str().expect("enum value is a string").to_owned())
            .collect();
        let rust: BTreeSet<String> = ApiErrorCode::ALL
            .iter()
            .map(|code| {
                serde_json::to_value(code)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(openapi, rust);
        assert_eq!(
            doc["components"]["schemas"]["ErrorResponse"]["required"],
            serde_json::json!(["code", "error"])
        );
    }

    #[test]
    fn config_revision_requests_and_responses_have_real_schemas() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for request in [
            "UpdatePlaybooksRequest",
            "UpdateAlertingRequest",
            "UpdateCorrelationRequest",
        ] {
            let schema = &doc["components"]["schemas"][request];
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|field| field == "revision"),
                "{request} does not require revision: {schema}"
            );
        }
        for response in ["ConfigAlertingResponse", "ConfigCorrelationResponse"] {
            let schema = &doc["components"]["schemas"][response];
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|field| field == "revision"),
                "{response} does not require revision: {schema}"
            );
        }
        for (path, method) in [
            ("/v1/config/alerting", "get"),
            ("/v1/config/alerting", "put"),
            ("/v1/config/correlation", "get"),
            ("/v1/config/correlation", "put"),
        ] {
            let response = &doc["paths"][path][method]["responses"]["200"];
            assert!(
                response["content"]["application/json"]["schema"]["$ref"].is_string(),
                "{method} {path} has no response schema: {response}"
            );
        }
        let api_dest = &doc["components"]["schemas"]["ApiAlertDestination"];
        assert!(
            api_dest.to_string().contains("\"saved_index\""),
            "ApiAlertDestination must document saved_index: {api_dest}"
        );
        assert_eq!(
            doc["components"]["schemas"]["ConfigAlertingResponse"]["properties"]["destinations"]["items"]
                ["$ref"],
            "#/components/schemas/ApiAlertDestination"
        );
        assert_eq!(
            doc["components"]["schemas"]["UpdateAlertingRequest"]["properties"]["destinations"]["items"]
                ["$ref"],
            "#/components/schemas/ApiAlertDestination"
        );
    }

    #[test]
    fn openapi_documents_nul_refusals_for_list_filters() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for (path, name) in [
            ("/v1/mitigations", "customer_id"),
            ("/v1/mitigations", "victim_ip"),
            ("/v1/signal-groups", "vector"),
            ("/v1/signals/corroborator/cache", "source"),
            ("/v1/playbooks/observations", "playbook"),
        ] {
            let operation = &doc["paths"][path]["get"];
            assert_eq!(
                operation["responses"]["400"]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/ErrorResponse",
                "{path} {name}"
            );
            let parameter = operation["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .find(|parameter| parameter["name"] == name)
                .unwrap_or_else(|| panic!("{path} has no {name} parameter"));
            let description = parameter["description"].as_str().unwrap();
            assert!(
                description.contains("without NUL"),
                "{path} {name}: {description}"
            );
        }
    }

    #[test]
    fn openapi_documents_every_v1_route() {
        let routed = routed_operations();
        // Anchor: the parser sees the real route table.
        assert!(routed.contains(&("/v1/mitigations/{id}/withdraw".into(), "post".into())));
        assert!(routed.contains(&("/v1/safelist/{prefix}".into(), "delete".into())));

        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let documented: BTreeSet<(String, String)> = doc["paths"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(path, _)| path.starts_with("/v1/"))
            .flat_map(|(path, item)| {
                item.as_object()
                    .unwrap()
                    .keys()
                    .filter(|key| METHODS.contains(&key.as_str()))
                    .map(move |method| (path.clone(), method.clone()))
            })
            .collect();

        let missing: Vec<_> = routed.difference(&documented).collect();
        let unrouted: Vec<_> = documented.difference(&routed).collect();
        assert!(
            missing.is_empty() && unrouted.is_empty(),
            "routes missing from OpenAPI: {missing:?}\nOpenAPI operations with no route: {unrouted:?}"
        );
    }

    #[test]
    fn event_detail_types_the_optional_renewal_reason() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let detail = &schemas["DetailedRule"];
        assert!(
            detail
                .to_string()
                .contains("#/components/schemas/RenewalBlockedReason")
        );
        assert!(detail.to_string().contains("automatic_stop_at"));
        assert!(
            !schemas["AttackRule"]
                .to_string()
                .contains("automatic_stop_at")
        );
        assert_eq!(
            schemas["RenewalBlockedReason"]["enum"]
                .as_array()
                .unwrap()
                .len(),
            8
        );
    }

    /// A type used only in a parameter is not collected by itself.
    #[test]
    fn every_schema_reference_resolves() {
        fn check(value: &serde_json::Value, doc: &serde_json::Value) {
            if let Some(target) = value.get("$ref").and_then(|target| target.as_str()) {
                let found = doc.pointer(target.trim_start_matches('#'));
                assert!(found.is_some(), "{target} is not in the document");
            }
            match value {
                serde_json::Value::Object(map) => map.values().for_each(|v| check(v, doc)),
                serde_json::Value::Array(list) => list.iter().for_each(|v| check(v, doc)),
                _ => {}
            }
        }
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        assert!(doc.pointer("/components/schemas/ErrorResponse").is_some());
        check(&doc, &doc);
    }

    #[test]
    fn rotate_token_requires_explicit_nullable_expiry() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schema = &doc["components"]["schemas"]["RotateToken"];
        assert_eq!(schema["additionalProperties"], false);
        let required = schema["required"].as_array().unwrap();
        assert!(required.contains(&serde_json::json!("name")));
        assert!(required.contains(&serde_json::json!("expires_at")));
        let expiry = &schema["properties"]["expires_at"];
        assert!(
            expiry["type"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("null"))
        );
    }

    #[test]
    fn state_changing_operations_document_standby() {
        let doc = ApiDoc::openapi();
        let paths = &doc.paths.paths;
        let has_503 = |op: &Option<utoipa::openapi::path::Operation>| {
            op.as_ref()
                .is_some_and(|op| op.responses.responses.contains_key("503"))
        };
        assert!(has_503(&paths["/v1/mitigations"].post));
        assert!(has_503(&paths["/v1/events"].post));
        // Reads accept tokens, so a token store outage is 503 there too.
        assert!(has_503(&paths["/v1/mitigations"].get));
        assert!(has_503(&paths["/v1/auth/login"].post));
        assert!(!has_503(&paths["/v1/health"].get));
        assert!(has_503(&paths["/v1/ready"].get));
        let schema =
            serde_json::to_value(&doc.components.as_ref().unwrap().schemas["ReadinessStatus"])
                .unwrap();
        assert_eq!(
            schema["enum"],
            serde_json::json!(["standby", "draining", "ready"])
        );
    }

    /// Authenticated read routes in the audit and stats handler document the
    /// refusal a credential-free request receives.
    #[test]
    fn audit_and_stats_reads_document_authentication() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for path in [
            "/v1/audit",
            "/v1/stats",
            "/v1/pops",
            "/v1/stats/timeseries",
            "/v1/ip/{ip}/history",
            "/v1/reports/incident",
            "/v1/reports/outgoing",
        ] {
            assert!(
                doc["paths"][path]["get"]["responses"]["401"].is_object(),
                "{path} does not document 401"
            );
        }
        // The audit trail also requires the Operator role.
        assert!(doc["paths"]["/v1/audit"]["get"]["responses"]["403"].is_object());
        // Negative control: the public liveness probe documents no 401.
        assert!(doc["paths"]["/v1/health"]["get"]["responses"]["401"].is_null());
    }

    /// Every operation that accepts a token documents the token store outage
    /// (503) and the POP mismatch (403), reads included.
    #[test]
    fn token_accepting_operations_document_token_refusals() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut checked = 0;
        for (path, item) in doc["paths"].as_object().unwrap() {
            let public = matches!(path.as_str(), "/v1/health" | "/v1/ready" | "/v1/ws/feed")
                || path.starts_with("/v1/auth/")
                || !path.starts_with("/v1/");
            for (method, operation) in item.as_object().unwrap() {
                if !METHODS.contains(&method.as_str()) {
                    continue;
                }
                let responses = &operation["responses"];
                let described = |status: &str, text: &str| {
                    responses[status]["description"]
                        .as_str()
                        .is_some_and(|description| description.contains(text))
                };
                assert_eq!(
                    described("503", "API token store unavailable"),
                    !public,
                    "{method} {path}"
                );
                assert_eq!(
                    described("403", "API token bound to another POP"),
                    !public,
                    "{method} {path}"
                );
                checked += usize::from(!public);
            }
        }
        assert!(checked > 50, "{checked}");
        // Existing descriptions are extended, not replaced.
        let post = &doc["paths"]["/v1/mitigations"]["post"]["responses"]["503"]["description"];
        assert!(post.as_str().unwrap().contains("standby"), "{post}");
    }

    #[test]
    fn event_port_coverage_is_nullable_and_lists_all_groups() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let field = &schemas["EventOutcomeRecord"]["properties"]["port_coverage"];
        assert!(
            field.to_string().contains("PortCoverage") && field.to_string().contains("null"),
            "{field}"
        );
        for group in ["omitted", "refused", "unknown"] {
            assert_eq!(
                schemas["PortCoverage"]["properties"][group]["type"],
                "array"
            );
        }
        assert_eq!(
            schemas["PortCoverage"]["properties"]["port_zero_reported"]["type"],
            "boolean"
        );
    }

    #[test]
    fn preview_documents_ports_the_service_does_not_allow() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let field = &schemas["PolicyPreview"]["properties"]["disallowed_dst_ports"];
        assert_eq!(field["type"], "array", "{field}");
        assert!(field.to_string().contains("inventory"), "{field}");
        let protocol = &schemas["PolicyPreview"]["properties"]["disallowed_protocol"];
        assert!(
            protocol.to_string().contains("DisallowedProtocol")
                && protocol.to_string().contains("null"),
            "{protocol}"
        );
        assert_eq!(
            schemas["DisallowedProtocol"]["enum"],
            serde_json::json!(["udp", "tcp"])
        );
        assert!(schemas["Attempt"]["properties"]["disallowed"].is_null());
    }

    #[test]
    fn vpn_family_capabilities_document_the_check_time() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let family = &doc["components"]["schemas"]["VpnFamilyCapability"];
        assert_eq!(family["properties"]["observed_at"]["format"], "date-time");
        assert!(
            family["required"]
                .as_array()
                .unwrap()
                .contains(&"observed_at".into())
        );
    }

    #[test]
    fn administrative_state_is_optional_on_router_sessions_and_doctor_checks() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        for name in ["RouterSessionsHealth", "DoctorCheck"] {
            let schema = &schemas[name];
            let admin = &schema["properties"]["admin_state"];
            assert!(
                admin
                    .to_string()
                    .contains("#/components/schemas/PeerAdminState"),
                "{admin}"
            );
            assert!(
                !schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&"admin_state".into())
            );
        }
        // The schema renames and as_str() are separate sources of the wire names.
        use crate::bgp::PeerAdminState as S;
        let mut wire: Vec<_> = [
            S::Enabled,
            S::Unspecified,
            S::AdminDisabled,
            S::OperatorDisabled,
            S::ConfigAdminDown,
            S::MaxPrefixLatched,
            S::SessionCrashLatched,
            S::PrefixCountLimit,
            S::AdminStateUnknown,
        ]
        .map(|state| serde_json::Value::from(state.as_str()))
        .to_vec();
        let mut schema = schemas["PeerAdminState"]["enum"]
            .as_array()
            .unwrap()
            .clone();
        wire.sort_by_key(ToString::to_string);
        schema.sort_by_key(ToString::to_string);
        assert_eq!(schema, wire);
    }

    #[test]
    fn schema_and_build_are_required_only_in_detail() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        for name in ["PublicHealthResponse", "ReadinessResponse"] {
            assert!(schemas[name]["properties"].get("schema").is_none());
            assert!(schemas[name]["properties"].get("build").is_none());
        }
        let detail = &schemas["HealthResponse"];
        assert_eq!(
            detail["properties"]["build"]["$ref"],
            "#/components/schemas/BuildIdentity"
        );
        let build = &schemas["BuildIdentity"];
        for field in ["channel", "commit", "dirty"] {
            assert!(
                build["required"]
                    .as_array()
                    .unwrap()
                    .contains(&field.into())
            );
        }
        assert!(
            detail["required"]
                .as_array()
                .unwrap()
                .contains(&"schema".into())
        );
        assert_eq!(
            detail["properties"]["schema"]["$ref"],
            "#/components/schemas/SchemaHealth"
        );
        let schema = &schemas["SchemaHealth"];
        for field in ["applied", "expected"] {
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&field.into())
            );
        }
        assert!(
            schema["properties"]["applied"]["type"]
                .as_array()
                .unwrap()
                .contains(&"null".into())
        );
    }

    #[test]
    fn policy_decision_is_optional_with_nullable_rule_and_distinct_correlation_states() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let response = &schemas["MitigationResponse"];
        assert!(
            !response["required"]
                .as_array()
                .unwrap()
                .contains(&"policy_decision".into())
        );
        assert!(
            response["properties"]["policy_decision"]
                .to_string()
                .contains("PolicyDecisionResponse")
        );
        let selection = &schemas["PolicySelection"];
        assert!(
            selection["required"]
                .as_array()
                .unwrap()
                .contains(&"rule_index".into())
        );
        assert!(
            selection["properties"]["rule_index"]["type"]
                .as_array()
                .unwrap()
                .contains(&"null".into())
        );
        let matched = selection["properties"]["matched"].to_string();
        assert!(matched.contains("MatchedConstraints"), "{matched}");
        for field in ["source", "customer_id", "service_id", "pps", "bps"] {
            assert!(schemas["MatchedConstraints"]["properties"][field].is_object());
        }
        assert!(schemas["MatchedFloor"]["properties"]["actual"].is_object());
        for field in ["source", "customer_id", "service_id", "min_pps", "min_bps"] {
            assert!(schemas["PlaybookMatch"]["properties"][field].is_object());
        }
        let correlation = schemas["AdmissionCorrelation"].to_string();
        for state in ["disabled", "recorded", "gate_playbook"] {
            assert!(correlation.contains(state), "{correlation}");
        }
        let decision = schemas["PolicyDecisionResponse"].to_string();
        for state in ["recorded", "unreadable", "RecordedPolicyDecision"] {
            assert!(decision.contains(state), "{decision}");
        }
        assert!(schemas["AttackVector"].is_object());
    }

    #[test]
    fn pending_withdrawal_response_is_documented() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let mitigation = &schemas["MitigationResponse"];
        assert!(mitigation["properties"]["withdrawal_pending"].is_object());
        assert!(
            !mitigation["required"]
                .as_array()
                .unwrap()
                .contains(&"withdrawal_pending".into()),
            "withdrawal_pending is additive"
        );
        let pending = &schemas["WithdrawalPendingResponse"];
        for field in ["requested_at", "operation_id", "actor", "reason"] {
            assert!(pending["properties"][field].is_object(), "{field}");
        }
        let required = pending["required"].as_array().unwrap();
        assert!(
            !required.contains(&"actor".into()) && !required.contains(&"reason".into()),
            "actor and reason need the operator role and are omitted below it"
        );
        assert!(
            pending["properties"].get("last_error").is_none(),
            "attempt errors are not persisted, so there is no last_error field"
        );
        let backlog = &schemas["WithdrawalBacklogHealth"];
        for field in ["status", "pending", "oldest_age_seconds"] {
            assert!(backlog["properties"][field].is_object(), "{field}");
        }
        let params = doc["paths"]["/v1/mitigations"]["get"]["parameters"]
            .as_array()
            .unwrap();
        let status = params
            .iter()
            .find(|param| param["name"] == "status")
            .unwrap();
        assert!(
            status["description"]
                .as_str()
                .unwrap()
                .contains("withdrawing")
        );
    }

    #[test]
    fn diversion_withdrawal_errors_are_documented() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let error = &doc["components"]["schemas"]["DiversionWithdrawalError"];
        let required = error["required"].as_array().unwrap();
        for field in ["withdrawal", "code", "error"] {
            assert!(
                required.contains(&serde_json::json!(field)),
                "{field}: {error}"
            );
        }
        let name = error["properties"]["withdrawal"]["$ref"]
            .as_str()
            .unwrap_or_else(|| panic!("withdrawal schema: {}", error["properties"]["withdrawal"]))
            .rsplit('/')
            .next()
            .unwrap();
        assert_eq!(
            doc["components"]["schemas"][name]["enum"],
            serde_json::json!(["not_saved", "unknown", "pending"]),
            "{name}"
        );
        let responses = &doc["paths"]["/v1/diversions/{id}/withdraw"]["post"]["responses"];
        for status in [
            "400", "401", "403", "404", "408", "409", "413", "415", "422", "429", "500", "503",
        ] {
            assert_eq!(
                responses[status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/DiversionWithdrawalError",
                "{status}: {}",
                responses[status]
            );
        }
    }

    #[test]
    fn manual_blackhole_is_documented() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let blackhole = schemas["MitigationResponse"]["properties"]["blackhole"].to_string();
        assert!(
            blackhole.contains("#/components/schemas/BlackholeRouteResponse"),
            "{blackhole}"
        );
        let route = &schemas["BlackholeRouteResponse"];
        for field in ["next_hop", "communities", "large_communities"] {
            assert!(route["properties"][field].is_object(), "{field}");
        }
        let request = &schemas["CreateMitigationRequest"]["properties"];
        for field in [
            "confirm_victim_ip",
            "upstreams",
            "confirm_untested_providers",
        ] {
            assert!(request[field].is_object(), "{field}");
        }
        assert!(request["unknown"].is_null());
        let answer = &schemas["MitigationResponse"]["properties"]["upstreams"];
        assert_eq!(
            answer["items"]["$ref"],
            "#/components/schemas/UpstreamResponse"
        );
        assert_eq!(
            schemas["UpstreamState"]["enum"],
            serde_json::json!([
                "sent_to_edge_router",
                "waiting_for_session",
                "unknown",
                "not_selected"
            ])
        );
        assert!(doc["paths"]["/v1/mitigations"]["post"]["responses"]["403"].is_object());
    }

    #[test]
    fn flowspec_actions_exclude_blackhole() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        assert_eq!(
            schemas["FlowSpecAction"]["properties"]["action_type"]["$ref"],
            "#/components/schemas/FlowSpecActionType"
        );
        assert_eq!(
            schemas["FlowSpecActionType"]["enum"],
            serde_json::json!(["police", "discard", "mark"])
        );
        assert!(
            schemas["ActionType"]["enum"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("blackhole"))
        );
    }

    #[test]
    fn audit_target_filters_are_documented() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        assert!(doc["paths"]["/v1/audit"]["get"]["responses"]["503"].is_object());
        let entry = &doc["components"]["schemas"]["AuditListEntry"];
        assert!(entry.to_string().contains("\"victim_ip\""), "{entry}");
        let params = doc["paths"]["/v1/audit"]["get"]["parameters"]
            .as_array()
            .unwrap();
        for name in [
            "target_type",
            "target_id",
            "action",
            "actor_id",
            "actor_type",
            "q",
            "operation_id",
            "victim_ip",
            "include_actions",
        ] {
            assert!(
                params
                    .iter()
                    .any(|p| p["name"] == name && p["in"] == "query"),
                "{name}"
            );
        }
    }

    #[test]
    fn manual_amplification_match_is_documented() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        for schema in ["CreateMitigationRequest", "MitigationResponse"] {
            for field in [
                "src_prefix",
                "src_ports",
                "fragment",
                "packet_length",
                "tcp_flags",
                "icmp_type",
                "icmp_code",
            ] {
                assert!(
                    schemas[schema]["properties"][field].is_object(),
                    "{schema}.{field}"
                );
            }
        }
        assert_eq!(
            schemas["FragmentMatch"]["enum"],
            serde_json::json!(["non_first"])
        );
        for bound in ["min", "max"] {
            assert!(schemas["PacketLengthRange"]["properties"][bound].is_object());
        }
        assert_eq!(
            schemas["TcpFlag"]["enum"],
            serde_json::json!(["fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"])
        );
        for list in ["set", "not_set"] {
            assert!(schemas["TcpFlagsMatch"]["properties"][list].is_object());
        }
        for schema in ["SourceOnlyVpnRequest", "FlowSpecNlri", "MatchCriteria"] {
            for field in ["icmp_type", "icmp_code"] {
                assert!(
                    schemas[schema]["properties"][field].is_object(),
                    "{schema}.{field}"
                );
            }
        }
    }

    #[test]
    fn scrubber_return_leg_is_documented() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        for (schema, field) in [
            ("Diversion", "return_rule"),
            ("Diversion", "return_export_observation"),
            ("ProfileSnapshot", "return_leg"),
            ("ConfiguredProfile", "return_leg"),
            ("GuardedRule", "export_community"),
            ("ReturnLeg", "router_peers"),
            ("ReturnLeg", "policy_binding"),
            ("ReturnLeg", "export_community"),
            ("ReturnLeg", "tcp_flags"),
        ] {
            assert!(
                schemas[schema]["properties"][field].is_object(),
                "{schema}.{field}"
            );
        }
        assert_eq!(
            schemas["ReturnTcpFlags"]["enum"],
            serde_json::json!(["syn_ack"])
        );
    }

    #[test]
    fn openapi_enum_values_use_wire_names() {
        fn walk(value: &serde_json::Value, enums: &mut usize, bad: &mut Vec<String>) {
            match value {
                serde_json::Value::Object(map) => {
                    if let Some(values) = map.get("enum").and_then(serde_json::Value::as_array) {
                        *enums += 1;
                        for value in values {
                            if let Some(value) = value.as_str()
                                && value.chars().next().is_some_and(|c| c.is_uppercase())
                            {
                                bad.push(value.to_owned());
                            }
                        }
                    }
                    map.values().for_each(|value| walk(value, enums, bad));
                }
                serde_json::Value::Array(values) => {
                    values.iter().for_each(|value| walk(value, enums, bad));
                }
                _ => {}
            }
        }

        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let (mut enums, mut bad) = (0, Vec::new());
        walk(&doc, &mut enums, &mut bad);
        assert!(enums > 0);
        assert!(
            bad.is_empty(),
            "enum values start with a capital letter: {bad:?}"
        );
    }

    #[test]
    fn vpn_creates_document_202_mitigation_response() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for path in ["/v1/vpn/mitigations", "/v1/vpn/source-rules"] {
            let body = &doc["paths"][path]["post"]["responses"]["202"]["content"]["application/json"]
                ["schema"];
            assert_eq!(
                body["$ref"], "#/components/schemas/MitigationResponse",
                "{path}: {body}"
            );
        }
    }

    #[test]
    fn config_answers_have_schemas() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let ref_of = |response: &serde_json::Value| {
            response["content"]["application/json"]["schema"]["$ref"]
                .as_str()
                .unwrap()
                .trim_start_matches("#/components/schemas/")
                .to_owned()
        };
        assert_eq!(
            ref_of(&doc["paths"]["/v1/config/settings"]["get"]["responses"]["200"]),
            "ConfigSettingsResponse"
        );
        assert_eq!(
            ref_of(&doc["paths"]["/v1/config/inventory"]["get"]["responses"]["200"]),
            "ConfigInventoryResponse"
        );
        assert_eq!(
            ref_of(&doc["paths"]["/v1/config/alerting/test"]["post"]["responses"]["200"]),
            "AlertingTestResponse"
        );
        let schemas = &doc["components"]["schemas"];
        assert_eq!(
            schemas["ConfigSettingsResponse"]["properties"]["settings"]["type"],
            "object"
        );
        assert!(
            schemas["ConfigInventoryResponse"]["properties"]["customers"]
                .to_string()
                .contains("#/components/schemas/Customer")
        );
        for field in ["destination", "error", "index", "status"] {
            assert!(
                schemas["AlertingTestResult"]["properties"][field].is_object(),
                "AlertingTestResult.{field}"
            );
        }
        assert_eq!(
            schemas["AlertingTestStatus"]["enum"],
            serde_json::json!(["ok", "error"])
        );
    }

    #[test]
    fn playbook_rule_action_excludes_blackhole() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let action = &schemas["PlaybookRule"]["properties"]["action"];
        let name = action["$ref"]
            .as_str()
            .expect("a referenced action schema")
            .rsplit('/')
            .next()
            .unwrap();
        assert_eq!(
            schemas[name]["enum"],
            serde_json::json!(["police", "discard"]),
            "{action}"
        );
    }

    #[test]
    fn every_error_response_has_a_body_schema() {
        const ALL: &[&str] = &[];
        const T503: &[&str] = &["503"];
        const PREVIEW: &[&str] = &["400", "409", "422", "503"];
        const WITHDRAW_ID: &str = "/v1/mitigations/{id}/withdraw";
        const WITHDRAW: &str = "/v1/mitigations/withdraw";
        const DIVERSION: &str = "/v1/diversions/{id}/withdraw";
        const ALERTMANAGER: &str = "/v1/signals/alertmanager";
        const WEBHOOK: &str = "/v1/signals/webhook/{name}";
        const PREVIEW_ID: &str = "/v1/mitigations/preview";
        const VPN_PREVIEW: &str = "/v1/vpn/mitigations/preview";
        const SOURCE_PREVIEW: &str = "/v1/vpn/source-rules/preview";
        // Empty statuses match every error answer on that route.
        const EXCEPTIONS: &[(&str, &str, &[&str], &str)] = &[
            ("get", "/v1/ready", T503, "ReadinessResponse"),
            ("get", "/v1/automation", T503, "AutomationStatus"),
            ("post", ALERTMANAGER, T503, "AlertmanagerWebhookResponse"),
            ("post", WEBHOOK, T503, "WebhookResponse"),
            ("post", WITHDRAW_ID, ALL, "WithdrawalError"),
            ("post", WITHDRAW, ALL, "WithdrawalError"),
            ("post", DIVERSION, ALL, "DiversionWithdrawalError"),
            ("post", PREVIEW_ID, PREVIEW, "FlowSpecAdmissionPreview"),
            ("post", VPN_PREVIEW, PREVIEW, "FlowSpecAdmissionPreview"),
            ("post", SOURCE_PREVIEW, PREVIEW, "FlowSpecAdmissionPreview"),
        ];
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut exceptional = 0;
        for (path, item) in doc["paths"].as_object().unwrap() {
            if !path.starts_with("/v1/") {
                continue;
            }
            for (method, operation) in item.as_object().unwrap() {
                if !METHODS.contains(&method.as_str()) {
                    continue;
                }
                for (status, response) in operation["responses"].as_object().unwrap() {
                    if !status.starts_with('4') && !status.starts_with('5') {
                        continue;
                    }
                    let schema = EXCEPTIONS
                        .iter()
                        .find(|(m, p, s, _)| {
                            *m == method
                                && *p == path
                                && (s.is_empty() || s.contains(&status.as_str()))
                        })
                        .map_or("ErrorResponse", |(_, _, _, schema)| *schema);
                    let actual = response["content"]["application/json"]["schema"]["$ref"]
                        .as_str()
                        .unwrap_or_else(|| panic!("{method} {path} {status} has no JSON schema"));
                    assert_eq!(
                        actual,
                        format!("#/components/schemas/{schema}"),
                        "{method} {path} {status}"
                    );
                    exceptional += usize::from(schema != "ErrorResponse");
                }
            }
        }
        assert_eq!(exceptional, 44);

        let mut dual = vec![
            ("get", "/v1/automation", "503"),
            ("post", ALERTMANAGER, "503"),
            ("post", WEBHOOK, "503"),
        ];
        for path in [PREVIEW_ID, VPN_PREVIEW, SOURCE_PREVIEW] {
            dual.extend(["400", "422", "503"].map(|status| ("post", path, status)));
        }
        for (method, path, status) in dual {
            let description = doc["paths"][path][method]["responses"][status]["description"]
                .as_str()
                .unwrap();
            assert!(
                description.contains("ErrorResponse"),
                "{method} {path} {status}: {description}"
            );
        }
    }

    #[test]
    fn documented_closed_sets_match_wire_values() {
        macro_rules! enum_values {
            ($ty:ty, [$($variant:ident),+ $(,)?]) => {{
                fn exhaustive(value: &$ty) {
                    match value {
                        $(<$ty>::$variant => {}),+
                    }
                }
                let values = [$(<$ty>::$variant),+];
                let mut expected = Vec::new();
                for value in values {
                    exhaustive(&value);
                    expected.push(
                        serde_json::to_value(value)
                            .unwrap()
                            .as_str()
                            .unwrap()
                            .to_owned(),
                    );
                }
                expected
            }};
        }
        fn enum_values(doc: &serde_json::Value, schema: &str, field: &str) -> Vec<String> {
            let mut value = &doc["components"]["schemas"][schema]["properties"][field];
            for branch in ["oneOf", "anyOf"] {
                if let Some(items) = value[branch].as_array() {
                    value = items
                        .iter()
                        .find(|item| item.get("enum").is_some() || item.get("$ref").is_some())
                        .unwrap_or_else(|| panic!("{schema}.{field}: {value}"));
                }
            }
            if let Some(reference) = value["$ref"].as_str() {
                value = &doc["components"]["schemas"][reference.rsplit('/').next().unwrap()];
            }
            value["enum"]
                .as_array()
                .unwrap_or_else(|| panic!("{schema}.{field}: missing enum: {value}"))
                .iter()
                .map(|item| item.as_str().unwrap().to_owned())
                .collect()
        }

        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let cases = [
            (
                "MitigationResponse",
                "status",
                enum_values!(
                    crate::domain::MitigationStatus,
                    [Pending, Active, Escalated, Expired, Withdrawn, Rejected]
                ),
            ),
            (
                "MitigationResponse",
                "action_type",
                enum_values!(
                    crate::domain::ActionType,
                    [Police, Discard, Mark, Blackhole]
                ),
            ),
            (
                "MitigationResponse",
                "origin_mode",
                enum_values!(crate::config::OperationMode, [DryRun, Enforced]),
            ),
            (
                "CreateMitigationRequest",
                "action",
                enum_values!(
                    crate::domain::ActionType,
                    [Police, Discard, Mark, Blackhole]
                ),
            ),
            (
                "HealthResponse",
                "mode",
                enum_values!(crate::config::OperationMode, [DryRun, Enforced]),
            ),
            (
                "FlowSpecAdmissionPreview",
                "mode",
                enum_values!(crate::config::OperationMode, [DryRun, Enforced]),
            ),
            (
                "FlowSpecAdmissionPreview",
                "speaker_state",
                enum_values!(crate::api::handlers::FlowSpecSpeakerState, [Unobserved]),
            ),
            (
                "FlowSpecAdmissionCandidate",
                "destination",
                enum_values!(crate::api::handlers::FlowSpecDestinationKind, [Any]),
            ),
            (
                "FlowSpecAdmissionPreview",
                "outcome",
                enum_values!(
                    crate::api::handlers::FlowSpecAdmissionOutcome,
                    [Admissible, Refused, Unavailable]
                ),
            ),
            (
                "LoginResponse",
                "role",
                enum_values!(crate::domain::OperatorRole, [Viewer, Operator, Admin]),
            ),
            (
                "OperatorInfo",
                "role",
                enum_values!(crate::domain::OperatorRole, [Viewer, Operator, Admin]),
            ),
            (
                "Takeover",
                "action",
                enum_values!(crate::config::PlaybookAction, [Police, Discard, Blackhole]),
            ),
            (
                "RouterSessionsHealth",
                "status",
                enum_values!(
                    crate::api::handlers::RouterSessionsStatus,
                    [Observed, NoPeers, Unknown, Error]
                ),
            ),
            (
                "PeerSessionsResponse",
                "status",
                enum_values!(
                    crate::api::handlers::PeerSessionsStatus,
                    [Observed, NoPeers, Unsupported, Error]
                ),
            ),
            (
                "DaemonHealthObservation",
                "status",
                enum_values!(
                    crate::api::handlers::DaemonHealthStatus,
                    [Observed, Error, Unsupported]
                ),
            ),
            (
                "OperationsHealth",
                "status",
                enum_values!(
                    crate::api::handlers::OperationsStatus,
                    [Ok, Degraded, Unknown, NotEvaluated]
                ),
            ),
            (
                "OperationsHealth",
                "reason",
                enum_values!(
                    crate::api::handlers::OperationsReason,
                    [ReadFailed, NotConfirmed, DetectorWaiting]
                ),
            ),
            (
                "OperationsIncident",
                "kind",
                enum_values!(
                    crate::domain::OperationsIncidentKind,
                    [Controller, Detector]
                ),
            ),
            (
                "OperationsIncidentEvent",
                "kind",
                enum_values!(
                    crate::domain::OperationsIncidentKind,
                    [Controller, Detector]
                ),
            ),
            (
                "SourceOnlyVpnRequest",
                "action",
                enum_values!(crate::api::handlers::SourceOnlyAction, [Discard, Police]),
            ),
            (
                "InventoryMatch",
                "status",
                enum_values!(
                    crate::api::handlers::event_preview::InventoryStatus,
                    [Owned, PrefixConflict, Unowned]
                ),
            ),
            (
                "PolicyPreview",
                "kind",
                enum_values!(
                    crate::api::handlers::event_preview::PolicyKind,
                    [Loaded, Draft]
                ),
            ),
            (
                "PolicyPreview",
                "status",
                enum_values!(
                    crate::api::handlers::event_preview::PolicyPreviewStatus,
                    [NotReached, OutgoingOnly, NoMatch, Refused, Selected]
                ),
            ),
            (
                "PolicyPreview",
                "disallowed_protocol",
                enum_values!(
                    crate::api::handlers::event_preview::DisallowedProtocol,
                    [Udp, Tcp]
                ),
            ),
            (
                "ObservedPreview",
                "status",
                enum_values!(
                    crate::api::handlers::event_preview::ObservedPreviewStatus,
                    [Selected, Refused, TooLarge]
                ),
            ),
            (
                "PreviewRule",
                "check",
                enum_values!(
                    crate::api::handlers::event_preview::PreviewCheck,
                    [Passed, Refused, NotRun]
                ),
            ),
            (
                "MatchEntry",
                "result",
                enum_values!(
                    crate::policy::MatchResult,
                    [Observing, Failed, Selected, Shadowed, NotReached]
                ),
            ),
        ];
        for (schema, field, mut expected) in cases {
            let mut actual = enum_values(&doc, schema, field);
            expected.sort();
            actual.sort();
            assert_eq!(actual, expected, "{schema}.{field}");
        }
    }

    #[test]
    fn info_version_comes_from_cargo() {
        assert_eq!(ApiDoc::openapi().info.version, env!("CARGO_PKG_VERSION"));
    }
}
