//! A single ban against loaded or draft playbooks. No admission, repository or speaker calls.
use super::configuration::{check_playbooks, validation_failed};
use super::*;
use crate::api::error::decode_unique;
use crate::config::{Playbook, Playbooks, present};
use crate::correlation::PlaybookCorrelationOverride;
use crate::domain::{AttackVector, OperatorRole, deserialize_direction, deserialize_outgoing_size};
use crate::policy::{self, Attempt};
use axum::{
    extract::{FromRequest, Request},
    http::header,
    middleware::Next,
    response::Response,
};
use tokio::time::{Duration, Instant};

/// Over the whole answer, the observing playbooks' rules included.
const MAX_RULES: usize = 256;
const NOTICE: &str = "Policy and current checks only. Ingest checks again.";

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct PreviewRequest {
    event: SampleBan,
    policy: PreviewPolicy,
}

/// The playbooks to test: the loaded ones, or a complete replacement in order.
#[derive(Deserialize, ToSchema)]
#[serde(try_from = "PolicyInput", tag = "kind", rename_all = "snake_case")]
enum PreviewPolicy {
    Loaded {},
    /// The same shape and checks as `PUT /v1/config/playbooks`.
    Draft {
        #[schema(max_items = 256)]
        playbooks: Vec<Playbook>,
    },
}

/// Decoded as a plain struct because a tagged enum loses the path of an error
/// inside a playbook.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    kind: PolicyKind,
    #[serde(default, deserialize_with = "present")]
    playbooks: Option<Vec<Playbook>>,
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyKind {
    Loaded,
    Draft,
}

impl TryFrom<PolicyInput> for PreviewPolicy {
    type Error = &'static str;

    /// Never falls back: a draft without playbooks is not a request for the loaded ones.
    fn try_from(input: PolicyInput) -> Result<Self, Self::Error> {
        match (input.kind, input.playbooks) {
            (PolicyKind::Loaded, None) => Ok(Self::Loaded {}),
            (PolicyKind::Loaded, Some(_)) => Err("unknown field `playbooks`"),
            (PolicyKind::Draft, Some(playbooks)) => Ok(Self::Draft { playbooks }),
            (PolicyKind::Draft, None) => Err("missing field `playbooks`"),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SampleBan {
    source: String,
    victim_ip: String,
    vector: AttackVector,
    #[serde(default, deserialize_with = "present")]
    pps: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    bps: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_direction")]
    direction: Option<crate::domain::Direction>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    outgoing_pps: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    outgoing_bps: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    #[schema(max_items = 256)]
    top_dst_ports: Option<Vec<u16>>,
    #[serde(default, deserialize_with = "present")]
    #[schema(max_items = 64)]
    top_src_ports: Option<Vec<u16>>,
    #[serde(default, deserialize_with = "present")]
    confidence: Option<f32>,
}

impl SampleBan {
    /// Ingest's checks and messages, without the network a destination error names.
    fn normalize(self) -> crate::error::Result<AttackEvent> {
        use crate::domain::{DestinationError, parse_flowspec_destination};
        let refuse = |message: String| Err(PrefixdError::InvalidRequest(message));
        validate_string_len(&self.source, "source", MAX_STRING_LEN)?;
        match parse_flowspec_destination(&self.victim_ip) {
            Err(DestinationError::HostBits { .. }) => {
                return refuse("victim_ip: destination has nonzero host bits".into());
            }
            Err(error @ DestinationError::Invalid) => {
                return refuse(format!("victim_ip: {error}"));
            }
            Ok(_) if validate_event_destination(&self.victim_ip).is_err() => {
                return refuse(
                    "victim_ip: destination is an IPv4-mapped IPv6 prefix; use the IPv4 prefix"
                        .into(),
                );
            }
            Ok(_) => {}
        }
        validate_string_len(&self.victim_ip, "victim_ip", 64)?;
        let count = |ports: &Option<Vec<u16>>| ports.as_ref().map_or(0, Vec::len);
        if count(&self.top_dst_ports) + count(&self.top_src_ports) > 256 {
            return refuse("a preview accepts at most 256 ports combined".into());
        }
        let input = AttackEventInput {
            source: self.source,
            victim_ip: self.victim_ip,
            vector: self.vector,
            bps: self.bps,
            pps: self.pps,
            direction: self.direction,
            outgoing_pps: self.outgoing_pps,
            outgoing_bps: self.outgoing_bps,
            confidence: self.confidence,
            top_src_ports: self.top_src_ports,
            top_dst_ports: self.top_dst_ports,
            action: "ban".into(),
            timestamp: Timestamp::now(),
            event_id: None,
            raw_details: None,
        };
        Ok(AttackEvent::from_input(input.validated()?))
    }
}

#[derive(Serialize, ToSchema)]
struct EventPreview {
    notice: &'static str,
    pop: String,
    mode: &'static str,
    read_at: Timestamp,
    /// Content hash of the playbooks that were tested.
    playbooks_version: String,
    inventory: InventoryMatch,
    policy: PolicyPreview,
    not_checked: &'static [&'static str],
}

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InventoryStatus {
    Owned,
    PrefixConflict,
    Unowned,
}

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyPreviewStatus {
    NotReached,
    OutgoingOnly,
    NoMatch,
    Refused,
    Selected,
}

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DisallowedProtocol {
    Udp,
    Tcp,
}

#[derive(Serialize, ToSchema)]
struct InventoryMatch {
    #[schema(value_type = InventoryStatus)]
    status: &'static str,
    customer_id: Option<String>,
    service_id: Option<String>,
}

#[derive(Default, Serialize, ToSchema)]
struct PolicyPreview {
    /// `loaded` or `draft`: the playbooks that were tested.
    #[schema(value_type = PolicyKind)]
    kind: &'static str,
    #[schema(value_type = PolicyPreviewStatus)]
    status: &'static str,
    attempts: Vec<Attempt>,
    rules: Vec<PreviewRule>,
    /// Allowed destination ports beyond the limit of eight, in sample order.
    omitted_dst_ports: Vec<u16>,
    /// The sample's destination ports that the service's `allowed_ports` in the
    /// inventory removed, sorted. Empty when the playbook step does not use them.
    disallowed_dst_ports: Vec<u16>,
    /// `udp` or `tcp`: the `allowed_ports` list that removed them. Null when the list is empty.
    #[schema(value_type = Option<DisallowedProtocol>)]
    disallowed_protocol: Option<&'static str>,
    /// Port 0 was reported (fragments or unknown ports) and the rules match
    /// destination ports, which cannot cover non-first fragments.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    port_zero_reported: bool,
    correlation_enabled: bool,
    corroborating_only: bool,
    thresholds: Option<PlaybookCorrelationOverride>,
    /// Why the sample was refused, or matched nothing, before any rule was checked.
    code: Option<ApiErrorCode>,
    /// Observing playbooks that would answer the sample if they alone were
    /// switched to enforce. They select nothing here or in ingest.
    observed: Vec<ObservedPreview>,
}

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ObservedPreviewStatus {
    Selected,
    Refused,
    TooLarge,
}

#[allow(
    dead_code,
    reason = "documentation-only schema enum for hand-built string fields"
)]
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PreviewCheck {
    Passed,
    Refused,
    NotRun,
}

#[derive(Serialize, ToSchema)]
struct ObservedPreview {
    playbook: String,
    /// `selected`, `refused`, or `too_large` when its rules would take the whole
    /// answer over the limit; its rules are then left out.
    #[schema(value_type = ObservedPreviewStatus)]
    status: &'static str,
    /// Why policy refused the sample before it made a rule.
    code: Option<ApiErrorCode>,
    thresholds: PlaybookCorrelationOverride,
    rules: Vec<PreviewRule>,
    omitted_dst_ports: Vec<u16>,
    /// Port 0 was reported (fragments or unknown ports) to the observing
    /// playbook and its destination-port rules cannot cover non-first fragments.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    port_zero_reported: bool,
}

fn thresholds(
    correlation: &crate::correlation::CorrelationConfig,
    gate: Option<&PlaybookCorrelationOverride>,
) -> PlaybookCorrelationOverride {
    PlaybookCorrelationOverride {
        min_sources: Some(correlation.effective_min_sources(gate)),
        confidence_threshold: Some(correlation.effective_confidence_threshold(gate)),
        confidence_decay_half_life_seconds: Some(correlation.effective_decay_half_life(gate)),
    }
}

fn check_rules(
    settings: &crate::config::Settings,
    event: &AttackEvent,
    decision: policy::PolicyDecision,
) -> Vec<PreviewRule> {
    let checks = policy::check_candidates(settings, event, &decision)
        .into_iter()
        .map(|code| (if code.is_some() { "refused" } else { "passed" }, code))
        .collect();
    preview_rules(decision, checks)
}

fn preview_rules(
    decision: policy::PolicyDecision,
    checks: Vec<(&'static str, Option<ApiErrorCode>)>,
) -> Vec<PreviewRule> {
    let rule = |(selected, (check, code)): (policy::SelectedIntent, _)| {
        let intent = selected.intent;
        PreviewRule {
            selection: selected.selection,
            match_criteria: intent.match_criteria,
            action_type: intent.action_type,
            rate_bps: intent.action_params.rate_bps,
            ttl_seconds: intent.ttl_seconds,
            // Admission ends an unban hold at the rule's expiry.
            unban_hold_seconds: intent.unban_hold_seconds.min(intent.ttl_seconds),
            check,
            code,
        }
    };
    decision.intents.into_iter().zip(checks).map(rule).collect()
}

fn version(data: &impl Serialize) -> crate::error::Result<String> {
    use sha2::{Digest, Sha256};
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(data)?)))
}

#[derive(Serialize, ToSchema)]
struct PreviewRule {
    selection: PolicySelection,
    match_criteria: MatchCriteria,
    action_type: ActionType,
    rate_bps: Option<u64>,
    ttl_seconds: u32,
    unban_hold_seconds: u32,
    /// `passed`, `refused` or `not_run`. Configuration checks for a new rule
    /// only: ingest may still extend an existing rule whose check is `refused`.
    #[schema(value_type = PreviewCheck)]
    check: &'static str,
    /// Why a new rule would be refused. One refused rule of a prefix event
    /// refuses them all. An existing rule may still be extended.
    code: Option<ApiErrorCode>,
}

pub(crate) async fn deadline(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let until = Instant::now() + Duration::from_secs(5);
    let Ok(epoch) = state.fence.epoch() else {
        return AppError(PrefixdError::Standby).into_response();
    };
    let Ok(mut response) =
        tokio::time::timeout_at(until, crate::auth::inspection(next.run(request))).await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if Instant::now() >= until
        || state.is_shutting_down()
        || state.fence.ensure_epoch(epoch).is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    response.headers_mut().remove(header::SET_COOKIE);
    response
}

/// Explain one sample ban against the loaded playbooks or a draft. Nothing is saved. Policy and current checks only. Ingest checks again.
#[utoipa::path(post, path = "/v1/events/preview", tag = "events", request_body = PreviewRequest,
    responses(
        (status = 200, description = "Policy and current checks only. Ingest checks again.", body = EventPreview),
        (status = 400, description = "Invalid sample, a draft that a playbook save would refuse, or preview limit exceeded"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operator access to this POP required"),
        (status = 413, description = "Body too large"),
        (status = 415, description = "The body must be application/json"),
        (status = 429, description = "Preview busy or rate limited; see Retry-After"),
        (status = 503, description = "Controller, snapshot or authentication unavailable, or deadline elapsed")
    )
)]
pub(crate) async fn preview_event(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    request: Request,
) -> Result<Response, StatusCode> {
    require_role(&principal, OperatorRole::Operator)?;
    let Ok(_permit) = state.event_preview_slots.try_acquire() else {
        return Ok(crate::api::ratelimit::rate_limited(1, true));
    };
    let raw = match Json::<Box<serde_json::value::RawValue>>::from_request(request, &state).await {
        Ok(Json(raw)) => raw,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    let response = match report(&state, raw.get()).await {
        Ok(report) => Json(report).into_response(),
        Err(Failure::Invalid(errors)) => validation_failed(errors),
        Err(Failure::Unavailable) => return Err(StatusCode::SERVICE_UNAVAILABLE),
    };
    use axum::body::HttpBody;
    if response.body().size_hint().lower() > 1024 * 1024 {
        return Ok(validation_failed(vec!["preview exceeds 1 MiB".into()]));
    }
    Ok(response)
}

enum Failure {
    Invalid(Vec<String>),
    Unavailable,
}

impl From<PrefixdError> for Failure {
    fn from(error: PrefixdError) -> Self {
        match error {
            PrefixdError::InvalidRequest(message) => Self::Invalid(vec![message]),
            _ => Self::Unavailable,
        }
    }
}

async fn report(state: &AppState, body: &str) -> Result<EventPreview, Failure> {
    let request: PreviewRequest = decode_unique(body).map_err(|reason| {
        // A playbook save has no `policy` wrapper; name the same field it would.
        let reason = match reason.strip_prefix("policy.") {
            Some(path) if path.starts_with("playbooks") => path.to_owned(),
            _ => reason,
        };
        Failure::Invalid(vec![reason])
    })?;
    let event = request.event.normalize()?;
    let draft = match request.policy {
        PreviewPolicy::Loaded {} => None,
        PreviewPolicy::Draft { playbooks } => {
            let mut draft = Playbooks { playbooks };
            check_count(&draft)?;
            let (errors, _warnings) = check_playbooks(state, &draft).await;
            if !errors.is_empty() {
                return Err(Failure::Invalid(errors));
            }
            draft.normalize_modes();
            Some(draft)
        }
    };
    Ok(explain(state, event, draft).await?)
}

fn check_count(books: &Playbooks) -> crate::error::Result<()> {
    if books.playbooks.len() > 256 {
        return Err(PrefixdError::InvalidRequest(
            "preview exceeds 256 playbooks".into(),
        ));
    }
    Ok(())
}

async fn explain(
    state: &AppState,
    event: AttackEvent,
    draft: Option<Playbooks>,
) -> crate::error::Result<EventPreview> {
    let kind = if draft.is_some() { "draft" } else { "loaded" };
    let settings = &state.settings;
    let destination = validate_event_destination(&event.victim_ip)?;
    let prefix = EventScope::for_destination(&destination) == EventScope::Prefix;
    let read_at = Timestamp::now();
    let (books, correlation, corroborating_only, context, owned) = {
        // Hold the loaded list's guard until correlation and inventory are read too.
        let (books, _loaded) = match draft {
            Some(draft) => (draft, None),
            None => {
                let loaded = state.playbooks.read().await;
                check_count(&loaded)?;
                (loaded.value.clone(), Some(loaded))
            }
        };
        let correlation = state.correlation_config.read().await;
        let inventory = state.inventory.read().await;
        let (context, owned) =
            policy::resolve_inventory(&inventory, &destination, &event.victim_ip)?;
        let corroborating_only =
            correlation.source_mode(&event.source) == crate::correlation::SourceMode::Corroborating;
        // Don't copy the adapter list or the source map to compute three thresholds.
        let defaults = crate::correlation::CorrelationConfig {
            enabled: correlation.enabled,
            min_sources: correlation.min_sources,
            confidence_threshold: correlation.confidence_threshold,
            confidence_decay_half_life_seconds: correlation.confidence_decay_half_life_seconds,
            ..Default::default()
        };
        (books, defaults, corroborating_only, context, owned)
    };
    let inventory = InventoryMatch {
        status: if owned {
            "owned"
        } else if prefix {
            "prefix_conflict"
        } else {
            "unowned"
        },
        customer_id: context.as_ref().map(|c| c.customer_id.clone()),
        service_id: context.as_ref().and_then(|c| c.service_id.clone()),
    };
    let mut report = EventPreview {
        notice: NOTICE,
        pop: settings.pop.clone(),
        mode: settings.mode.as_str(),
        read_at,
        playbooks_version: version(&books)?,
        inventory,
        policy: PolicyPreview {
            kind,
            status: "not_reached",
            correlation_enabled: correlation.enabled,
            corroborating_only,
            ..Default::default()
        },
        not_checked: &[
            "quotas",
            "safelist",
            "pause",
            "existing_rules",
            "pending_rules",
            "diversions",
            "correlation_group",
            "detector_credentials",
            "adapter_mapping",
            "duplicates",
            "speaker",
            "router",
        ],
    };
    let policy = &mut report.policy;
    if corroborating_only {
        policy.code = Some(ApiErrorCode::ValidationFailed);
        return Ok(report);
    }
    if prefix
        && let Err(error) =
            crate::guardrails::check_detector_prefix(&settings.guardrails, &event.source)
    {
        policy.code = Some(error.code());
        return Ok(report);
    }
    if (!prefix || owned) && event.outgoing_only().is_some() {
        policy.status = "outgoing_only";
        return Ok(report);
    }
    if !owned {
        // Ingest refuses the prefix as invalid and records the host as not owned.
        policy.code = Some(if prefix {
            ApiErrorCode::ValidationFailed
        } else {
            ApiErrorCode::NotOwned
        });
        return Ok(report);
    }
    let engine = PolicyEngine::for_detector(books.clone(), settings);
    let result = engine.evaluate_with_trace(&event, context.as_ref(), Some(&mut policy.attempts));
    if let Some(disallowed) = policy.attempts.last_mut().and_then(|a| a.disallowed.take()) {
        policy.disallowed_dst_ports = disallowed.ports;
        policy.disallowed_protocol = Some(disallowed.protocol);
    }
    if let Some(n) = policy.attempts.last().and_then(|a| a.selected) {
        policy.thresholds = Some(thresholds(&correlation, engine.selected_gate(n)));
    }
    // The real result comes first: a trial gets only the room it leaves.
    let mut room = MAX_RULES
        - result
            .as_ref()
            .map_or(0, |d| d.intents.len())
            .min(MAX_RULES);
    for found in policy::observe(&books, settings, &event, context.as_ref()) {
        let mut observed = ObservedPreview {
            playbook: found.playbook.name.clone(),
            status: "refused",
            code: None,
            thresholds: thresholds(&correlation, found.playbook.correlation.as_ref()),
            rules: Vec::new(),
            omitted_dst_ports: Vec::new(),
            port_zero_reported: false,
        };
        match found.result {
            Ok(mut decision) if decision.intents.len() <= room => {
                room -= decision.intents.len();
                observed.status = "selected";
                observed.omitted_dst_ports = std::mem::take(&mut decision.omitted_dst_ports);
                observed.port_zero_reported = decision.port_zero_reported;
                observed.rules = check_rules(settings, &event, decision);
            }
            result if result.is_ok() || found.too_large => observed.status = "too_large",
            result => observed.code = result.err().map(|error| error.code()),
        }
        policy.observed.push(observed);
    }
    let mut decision = match result {
        Ok(d) => d,
        Err(e @ PrefixdError::InvalidRequest(_)) => return Err(e),
        Err(e) => {
            policy.status = if matches!(e, PrefixdError::NoPlaybookFound(_)) {
                "no_match"
            } else {
                "refused"
            };
            policy.code = Some(e.code());
            return Ok(report);
        }
    };
    let scoped = policy::apply_default_scope(settings, &event, Some(&mut decision));
    policy.omitted_dst_ports = std::mem::take(&mut decision.omitted_dst_ports);
    policy.port_zero_reported = decision.port_zero_reported;
    policy.rules = match scoped {
        Ok(_) => {
            policy.status = "selected";
            check_rules(settings, &event, decision)
        }
        Err(error) => {
            policy.status = "refused";
            policy.code = Some(error.code());
            let checks = vec![("not_run", None); decision.intents.len()];
            preview_rules(decision, checks)
        }
    };
    Ok(report)
}
