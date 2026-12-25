use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::net::IpAddr;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum AttackVector {
    UdpFlood,
    SynFlood,
    AckFlood,
    IcmpFlood,
    /// UDP reflection: the event's source ports name the abused service (ADR 028).
    UdpAmplification,
    Unknown,
}

impl AttackVector {
    /// IPv4 protocol mapping retained for existing callers.
    pub fn to_protocol(&self) -> Option<u8> {
        match self {
            Self::UdpFlood | Self::UdpAmplification => Some(17),
            Self::SynFlood | Self::AckFlood => Some(6),
            Self::IcmpFlood => Some(1),
            Self::Unknown => None,
        }
    }

    pub(crate) fn to_protocol_for(self, victim_ip: IpAddr) -> Option<u8> {
        if matches!(self, Self::IcmpFlood) && victim_ip.is_ipv6() {
            Some(58)
        } else {
            self.to_protocol()
        }
    }

    /// Whether an unban for this vector ends a rule of vector `rule`. UDP floods
    /// and amplification are one family, because a ban's vector can fall back
    /// between them. `unknown` ends any. `list_live_by_victim_and_source` has
    /// this rule in SQL too.
    pub(crate) fn unban_selects(self, rule: Self) -> bool {
        let udp = |vector| matches!(vector, Self::UdpFlood | Self::UdpAmplification);
        self == Self::Unknown || self == rule || (udp(self) && udp(rule))
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UdpFlood => "udp_flood",
            Self::SynFlood => "syn_flood",
            Self::AckFlood => "ack_flood",
            Self::IcmpFlood => "icmp_flood",
            Self::UdpAmplification => "udp_amplification",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for AttackVector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for AttackVector {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "udp_flood" => Ok(Self::UdpFlood),
            "syn_flood" => Ok(Self::SynFlood),
            "ack_flood" => Ok(Self::AckFlood),
            "icmp_flood" => Ok(Self::IcmpFlood),
            "udp_amplification" => Ok(Self::UdpAmplification),
            "unknown" => Ok(Self::Unknown),
            _ => Err(format!("unknown vector: {}", s)),
        }
    }
}

fn default_action() -> String {
    "ban".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Incoming,
    Outgoing,
}

impl Direction {
    /// Parse a report direction in any case. Anything else is no direction.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("incoming") {
            Some(Self::Incoming)
        } else if value.eq_ignore_ascii_case("outgoing") {
            Some(Self::Outgoing)
        } else {
            None
        }
    }
}

/// A report's direction. Missing, unrecognized and wrongly typed values mean
/// no direction, so the report keeps its ordinary handling.
pub(crate) fn deserialize_direction<'de, D>(deserializer: D) -> Result<Option<Direction>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(value) => Direction::parse(&value),
        _ => None,
    })
}

/// An outgoing size. Missing, wrongly typed and negative values are stored as
/// missing instead of refusing the report.
pub(crate) fn deserialize_outgoing_size<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(serde_json::Value::deserialize(deserializer)?
        .as_i64()
        .filter(|size| *size >= 0))
}

/// API input for attack events
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AttackEventInput {
    #[serde(default)]
    pub event_id: Option<String>,
    #[serde(deserialize_with = "crate::time::deserialize_report")]
    pub timestamp: Timestamp,
    pub source: String,
    /// Host address, or a canonical CIDR for an opted-in detector prefix event.
    pub victim_ip: String,
    pub vector: AttackVector,
    /// Measured size. A ban refuses a negative one; an unban drops it.
    #[serde(default)]
    pub bps: Option<i64>,
    /// As for `bps`.
    #[serde(default)]
    pub pps: Option<i64>,
    /// With direction present, pps and bps still measure incoming traffic.
    /// Unclear or wrongly typed values mean no direction.
    #[serde(default, deserialize_with = "deserialize_direction")]
    pub direction: Option<Direction>,
    /// Outgoing packets per second. Outgoing sizes never select a rule, so a
    /// wrongly typed or negative value is stored as missing.
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_pps: Option<i64>,
    /// As for `outgoing_pps`.
    #[serde(default, deserialize_with = "deserialize_outgoing_size")]
    pub outgoing_bps: Option<i64>,
    /// Destination ports, stored as sent. Destination-based steps filter by service,
    /// take the first eight distinct eligible ports in report order and split the sorted result
    /// into rules of at most `guardrails.max_ports` ports (default five).
    #[serde(default)]
    pub top_dst_ports: Option<Vec<u16>>,
    /// UDP source ports ranked by descending share by the detector. A ban refuses more than
    /// 64; an unban drops them. Policy uses only ports in the reflector-port library (ADR 028).
    #[serde(default)]
    pub top_src_ports: Option<Vec<u16>>,
    /// Optional detection confidence. A ban refuses one outside 0..=1; an unban drops it.
    #[serde(default)]
    pub confidence: Option<f32>,
    /// Action type: "ban" (default) or "unban"
    #[serde(default = "default_action")]
    pub action: String,
    /// Raw details from detector for forensics
    #[serde(default)]
    pub raw_details: Option<serde_json::Value>,
}

/// Validate detector confidence before ingestion changes any state.
pub(crate) fn validate_confidence(confidence: Option<f32>) -> crate::error::Result<()> {
    if confidence.is_some_and(|value| !value.is_finite() || !(0.0..=1.0).contains(&value)) {
        return Err(crate::error::PrefixdError::InvalidRequest(
            "confidence must be finite and between 0 and 1 inclusive".into(),
        ));
    }
    Ok(())
}

/// Most source ports one event may carry (ADR 028).
pub const MAX_TOP_SRC_PORTS: usize = 64;

/// Refuse an oversized source-port list before ingestion changes any state.
fn validate_top_src_ports(ports: Option<&[u16]>) -> crate::error::Result<()> {
    if ports.is_some_and(|ports| ports.len() > MAX_TOP_SRC_PORTS) {
        return Err(crate::error::PrefixdError::InvalidRequest(format!(
            "top_src_ports accepts at most {MAX_TOP_SRC_PORTS} entries"
        )));
    }
    Ok(())
}

/// Longest source, event ID or reason. A longer ID can exceed PostgreSQL's
/// index entry limit, which a resend can't change. PostgreSQL text and JSONB
/// also refuse NUL, so a resend would fail the same way.
pub(crate) const MAX_STRING_LEN: usize = 1024;

/// Longest customer ID, POP, service ID or interface. One index entry can hold all
/// four, or two of them and a source.
pub(crate) const MAX_NAME_LEN: usize = 255;

pub(crate) fn validate_string_len(
    value: &str,
    field: &str,
    max: usize,
) -> crate::error::Result<()> {
    if value.contains('\0') {
        Err(nul_error(field))
    } else if value.len() > max {
        Err(crate::error::PrefixdError::InvalidRequest(format!(
            "{} exceeds maximum length of {} bytes",
            field, max
        )))
    } else {
        Ok(())
    }
}

/// PostgreSQL stores no NUL in text or JSONB, so a resend would fail again.
pub(crate) fn refuse_nul(field: &str, value: Option<&str>) -> crate::error::Result<()> {
    if value.is_some_and(|value| value.contains('\0')) {
        return Err(nul_error(field));
    }
    Ok(())
}

fn nul_error(field: &str) -> crate::error::PrefixdError {
    crate::error::PrefixdError::InvalidRequest(format!("{field} must not contain a NUL character"))
}

pub(crate) fn validate_source(source: &str) -> crate::error::Result<()> {
    if source.trim().is_empty() {
        return Err(crate::error::PrefixdError::InvalidRequest(
            "source must not be blank".into(),
        ));
    }
    refuse_nul("source", Some(source))
}

pub(crate) fn validate_raw_details(raw: Option<&serde_json::Value>) -> crate::error::Result<()> {
    if raw.is_some_and(has_nul) {
        return Err(nul_error("raw_details"));
    }
    Ok(())
}

fn has_nul(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    match value {
        Value::String(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(has_nul),
        Value::Object(members) => members
            .iter()
            .any(|(key, value)| key.contains('\0') || has_nul(value)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

impl AttackEventInput {
    /// The value checks every ban and unban passes before anything is read or
    /// stored, and which event preview shares. An unban's size, confidence,
    /// source ports and raw payload select no rule, so a bad one is dropped
    /// instead of stopping the withdrawal.
    pub(crate) fn validated(mut self) -> crate::error::Result<Self> {
        validate_source(&self.source)?;
        // An empty or blank ID identifies no attack and is stored as none.
        // Other IDs keep their exact text.
        self.event_id = self.event_id.take().filter(|id| !id.trim().is_empty());
        if let Some(id) = &self.event_id {
            validate_string_len(id, "event_id", MAX_STRING_LEN)?;
            refuse_nul("event_id", Some(id))?;
        }
        // Outgoing sizes never select a rule or a direction: an unclear or
        // negative one is missing rather than a reason to refuse the report.
        self.outgoing_pps = self.outgoing_pps.filter(|size| *size >= 0);
        self.outgoing_bps = self.outgoing_bps.filter(|size| *size >= 0);
        if self.action == "unban" {
            self.bps = self.bps.filter(|bps| *bps >= 0);
            self.pps = self.pps.filter(|pps| *pps >= 0);
            self.confidence = self
                .confidence
                .filter(|value| validate_confidence(Some(*value)).is_ok());
            self.top_src_ports = self
                .top_src_ports
                .filter(|ports| validate_top_src_ports(Some(ports)).is_ok());
            self.raw_details = self.raw_details.filter(|raw| !has_nul(raw));
            return Ok(self);
        }
        validate_confidence(self.confidence)?;
        validate_top_src_ports(self.top_src_ports.as_deref())?;
        for (field, size) in [("bps", self.bps), ("pps", self.pps)] {
            if size.is_some_and(|size| size < 0) {
                return Err(crate::error::PrefixdError::InvalidRequest(format!(
                    "{field} must not be negative"
                )));
            }
        }
        validate_raw_details(self.raw_details.as_ref())?;
        Ok(self)
    }
}

/// Internal event representation
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, ToSchema)]
pub struct AttackEvent {
    pub event_id: Uuid,
    pub external_event_id: Option<String>,
    pub source: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub event_timestamp: Timestamp,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub ingested_at: Timestamp,
    pub victim_ip: String,
    pub vector: String,
    pub protocol: Option<i32>,
    pub bps: Option<i64>,
    pub pps: Option<i64>,
    pub top_dst_ports_json: String,
    /// `None` when the detector sent no source ports; `"[]"` when it sent an empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_src_ports_json: Option<String>,
    pub confidence: Option<f32>,
    pub action: String,
    pub raw_details: Option<serde_json::Value>,
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub outcome: EventOutcomeRecord,
    /// Immutable owner of a current ban; historical admission ownership is unknown.
    /// Event history queries also give the POP that received an unban here.
    #[serde(skip)]
    pub ban_admission_pop: Option<String>,
    /// The original opt-in, read back under the ban admission lock (ADR 045).
    /// Event history queries do not select it.
    #[serde(skip)]
    #[sqlx(default)]
    pub attack_mode: Option<crate::config::OperationMode>,
    /// The customer that had the address when the first report arrived (ADR
    /// 050). Set for a ban before anything can refuse it; a resend keeps it.
    /// Event history queries select none of these three.
    #[serde(skip)]
    #[sqlx(default)]
    pub customer_id: Option<String>,
    /// The outgoing rates of a ban that passes `sends_attack`, whatever its
    /// outcome. Not null means that this address sent an attack.
    #[serde(skip)]
    #[sqlx(default)]
    pub sent_bps: Option<i64>,
    #[serde(skip)]
    #[sqlx(default)]
    pub sent_pps: Option<i64>,
}

/// The one-tenth test, the only place that decides whether an address sent an
/// attack: a detector's explicit `outgoing`, with both incoming rates strictly
/// below a tenth of the outgoing ones. A victim that answers an attack fails it.
pub(crate) fn sends_attack(
    direction: Option<Direction>,
    [pps, bps]: [Option<i64>; 2],
    [out_pps, out_bps]: [Option<i64>; 2],
) -> bool {
    let (Some(Direction::Outgoing), Some(pps), Some(bps), Some(out_pps), Some(out_bps)) =
        (direction, pps, bps, out_pps, out_bps)
    else {
        return false;
    };
    (pps == 0) == (bps == 0)
        && i128::from(pps) * 10 < i128::from(out_pps)
        && i128::from(bps) * 10 < i128::from(out_bps)
}

/// What ingestion did with a stored event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventOutcome {
    /// Created at least one mitigation in enforced mode; later rules may have
    /// been refused. Not proof of speaker acceptance or router enforcement: the
    /// linked mitigation's status and export evidence are authoritative.
    Mitigated,
    /// Only extended mitigations that already existed; as for `Mitigated`, the
    /// linked mitigation is authoritative.
    Extended,
    /// Only blackholes with transit providers that already existed (ADR 029). They
    /// changed in nothing, also not in their end.
    Covered,
    /// Created or extended simulated mitigations in dry-run mode; nothing was announced.
    DryRun,
    /// Every rule was refused by a guardrail.
    GuardrailRejected,
    /// The destination is safelisted.
    Safelisted,
    /// No playbook matched the event.
    NoPlaybook,
    /// The destination is not in the inventory.
    NotOwned,
    /// Recorded in a signal group that has not met its corroboration threshold.
    AwaitingCorroboration,
    /// Refused because another rule, owner or speaker state holds the match.
    Conflict,
    /// The request failed after the event was stored. The linked mitigation's
    /// status is authoritative: withdrawal intent may be retained and reconciled.
    Failed,
    /// A detector unban withdrew the ban's mitigations.
    Withdrawn,
    /// A detector unban found no live mitigation of its source for the
    /// victim, so it withdrew nothing.
    NoActiveMitigation,
    /// A detector unban arrived inside the ban's hold and was deferred to the
    /// mitigation's lowered expiry (ADR 036). Write-once: it stays
    /// `unban_deferred` after the rule is withdrawn; the mitigation's status
    /// is authoritative.
    UnbanDeferred,
    /// A detector unban left every rule it found as it was: another attack still
    /// needs it, or its last writer has no stored end (ADR 045).
    RuleKept,
    /// The detector's matching unban was already stored before admission.
    AttackAlreadyEnded,
    /// Explicit outgoing report with little incoming traffic in both units.
    OutgoingOnly,
    /// A ban received while automatic mitigations were paused at this POP
    /// (ADR 039). It created and extended nothing. Final: a resend after resume
    /// is a duplicate.
    Paused,
    /// Stored before outcomes were recorded, or processing never finished.
    #[default]
    NotRecorded,
}

impl EventOutcome {
    /// Whether the event links rules that its attack holds: created, extended
    /// or already there. `rule_outcomes_sql` is the same list for queries.
    pub fn holds_rules(self) -> bool {
        matches!(
            self,
            Self::Mitigated | Self::Extended | Self::Covered | Self::DryRun
        )
    }

    pub const ALL: [Self; 19] = [
        Self::AttackAlreadyEnded,
        Self::OutgoingOnly,
        Self::Mitigated,
        Self::Extended,
        Self::Covered,
        Self::DryRun,
        Self::GuardrailRejected,
        Self::Safelisted,
        Self::NoPlaybook,
        Self::NotOwned,
        Self::AwaitingCorroboration,
        Self::Conflict,
        Self::Failed,
        Self::Withdrawn,
        Self::NoActiveMitigation,
        Self::UnbanDeferred,
        Self::RuleKept,
        Self::Paused,
        Self::NotRecorded,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mitigated => "mitigated",
            Self::Extended => "extended",
            Self::Covered => "covered",
            Self::DryRun => "dry_run",
            Self::GuardrailRejected => "guardrail_rejected",
            Self::Safelisted => "safelisted",
            Self::NoPlaybook => "no_playbook",
            Self::NotOwned => "not_owned",
            Self::AwaitingCorroboration => "awaiting_corroboration",
            Self::Conflict => "conflict",
            Self::Failed => "failed",
            Self::Withdrawn => "withdrawn",
            Self::NoActiveMitigation => "no_active_mitigation",
            Self::UnbanDeferred => "unban_deferred",
            Self::RuleKept => "rule_kept",
            Self::Paused => "paused",
            Self::AttackAlreadyEnded => "attack_already_ended",
            Self::OutgoingOnly => "outgoing_only",
            Self::NotRecorded => "not_recorded",
        }
    }

    /// The outcome of a refusal, or `None` when the error is not a refusal.
    pub fn of_refusal(error: &crate::error::PrefixdError) -> Option<Self> {
        use crate::error::{GuardrailError, PrefixdError};
        match error {
            PrefixdError::GuardrailViolation(GuardrailError::Safelisted { .. }) => {
                Some(Self::Safelisted)
            }
            PrefixdError::GuardrailViolation(_) | PrefixdError::UnsupportedFlowSpecScope { .. } => {
                Some(Self::GuardrailRejected)
            }
            PrefixdError::Conflict { .. }
            | PrefixdError::RetiredAtAdmission(_)
            | PrefixdError::PendingWithdrawal { .. }
            | PrefixdError::InjectionOwnerMismatch { .. } => Some(Self::Conflict),
            _ => None,
        }
    }
}

impl std::str::FromStr for EventOutcome {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == value)
            .ok_or(())
    }
}

/// NULL is an event from before outcomes were recorded. A value this version
/// does not know, such as one a newer controller wrote, also reads as
/// `not_recorded` rather than failing the whole listing.
impl From<Option<String>> for EventOutcome {
    fn from(value: Option<String>) -> Self {
        value
            .and_then(|value| value.parse().ok())
            .unwrap_or_default()
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Gaps in destination rule admission, not an observation of router enforcement.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PortCoverage {
    /// Distinct eligible destinations beyond the policy cap, in detector order.
    pub omitted: Vec<u16>,
    /// Distinct ports in refused chunks, in detector order.
    pub refused: Vec<u16>,
    /// Distinct ports with an unknown admission result after a server error,
    /// in detector order. The rule may exist.
    pub unknown: Vec<u16>,
    /// True when Port 0 was reported (fragments or unknown ports) and the
    /// evaluated rules match destination ports, which cannot cover non-first fragments.
    #[serde(default, skip_serializing_if = "is_false")]
    pub port_zero_reported: bool,
}

/// The persisted outcome of an event. Final outcomes are write-once; a failed
/// ban can recover. Mitigation IDs are committed with admission, before its RPC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, FromRow, ToSchema)]
pub struct EventOutcomeRecord {
    #[sqlx(try_from = "Option<String>")]
    #[serde(default)]
    pub outcome: EventOutcome,
    /// Refusals, partial coverage, or an extension under a different playbook.
    /// Internal errors are summarized, never quoted.
    #[serde(default)]
    pub outcome_reason: Option<String>,
    /// Mitigations the event created, extended or withdrew.
    #[serde(default)]
    pub outcome_mitigation_ids: Vec<Uuid>,
    /// Mitigations an unban left as they were: another attack still needs them,
    /// or their last writer has no stored end (ADR 045). Omitted when there are
    /// none.
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_mitigation_ids: Vec<Uuid>,
    /// Null if destination admission was not recorded, including historical events.
    #[sqlx(json(nullable))]
    #[serde(default)]
    pub port_coverage: Option<Box<PortCoverage>>,
    /// Rules this answer refused, stored only for an attack (ADR 045).
    #[sqlx(skip)]
    #[serde(skip)]
    pub rules_refused: u16,
}

impl EventOutcomeRecord {
    pub fn new(outcome: EventOutcome, reason: Option<String>, mitigation_ids: Vec<Uuid>) -> Self {
        Self {
            outcome,
            outcome_reason: reason,
            outcome_mitigation_ids: mitigation_ids,
            kept_mitigation_ids: Vec::new(),
            port_coverage: None,
            rules_refused: 0,
        }
    }

    /// The outcome of an error after the event was stored. A client error's
    /// message is already returned to the caller and names the guardrail or
    /// setting to change; a server error is summarized so storage or speaker
    /// details never reach the event list.
    pub fn from_error(error: &crate::error::PrefixdError, mitigation_ids: Vec<Uuid>) -> Self {
        let status = error.status_code();
        let reason = if status.is_server_error() {
            format!(
                "{} {}; see controller logs",
                status.as_u16(),
                status.canonical_reason().unwrap_or("error")
            )
        } else {
            error.to_string()
        };
        Self::new(
            EventOutcome::of_refusal(error).unwrap_or(EventOutcome::Failed),
            Some(reason),
            mitigation_ids,
        )
    }
}

impl AttackEvent {
    pub(crate) fn recoverable(&self) -> bool {
        matches!(
            self.outcome.outcome,
            EventOutcome::NotRecorded | EventOutcome::Failed
        ) && self.outcome.outcome_mitigation_ids.is_empty()
    }

    pub(crate) fn already_ended(&mut self) {
        self.attack_mode = None;
        self.outcome = EventOutcomeRecord::new(
            EventOutcome::AttackAlreadyEnded,
            Some("matching unban already received".into()),
            Vec::new(),
        );
    }

    pub fn from_input(input: AttackEventInput) -> Self {
        let sent = input.action != "unban"
            && sends_attack(
                input.direction,
                [input.pps, input.bps],
                [input.outgoing_pps, input.outgoing_bps],
            );
        // Every route builds its event here, so every stored victim has one
        // spelling. An invalid value is kept for the caller's validation to refuse.
        let victim_ip = crate::domain::canonical_destination(&input.victim_ip)
            .unwrap_or_else(|_| input.victim_ip.clone());
        let protocol = crate::domain::parse_flowspec_destination(&victim_ip)
            .ok()
            .and_then(|destination| input.vector.to_protocol_for(destination.addr()))
            .map(i32::from);
        // As sent: policy sorts and deduplicates the ports of the rule.
        let ports = input.top_dst_ports.unwrap_or_default();
        // Never trust detector metadata for a later unban, even on legacy inputs.
        let mut raw = input.raw_details;
        if let Some(serde_json::Value::Object(fields)) = &mut raw {
            fields.remove("_prefixd");
        }
        if let Some(direction) = input.direction {
            let mut details = match raw {
                Some(value @ serde_json::Value::Object(_)) => value,
                value => serde_json::json!({"payload": value}),
            };
            details["_prefixd"] = serde_json::json!({
                "direction": direction,
                "outgoing_pps": input.outgoing_pps,
                "outgoing_bps": input.outgoing_bps,
            });
            raw = Some(details);
        }

        Self {
            event_id: Uuid::new_v4(),
            external_event_id: input.event_id,
            source: input.source,
            event_timestamp: input.timestamp,
            ingested_at: Timestamp::now(),
            victim_ip,
            vector: input.vector.to_string(),
            protocol,
            bps: input.bps,
            pps: input.pps,
            top_dst_ports_json: serde_json::to_string(&ports).unwrap_or_default(),
            top_src_ports_json: input
                .top_src_ports
                .as_ref()
                .map(|ports| serde_json::to_string(ports).unwrap_or_default()),
            confidence: input.confidence,
            action: input.action,
            raw_details: raw,
            outcome: EventOutcomeRecord::default(),
            ban_admission_pop: None,
            attack_mode: None,
            customer_id: None,
            sent_bps: input.outgoing_bps.filter(|_| sent),
            sent_pps: input.outgoing_pps.filter(|_| sent),
        }
    }

    /// Only for a fresh, normalized ban. Never reclassify a stored retry.
    pub(crate) fn outgoing_only(&self) -> Option<String> {
        let (pps, bps, out_pps, out_bps) = (self.pps?, self.bps?, self.sent_pps?, self.sent_bps?);
        Some(format!(
            "incoming {pps} pps, {bps} bps; outgoing {out_pps} pps, {out_bps} bps"
        ))
    }

    pub fn top_dst_ports(&self) -> Vec<u16> {
        serde_json::from_str(&self.top_dst_ports_json).unwrap_or_default()
    }

    pub fn top_src_ports(&self) -> Vec<u16> {
        self.top_src_ports_json
            .as_deref()
            .and_then(|json| serde_json::from_str(json).ok())
            .unwrap_or_default()
    }

    pub fn attack_vector(&self) -> AttackVector {
        self.vector.parse().unwrap_or(AttackVector::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_accepts_optional_boundaries_and_rejects_nonfinite_or_outside_values() {
        for value in [None, Some(0.0), Some(-0.0), Some(1.0), Some(0.5)] {
            assert!(validate_confidence(value).is_ok(), "{value:?}");
        }
        for value in [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -f32::EPSILON,
            1.0 + f32::EPSILON,
        ] {
            let error = validate_confidence(Some(value)).unwrap_err();
            assert!(matches!(
                error,
                crate::error::PrefixdError::InvalidRequest(_)
            ));
            assert_eq!(error.status_code(), axum::http::StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn outgoing_only_needs_two_complete_strict_comparisons() {
        use serde_json::json;
        let sample = json!({"timestamp":"2026-12-22T00:00:00Z","source":"test",
            "victim_ip":"203.0.113.10","vector":"syn_flood","direction":"outgoing",
            "pps":99,"bps":999,"outgoing_pps":1000,"outgoing_bps":10000});
        let check = |v| {
            AttackEvent::from_input(serde_json::from_value(v).unwrap())
                .outgoing_only()
                .is_some()
        };
        assert!(check(sample.clone()));
        for field in ["direction", "pps", "bps", "outgoing_pps", "outgoing_bps"] {
            let mut v = sample.clone();
            v.as_object_mut().unwrap().remove(field);
            assert!(!check(v), "{field}");
        }
        for (field, n) in [
            ("pps", 100),
            ("bps", 1000),
            ("pps", 0),
            ("bps", 0),
            ("outgoing_pps", 0),
            ("outgoing_bps", 0),
            ("pps", i64::MAX),
            ("bps", i64::MAX),
        ] {
            let mut v = sample.clone();
            v[field] = json!(n);
            assert!(!check(v), "{field}={n}");
        }
        let mut v = sample;
        v["pps"] = json!(0);
        v["bps"] = json!(0);
        assert!(check(v.clone()));
        v["outgoing_pps"] = json!(i64::MAX);
        v["outgoing_bps"] = json!(i64::MAX);
        v["pps"] = json!(i64::MAX / 10);
        v["bps"] = json!(i64::MAX / 10);
        assert!(check(v.clone()));
        v["direction"] = json!("incoming");
        assert!(!check(v));
    }

    #[test]
    fn outcomes_round_trip_and_server_errors_are_summarized() {
        use crate::error::{ConflictCause, GuardrailError, PrefixdError};
        for outcome in EventOutcome::ALL {
            assert_eq!(outcome.as_str().parse::<EventOutcome>(), Ok(outcome));
            assert_eq!(
                serde_json::to_value(outcome).unwrap(),
                serde_json::json!(outcome.as_str())
            );
            assert_eq!(EventOutcome::from(Some(outcome.as_str().into())), outcome);
        }
        // NULL from before the migration, and a value a newer controller wrote.
        assert_eq!(EventOutcome::from(None), EventOutcome::NotRecorded);
        assert_eq!(
            EventOutcome::from(Some("future_outcome".into())),
            EventOutcome::NotRecorded
        );
        assert!("Mitigated".parse::<EventOutcome>().is_err());

        let record = |error: PrefixdError| EventOutcomeRecord::from_error(&error, Vec::new());
        let safelisted = record(PrefixdError::GuardrailViolation(
            GuardrailError::Safelisted {
                ip: "203.0.113.10".into(),
            },
        ));
        assert_eq!(safelisted.outcome, EventOutcome::Safelisted);
        assert_eq!(
            safelisted.outcome_reason.as_deref(),
            Some("guardrail violation: IP 203.0.113.10 is safelisted")
        );
        let quota = record(PrefixdError::GuardrailViolation(
            GuardrailError::QuotaExceeded {
                quota_type: "customer".into(),
                current: 5,
                max: 5,
            },
        ));
        assert_eq!(quota.outcome, EventOutcome::GuardrailRejected);
        assert_eq!(
            record(PrefixdError::conflict(
                ConflictCause::DryRunOwner,
                "owned by a dry-run simulation",
            ))
            .outcome,
            EventOutcome::Conflict
        );
        // Server-side details never reach the event list.
        let failed = record(PrefixdError::Internal(
            "postgres://prefixd:secret@db/prefixd unreachable".into(),
        ));
        assert_eq!(failed.outcome, EventOutcome::Failed);
        assert_eq!(
            failed.outcome_reason.as_deref(),
            Some("500 Internal Server Error; see controller logs")
        );
        assert_eq!(
            record(PrefixdError::ShuttingDown).outcome_reason.as_deref(),
            Some("503 Service Unavailable; see controller logs")
        );
    }

    #[test]
    fn event_protocol_tracks_victim_address_family() {
        for (vector, v4_protocol, v6_protocol) in [
            (AttackVector::UdpFlood, Some(17), Some(17)),
            (AttackVector::SynFlood, Some(6), Some(6)),
            (AttackVector::AckFlood, Some(6), Some(6)),
            (AttackVector::IcmpFlood, Some(1), Some(58)),
            (AttackVector::UdpAmplification, Some(17), Some(17)),
            (AttackVector::Unknown, None, None),
        ] {
            assert_eq!(vector.to_protocol(), v4_protocol);
            for (victim_ip, protocol) in [
                ("203.0.113.10", v4_protocol),
                ("2001:db8::10", v6_protocol),
                ("2001:0DB8:0000:0000:0000:0000:0000:0010", v6_protocol),
            ] {
                let input = serde_json::from_value(serde_json::json!({
                    "timestamp": "2026-10-17T00:00:00Z",
                    "source": "family-test", "victim_ip": victim_ip, "vector": vector,
                }))
                .unwrap();
                let event = AttackEvent::from_input(input);
                assert_eq!(
                    event.protocol,
                    protocol.map(i32::from),
                    "{vector} {victim_ip}"
                );
            }
        }
    }

    #[test]
    fn top_src_ports_keeps_absent_apart_from_empty_and_is_bounded() {
        let input = |ports: serde_json::Value| -> AttackEventInput {
            serde_json::from_value(serde_json::json!({
                "timestamp": "2026-10-19T00:00:00Z", "source": "test",
                "victim_ip": "203.0.113.10", "vector": "udp_amplification",
                "top_src_ports": ports,
            }))
            .unwrap()
        };
        let absent = AttackEvent::from_input(input(serde_json::Value::Null));
        assert_eq!(absent.top_src_ports_json, None);
        assert!(absent.top_src_ports().is_empty());
        let empty = AttackEvent::from_input(input(serde_json::json!([])));
        assert_eq!(empty.top_src_ports_json.as_deref(), Some("[]"));
        // Stored in the detector's rank order.
        let ranked = AttackEvent::from_input(input(serde_json::json!([123, 53])));
        assert_eq!(ranked.top_src_ports_json.as_deref(), Some("[123,53]"));
        assert_eq!(ranked.top_src_ports(), [123, 53]);
        assert_eq!(ranked.attack_vector(), AttackVector::UdpAmplification);
        assert_eq!(ranked.protocol, Some(17));
        // Events without the key serialize as before.
        assert!(
            serde_json::to_value(&absent)
                .unwrap()
                .get("top_src_ports_json")
                .is_none()
        );

        let ports: Vec<u16> = (1..=65).collect();
        assert!(validate_top_src_ports(None).is_ok());
        assert!(validate_top_src_ports(Some(&ports[..64])).is_ok());
        let error = validate_top_src_ports(Some(&ports)).unwrap_err();
        assert_eq!(error.status_code(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn empty_event_id_is_none_and_other_ids_keep_their_text() {
        let validate = |id: serde_json::Value| {
            let input: AttackEventInput = serde_json::from_value(serde_json::json!({
                "event_id": id, "timestamp": "2026-12-21T00:00:00Z", "source": "test",
                "victim_ip": "203.0.113.10", "vector": "udp_flood",
            }))
            .unwrap();
            input.validated().unwrap().event_id
        };
        for id in ["", " ", "\t\n"] {
            assert_eq!(validate(serde_json::json!(id)), None, "{id:?}");
        }
        for id in ["a", " a ", "  0  "] {
            assert_eq!(
                validate(serde_json::json!(id)),
                Some(id.to_string()),
                "{id:?}"
            );
        }
        assert_eq!(validate(serde_json::Value::Null), None);
    }
}
