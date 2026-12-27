mod discord;
mod ending;
mod generic;
mod not_owned;
mod opsgenie;
mod pagerduty;
#[cfg(test)]
mod redirect_text_tests;
mod slack;
mod teams;
mod telegram;
#[cfg(test)]
mod timestamp_tests;
mod unprotected;

pub(crate) use ending::{EndingWarning, EndingWindow};
pub(crate) use unprotected::{Diverted, UnprotectedWindow};

use crate::domain::{AttackEvent, Mitigation, WithdrawalRequest};
use crate::observability::{ActorType, CreationActor};
use anyhow::Result;
use futures_util::future::join_all;
use prometheus::CounterVec;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tracing::Instrument;

pub static ALERTS_SENT: LazyLock<CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "prefixd_alerts_sent_total",
        "Total webhook alerts sent",
        &["destination", "status"]
    )
    .unwrap()
});

pub static ALERTS_DROPPED: LazyLock<CounterVec> = LazyLock::new(|| {
    prometheus::register_counter_vec!(
        "prefixd_alerts_dropped_total",
        "Total webhook alert deliveries dropped because a destination queue was full",
        &["destination"]
    )
    .unwrap()
});

/// Maximum in-flight alert deliveries across all destinations. Each configured
/// destination gets its own semaphore with `max(1, 64 / destinations)` permits,
/// so an overloaded destination cannot take another destination's capacity.
/// A delivery makes at most three attempts with a 10-second HTTP timeout and
/// 2 s then 4 s backoff, bounding one delivery at about 36 seconds; provider
/// confirmation actions add their own bounded time.
const MAX_IN_FLIGHT_ALERT_DELIVERIES: usize = 64;

const DELIVERY_DROPPED: &str = "alert destination queue is full; delivery dropped";

fn destination_limits(destination_count: usize) -> Vec<Arc<Semaphore>> {
    let permits = (MAX_IN_FLIGHT_ALERT_DELIVERIES / destination_count.max(1)).max(1);
    (0..destination_count)
        .map(|_| Arc::new(Semaphore::new(permits)))
        .collect()
}

/// Removed escalation event name. It is refused in alert filters and
/// notification mutes, and omitted when stored preferences are read.
pub(crate) const REMOVED_ESCALATED_EVENT: &str = "mitigation.escalated";

const OPERATIONS_FILTER_ERROR: &str = "operational incidents are not filter events; remove it from `events` and set `operations: true` on each destination that should receive `operations.degraded` and `operations.recovered`";

const REMOVED_ESCALATED_FILTER_ERROR: &str = "`mitigation.escalated` was removed; list the events to keep or remove the destination. An empty destination list inherits the global filter; an empty global list matches all events";

/// Guidance when a saved notification preference still mutes the removed
/// escalation event.
pub(crate) const REMOVED_ESCALATED_MUTE_ERROR: &str =
    "`mitigation.escalated` was removed; remove it from `muted_events`";

/// Alert event types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventType {
    #[serde(rename = "mitigation.created")]
    MitigationCreated,
    #[serde(rename = "mitigation.withdrawn")]
    MitigationWithdrawn,
    #[serde(rename = "mitigation.expired")]
    MitigationExpired,
    /// A ban skipped because the detector reported it as outgoing only.
    #[serde(rename = "event.outgoing_only")]
    OutgoingOnly,
    /// A stored ban for an address outside the customer inventory.
    #[serde(rename = "event.not_owned")]
    NotOwned,
    /// Open attacks of one customer without a rule, or with one refused.
    #[serde(rename = "attack.unprotected")]
    AttackUnprotected,
    /// A live rule of an open attack close to its automatic stop.
    #[serde(rename = "attack.ending")]
    AttackEnding,
    // Never emitted: prefixd sends no configuration-reload or guardrail alert.
    // Kept so stored destination filters and notification mutes that list them
    // still parse; the editor and preferences no longer offer them.
    #[serde(rename = "config.reloaded")]
    ConfigReloaded,
    #[serde(rename = "guardrail.rejected")]
    GuardrailRejected,
    // The dashboard's test alert. It bypasses every event filter and never
    // deserializes, so `events: [test]` is refused instead of loading as a
    // filter that matches no real event and silently mutes the destination.
    #[serde(rename = "test", skip_deserializing)]
    Test,
    // Operational incidents. A destination receives them only with
    // `operations: true`; they never deserialize, so listing them in `events`
    // is refused with guidance instead of acting as a second opt-in.
    #[serde(rename = "operations.degraded", skip_deserializing)]
    OperationsDegraded,
    #[serde(rename = "operations.recovered", skip_deserializing)]
    OperationsRecovered,
}

impl AlertEventType {
    /// Values a destination filter or notification mute may hold. Test is
    /// absent: it is not an event an operator routes. The removed
    /// `mitigation.escalated` is absent and refused with guidance.
    pub const ALL: &[AlertEventType] = &[
        Self::MitigationCreated,
        Self::MitigationWithdrawn,
        Self::MitigationExpired,
        Self::OutgoingOnly,
        Self::NotOwned,
        Self::AttackUnprotected,
        Self::AttackEnding,
        Self::ConfigReloaded,
        Self::GuardrailRejected,
    ];

    /// Values accepted when validating preferences.
    pub const ALL_STRINGS: &[&str] = &[
        "mitigation.created",
        "mitigation.withdrawn",
        "mitigation.expired",
        "event.outgoing_only",
        "event.not_owned",
        "attack.unprotected",
        "attack.ending",
        "config.reloaded",
        "guardrail.rejected",
    ];
}

impl std::fmt::Display for AlertEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MitigationCreated => write!(f, "mitigation.created"),
            Self::MitigationWithdrawn => write!(f, "mitigation.withdrawn"),
            Self::MitigationExpired => write!(f, "mitigation.expired"),
            Self::OutgoingOnly => write!(f, "event.outgoing_only"),
            Self::NotOwned => write!(f, "event.not_owned"),
            Self::AttackUnprotected => write!(f, "attack.unprotected"),
            Self::AttackEnding => write!(f, "attack.ending"),
            Self::ConfigReloaded => write!(f, "config.reloaded"),
            Self::GuardrailRejected => write!(f, "guardrail.rejected"),
            Self::Test => write!(f, "test"),
            Self::OperationsDegraded => write!(f, "{}", crate::domain::OPERATIONS_DEGRADED),
            Self::OperationsRecovered => write!(f, "{}", crate::domain::OPERATIONS_RECOVERED),
        }
    }
}

/// Alert severity
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub fn color_hex(&self) -> u32 {
        match self {
            Self::Info => 0x36a64f,
            Self::Warning => 0xff9900,
            Self::Critical => 0xff0000,
        }
    }

    pub fn color_str(&self) -> &'static str {
        match self {
            Self::Info => "#36a64f",
            Self::Warning => "#ff9900",
            Self::Critical => "#ff0000",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// Alert payload sent to all destinations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub event_type: AlertEventType,
    pub severity: AlertSeverity,
    pub title: String,
    pub message: String,
    pub source: String,
    pub timestamp: jiff::Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitigation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub victim_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pop: Option<String>,
    /// True for a mitigation that recorded a dry-run origin and was never
    /// announced, so every consumer can tell simulation from enforcement.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Provider incident key for operations and detector warnings.
    /// Lifecycle alerts use the mitigation ID instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// Operations incident class (`controller` or `detector`); absent on non-operations alerts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_kind: Option<crate::domain::OperationsIncidentKind>,
    /// Operational cause codes, such as `withdrawal_pending`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<String>,
    /// Each cause in plain words, in the order of `causes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes_text: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_at: Option<jiff::Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<jiff::Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    /// Controller router-session detail for destination-specific escaping of
    /// speaker-provided peer descriptions. Not serialized into generic webhooks.
    #[serde(skip)]
    router_session_news: Option<crate::domain::RouterSessionNews>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Alert {
    pub fn mitigation_created(m: &Mitigation, actor: &CreationActor) -> Self {
        // The bound source identifies a detector, not its submitting credential.
        let (kind, name) = match actor {
            CreationActor::Operator(id) => (ActorType::Operator, id),
            CreationActor::Detector { source, .. } => (ActorType::Detector, source),
        };
        Self::lifecycle(
            m,
            AlertEventType::MitigationCreated,
            AlertSeverity::Warning,
            "Mitigation Created",
            format!(
                "{} mitigation for {} ({}) in {}",
                m.action_type, m.victim_ip, m.vector, m.pop
            ),
            kind,
            name,
        )
    }

    pub fn mitigation_ended(m: &Mitigation, request: &WithdrawalRequest) -> Self {
        let (kind, name) = match &request.detector_source {
            Some(source) => (ActorType::Detector, source),
            None => (
                ActorType::from_recorded(&request.actor_type),
                &request.actor,
            ),
        };
        let (event, title, message) = if request.is_expiry() {
            (
                AlertEventType::MitigationExpired,
                "Mitigation Expired",
                format!("TTL expired for {} ({})", m.victim_ip, m.vector),
            )
        } else {
            (
                AlertEventType::MitigationWithdrawn,
                "Mitigation Withdrawn",
                format!("Withdrawn {} for {}", m.action_type, m.victim_ip),
            )
        };
        Self::lifecycle(m, event, AlertSeverity::Info, title, message, kind, name)
    }

    fn lifecycle(
        m: &Mitigation,
        event_type: AlertEventType,
        severity: AlertSeverity,
        title: &str,
        message: String,
        kind: ActorType,
        name: &str,
    ) -> Self {
        Self {
            event_type,
            severity,
            title: title.into(),
            message,
            actor_type: Some(kind.as_str().into()),
            actor_id: Some(actor_name(name)),
            mitigation_id: Some(m.mitigation_id.to_string()),
            victim_ip: Some(m.victim_ip.clone()),
            customer_id: m.customer_id.clone(),
            vector: Some(m.vector.to_string()),
            action_type: Some(m.action_type.to_string()),
            pop: Some(m.pop.clone()),
            ..Self::empty()
        }
        .mark_dry_run(m.is_dry_run_origin())
    }

    fn actor(&self) -> Option<(&str, &str)> {
        Some((self.actor_id.as_deref()?, self.actor_type.as_deref()?))
    }

    /// Marks a simulated mitigation in the title and text as well as the
    /// structured field, so an operator reading chat, a page or a webhook
    /// cannot mistake it for an announced rule.
    fn mark_dry_run(mut self, dry_run: bool) -> Self {
        if dry_run {
            self.dry_run = true;
            self.title = format!("Dry Run: {}", self.title);
            self.message = format!("{} — dry run, not announced", self.message);
        }
        self
    }

    /// A ban skipped as outgoing only, with the stored reason that names both
    /// incoming and outgoing rates. Some detectors, such as FastNetMon
    /// Community, report the host once and stay silent until its ban ends, so
    /// the alert asks for a person to look at the host; PagerDuty and Opsgenie
    /// key the incident by the event ID and leave it open for a person to
    /// close.
    pub fn outgoing_only(event: &AttackEvent, reason: &str) -> Self {
        let reason = reason.trim_end_matches('.');
        Self {
            event_type: AlertEventType::OutgoingOnly,
            severity: AlertSeverity::Warning,
            title: "Outgoing-only Report".into(),
            message: format!(
                "Outgoing-only report from {} for {}: {reason}. Some detectors, such as FastNetMon Community, report this host once and stay silent until its ban ends, so a later incoming attack may go unreported.",
                event.source, event.victim_ip
            ),
            victim_ip: Some(event.victim_ip.clone()),
            incident_id: Some(event.event_id.to_string()),
            ..Self::empty()
        }
    }

    pub fn test_alert() -> Self {
        Self {
            event_type: AlertEventType::Test,
            severity: AlertSeverity::Info,
            title: "Test Alert".into(),
            message: "This is a test alert from prefixd".into(),
            source: "prefixd".into(),
            timestamp: jiff::Timestamp::now(),
            mitigation_id: Some(format!("prefixd-test-{}", uuid::Uuid::new_v4())),
            victim_ip: Some("203.0.113.1".into()),
            customer_id: Some("test_customer".into()),
            vector: Some("udp_flood".into()),
            action_type: Some("discard".into()),
            pop: Some("test".into()),
            dry_run: false,
            ..Self::empty()
        }
    }

    fn empty() -> Self {
        Self {
            event_type: AlertEventType::Test,
            severity: AlertSeverity::Info,
            title: String::new(),
            message: String::new(),
            source: "prefixd".into(),
            timestamp: jiff::Timestamp::now(),
            mitigation_id: None,
            victim_ip: None,
            customer_id: None,
            vector: None,
            action_type: None,
            pop: None,
            dry_run: false,
            incident_id: None,
            incident_kind: None,
            causes: Vec::new(),
            causes_text: Vec::new(),
            opened_at: None,
            resolved_at: None,
            actor_type: None,
            actor_id: None,
            router_session_news: None,
        }
    }

    /// `operations.degraded` for an open incident (warning), or
    /// `operations.recovered` for a resolved one (info).
    pub fn operations_incident(
        incident: &crate::domain::OperationsIncident,
        detectors: &crate::domain::DetectorNews,
        router_sessions: &crate::domain::RouterSessionNews,
    ) -> Self {
        let causes_text: Vec<String> = incident
            .causes
            .iter()
            .map(|cause| crate::domain::operations_cause_text(cause).to_string())
            .collect();
        let no_news = crate::domain::DetectorNews::default();
        let detectors = if incident.kind == crate::domain::OperationsIncidentKind::Detector {
            detectors
        } else {
            &no_news
        };
        let sanitized_router_sessions =
            if incident.kind == crate::domain::OperationsIncidentKind::Controller {
                Some(crate::domain::RouterSessionNews {
                    down: router_sessions
                        .down
                        .iter()
                        .map(|peer| crate::domain::RouterSessionDownPeer {
                            peer_address: peer.peer_address.clone(),
                            down_state: peer.down_state.clone(),
                            description: crate::domain::sanitize_peer_description(
                                peer.description.as_deref(),
                            ),
                        })
                        .collect(),
                    established_again: router_sessions.established_again,
                    disabled: router_sessions.disabled,
                    removed: router_sessions.removed,
                    untracked_clearance: router_sessions.untracked_clearance,
                })
            } else {
                None
            };
        let router_suffix = match (incident.resolved_at, sanitized_router_sessions.as_ref()) {
            (None, Some(news)) => {
                news.degraded_text(&incident.pop, &incident.causes, str::to_owned)
            }
            (Some(_), Some(news)) => news.recovered_text(&incident.pop),
            (_, None) => String::new(),
        };
        let (event_type, severity, title, message) = match incident.resolved_at {
            None => (
                AlertEventType::OperationsDegraded,
                AlertSeverity::Warning,
                "Operations Degraded",
                format!(
                    "Operations degraded at {}: {}{}{}",
                    incident.pop,
                    causes_text.join(", "),
                    detectors.degraded_text(&incident.causes),
                    router_suffix,
                ),
            ),
            Some(_) => (
                AlertEventType::OperationsRecovered,
                AlertSeverity::Info,
                "Operations Recovered",
                if causes_text.is_empty() {
                    format!(
                        "Operations recovered at {}{}{}",
                        incident.pop,
                        detectors.recovered_text(),
                        router_suffix,
                    )
                } else {
                    format!(
                        "Operations recovered at {}: {}{}{}",
                        incident.pop,
                        causes_text.join(", "),
                        detectors.recovered_text(),
                        router_suffix,
                    )
                },
            ),
        };
        Self {
            event_type,
            severity,
            title: title.into(),
            message,
            pop: Some(incident.pop.clone()),
            incident_id: Some(incident.incident_id.to_string()),
            incident_kind: Some(incident.kind),
            causes: incident.causes.clone(),
            causes_text,
            opened_at: Some(incident.opened_at),
            resolved_at: incident.resolved_at,
            router_session_news: sanitized_router_sessions,
            ..Self::empty()
        }
    }

    /// Alert message with any speaker-provided peer descriptions passed through
    /// `escape_description`. Returns `self.message` unchanged when no peer
    /// descriptions are present.
    pub(crate) fn message_with_escaped_descriptions(
        &self,
        escape_description: impl FnMut(&str) -> String,
    ) -> std::borrow::Cow<'_, str> {
        let Some(news) = self
            .router_session_news
            .as_ref()
            .filter(|news| news.has_descriptions())
        else {
            return std::borrow::Cow::Borrowed(&self.message);
        };
        let Some(pop) = self.pop.as_deref() else {
            return std::borrow::Cow::Borrowed(&self.message);
        };
        if self.resolved_at.is_some()
            || !self
                .causes
                .iter()
                .any(|cause| cause == crate::domain::CAUSE_ROUTER_SESSION_DOWN)
        {
            return std::borrow::Cow::Borrowed(&self.message);
        }
        std::borrow::Cow::Owned(format!(
            "Operations degraded at {pop}: {}{}",
            self.causes_text.join(", "),
            news.degraded_text(pop, &self.causes, escape_description)
        ))
    }

    pub(crate) fn has_untrusted_text(&self) -> bool {
        self.actor().is_some()
            || self
                .router_session_news
                .as_ref()
                .is_some_and(crate::domain::RouterSessionNews::has_descriptions)
    }

    /// PagerDuty deduplication key and Opsgenie alias.
    fn incident_key(&self) -> Option<&str> {
        self.incident_id
            .as_deref()
            .or(self.mitigation_id.as_deref())
    }

    /// Whether this alert closes the provider incident its trigger opened.
    fn resolves(&self) -> bool {
        matches!(
            self.event_type,
            AlertEventType::MitigationWithdrawn
                | AlertEventType::MitigationExpired
                | AlertEventType::OperationsRecovered
        )
    }
}

/// A failed delivery attempt and whether another attempt may succeed.
#[derive(Debug)]
pub(crate) struct Failure {
    pub error: String,
    pub retry: bool,
}

impl Failure {
    /// A failure that another attempt with the same input cannot fix.
    fn permanent(error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            retry: false,
        }
    }
}

/// A non-success HTTP status. Only 5xx and 429 may succeed on another attempt;
/// any other rejection is deterministic. Never read or echo an untrusted
/// platform error body: it may contain credentials, signed URLs, terminal
/// controls, or arbitrarily large content. A redirect is never followed and
/// its error names neither the configured URL nor the Location header.
fn platform_failure(platform: &str, status: reqwest::StatusCode) -> Failure {
    if status.is_redirection() {
        return Failure::permanent(format!(
            "{platform} answered with a redirect (HTTP {}); configure the final URL for this destination",
            status.as_u16()
        ));
    }
    Failure {
        error: format!(
            "{platform} returned HTTP {} (response body omitted)",
            status.as_u16()
        ),
        retry: status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS,
    }
}

/// Cut text to at most `limit` UTF-8 bytes without splitting a character.
fn clip_to_limit(text: &str, limit: usize) -> &str {
    &text[..text.floor_char_boundary(limit)]
}

/// A request that never produced a response, which another attempt may fix.
/// The URL can hold a secret, so it is dropped from the cause.
fn request_failure(what: &str, error: reqwest::Error) -> Failure {
    Failure {
        error: format!("{what} request failed: {}", error.without_url()),
        retry: true,
    }
}

/// Configuration for a single alert destination. Each secret is given inline
/// or through its `*_env` key, which names an environment variable read when
/// an alert is sent. Configuration never holds the variable's value.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum DestinationConfig {
    Slack {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        webhook_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        webhook_url_env: Option<String>,
        /// Legacy only: an app's incoming webhook always posts to the channel
        /// it was created for and ignores this. Kept in the payload for older
        /// custom integrations that still read it.
        #[serde(default)]
        channel: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<AlertEventType>,
        /// Receive `operations.degraded` and `operations.recovered`.
        #[serde(default, skip_serializing_if = "is_false")]
        operations: bool,
    },
    Discord {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        webhook_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        webhook_url_env: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<AlertEventType>,
        /// Receive `operations.degraded` and `operations.recovered`.
        #[serde(default, skip_serializing_if = "is_false")]
        operations: bool,
    },
    Teams {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        webhook_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        webhook_url_env: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<AlertEventType>,
        /// Receive `operations.degraded` and `operations.recovered`.
        #[serde(default, skip_serializing_if = "is_false")]
        operations: bool,
    },
    Telegram {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        bot_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bot_token_env: Option<String>,
        chat_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<AlertEventType>,
        /// Receive `operations.degraded` and `operations.recovered`.
        #[serde(default, skip_serializing_if = "is_false")]
        operations: bool,
    },
    Pagerduty {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        routing_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        routing_key_env: Option<String>,
        #[serde(default = "default_pagerduty_url")]
        events_url: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<AlertEventType>,
        /// Receive `operations.degraded` and `operations.recovered`.
        #[serde(default, skip_serializing_if = "is_false")]
        operations: bool,
    },
    Opsgenie {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        api_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_key_env: Option<String>,
        #[serde(default = "default_opsgenie_region")]
        region: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<AlertEventType>,
        /// Receive `operations.degraded` and `operations.recovered`.
        #[serde(default, skip_serializing_if = "is_false")]
        operations: bool,
    },
    Generic {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url_env: Option<String>,
        #[serde(default)]
        secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_env: Option<String>,
        #[serde(default)]
        headers: HashMap<String, String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<AlertEventType>,
        /// Receive `operations.degraded` and `operations.recovered`.
        #[serde(default, skip_serializing_if = "is_false")]
        operations: bool,
    },
}

/// API wire representation of an alert destination on `/v1/config/alerting`.
///
/// `GET /v1/config/alerting` populates `saved_index` with each destination's
/// 0-based position in the saved list at that `revision`. `PUT /v1/config/alerting`
/// reads it back to resolve `"***"` secrets and kept `*_env` bindings without
/// guessing by channel, region, URL or uniqueness. Never written to or accepted
/// from `alerting.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ApiAlertDestination {
    /// 0-based position of this destination in the saved list at the requested
    /// `revision`. Required on `PUT` whenever a secret field is `"***"` or a
    /// `*_env` key is kept; omit for new destinations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_index: Option<usize>,
    #[serde(flatten)]
    pub destination: DestinationConfig,
}

impl std::fmt::Debug for DestinationConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DestinationConfig")
            .field("type", &self.destination_type())
            .finish_non_exhaustive()
    }
}

/// Keys each destination type accepts beside the `type` discriminator. A typo
/// outside them is reported, not applied. `unknown_destination_keys_track_the_variants`
/// keeps this table equal to what serde serializes for every variant.
const DESTINATION_KEYS: [(&str, &[&str]); 7] = [
    (
        "slack",
        &[
            "webhook_url",
            "webhook_url_env",
            "channel",
            "events",
            "operations",
        ],
    ),
    (
        "discord",
        &["webhook_url", "webhook_url_env", "events", "operations"],
    ),
    (
        "teams",
        &["webhook_url", "webhook_url_env", "events", "operations"],
    ),
    (
        "telegram",
        &[
            "bot_token",
            "bot_token_env",
            "chat_id",
            "events",
            "operations",
        ],
    ),
    (
        "pagerduty",
        &[
            "routing_key",
            "routing_key_env",
            "events_url",
            "events",
            "operations",
        ],
    ),
    (
        "opsgenie",
        &["api_key", "api_key_env", "region", "events", "operations"],
    ),
    (
        "generic",
        &[
            "url",
            "url_env",
            "secret",
            "secret_env",
            "headers",
            "events",
            "operations",
        ],
    ),
];

/// The keys of each alert destination, read without values. Keys this release
/// ignores, such as `destinations[0].chanel`, are reported by path:
/// `DestinationConfig` is internally tagged, so serde_ignored cannot see its
/// variant fields, and the known keys come from [`DESTINATION_KEYS`].
#[derive(Debug, Default, Deserialize)]
pub(crate) struct DestinationKeys {
    #[serde(default)]
    destinations: Vec<crate::config::TaggedKeys>,
}

impl DestinationKeys {
    /// API-only keys (`saved_index`) that are never accepted from configuration files.
    pub(crate) fn refused_api_keys(&self, prefix: &str) -> Vec<String> {
        self.destinations
            .iter()
            .enumerate()
            .filter(|(_, destination)| destination.has_key("saved_index"))
            .map(|(index, _)| {
                format!(
                    "{prefix}destinations[{index}].saved_index: saved_index is an API-only position field and is not accepted in configuration files"
                )
            })
            .collect()
    }

    pub(crate) fn unknown(&self) -> Vec<String> {
        self.destinations
            .iter()
            .enumerate()
            .flat_map(|(index, destination)| {
                crate::config::unknown_tagged_keys(
                    destination,
                    &format!("destinations[{index}]"),
                    &DESTINATION_KEYS,
                )
            })
            .collect()
    }
}

fn default_pagerduty_url() -> String {
    "https://events.pagerduty.com/v2/enqueue".into()
}

fn default_opsgenie_region() -> String {
    "us".into()
}

/// Every configured destination type tag, in the same order as
/// `destination_type`.
pub const DESTINATION_TYPES: &[&str] = &[
    "slack",
    "discord",
    "teams",
    "telegram",
    "pagerduty",
    "opsgenie",
    "generic",
];

impl DestinationConfig {
    pub fn destination_type(&self) -> &'static str {
        match self {
            Self::Slack { .. } => "slack",
            Self::Discord { .. } => "discord",
            Self::Teams { .. } => "teams",
            Self::Telegram { .. } => "telegram",
            Self::Pagerduty { .. } => "pagerduty",
            Self::Opsgenie { .. } => "opsgenie",
            Self::Generic { .. } => "generic",
        }
    }

    pub fn events(&self) -> &[AlertEventType] {
        match self {
            Self::Slack { events, .. }
            | Self::Discord { events, .. }
            | Self::Teams { events, .. }
            | Self::Telegram { events, .. }
            | Self::Pagerduty { events, .. }
            | Self::Opsgenie { events, .. }
            | Self::Generic { events, .. } => events,
        }
    }

    /// Whether this destination opted in to operational incident alerts.
    pub fn operations(&self) -> bool {
        match self {
            Self::Slack { operations, .. }
            | Self::Discord { operations, .. }
            | Self::Teams { operations, .. }
            | Self::Telegram { operations, .. }
            | Self::Pagerduty { operations, .. }
            | Self::Opsgenie { operations, .. }
            | Self::Generic { operations, .. } => *operations,
        }
    }

    /// Each secret's field name, inline value and `*_env` variable name.
    fn secrets(&self) -> Vec<(&'static str, Option<&str>, Option<&str>)> {
        match self {
            Self::Slack {
                webhook_url,
                webhook_url_env,
                ..
            }
            | Self::Discord {
                webhook_url,
                webhook_url_env,
                ..
            }
            | Self::Teams {
                webhook_url,
                webhook_url_env,
                ..
            } => vec![("webhook_url", Some(webhook_url), webhook_url_env.as_deref())],
            Self::Telegram {
                bot_token,
                bot_token_env,
                ..
            } => vec![("bot_token", Some(bot_token), bot_token_env.as_deref())],
            Self::Pagerduty {
                routing_key,
                routing_key_env,
                ..
            } => vec![("routing_key", Some(routing_key), routing_key_env.as_deref())],
            Self::Opsgenie {
                api_key,
                api_key_env,
                ..
            } => vec![("api_key", Some(api_key), api_key_env.as_deref())],
            Self::Generic {
                url,
                url_env,
                secret,
                secret_env,
                ..
            } => vec![
                ("url", Some(url), url_env.as_deref()),
                ("secret", secret.as_deref(), secret_env.as_deref()),
            ],
        }
    }

    /// Errors for `*_env` keys, naming the key and variable but never a value.
    fn env_errors(&self, ctx: &str) -> Vec<String> {
        let mut errors = Vec::new();
        for (field, value, env) in self.secrets() {
            let Some(env) = env else { continue };
            if value.is_some_and(|value| !value.is_empty()) {
                errors.push(format!(
                    "{ctx}: set {field} or {field}_env, not both; edit alerting.yaml"
                ));
            } else if std::env::var(env).unwrap_or_default().is_empty() {
                errors.push(format!(
                    "{ctx}: {field}_env names environment variable '{env}', which is not set or empty"
                ));
            }
        }
        errors
    }

    /// What this destination's `*_env` keys are bound to: its type, each
    /// variable name, and the non-secret field that picks where a value is
    /// sent. `None` without `*_env` keys.
    fn env_binding(&self) -> Option<serde_json::Value> {
        let envs: Vec<_> = self
            .secrets()
            .into_iter()
            .filter_map(|(field, _, env)| env.map(|env| (field, env)))
            .collect();
        if envs.is_empty() {
            return None;
        }
        let target = match self {
            Self::Telegram { chat_id, .. } => chat_id.as_str(),
            Self::Pagerduty { events_url, .. } => events_url,
            Self::Opsgenie { region, .. } => region,
            Self::Generic {
                url, url_env: None, ..
            } => url,
            // The variable is itself the destination URL.
            _ => "",
        };
        Some(serde_json::json!([self.destination_type(), envs, target]))
    }

    /// Whether this running destination has `binding`. A redacted inline
    /// generic URL stands for this destination's own URL, which the redacted
    /// merge then restores, so the variable still goes where it went before.
    fn binds(&self, binding: &serde_json::Value) -> bool {
        let Some(mut own) = self.env_binding() else {
            return false;
        };
        if binding[2] == REDACTED && matches!(self, Self::Generic { url_env: None, .. }) {
            own[2] = REDACTED.into();
        }
        own == *binding
    }

    /// A redacted `***` beside a `*_env` key stands for the variable, so it is
    /// cleared instead of inherited from the running destination.
    fn clear_env_sentinels(&mut self) {
        fn clear(value: &mut String, env: &Option<String>) {
            if env.is_some() && value == REDACTED {
                value.clear();
            }
        }
        match self {
            Self::Slack {
                webhook_url,
                webhook_url_env,
                ..
            }
            | Self::Discord {
                webhook_url,
                webhook_url_env,
                ..
            }
            | Self::Teams {
                webhook_url,
                webhook_url_env,
                ..
            } => clear(webhook_url, webhook_url_env),
            Self::Telegram {
                bot_token,
                bot_token_env,
                ..
            } => clear(bot_token, bot_token_env),
            Self::Pagerduty {
                routing_key,
                routing_key_env,
                ..
            } => clear(routing_key, routing_key_env),
            Self::Opsgenie {
                api_key,
                api_key_env,
                ..
            } => clear(api_key, api_key_env),
            Self::Generic {
                url,
                url_env,
                secret,
                secret_env,
                ..
            } => {
                clear(url, url_env);
                if secret_env.is_some() && secret.as_deref() == Some(REDACTED) {
                    *secret = None;
                }
            }
        }
    }

    /// Whether this destination carries any redacted `"***"` inline secret or
    /// header value (after `clear_env_sentinels` has run).
    fn has_redacted_secrets(&self) -> bool {
        match self {
            Self::Slack {
                webhook_url,
                webhook_url_env,
                ..
            }
            | Self::Discord {
                webhook_url,
                webhook_url_env,
                ..
            }
            | Self::Teams {
                webhook_url,
                webhook_url_env,
                ..
            } => webhook_url_env.is_none() && webhook_url == REDACTED,
            Self::Telegram {
                bot_token,
                bot_token_env,
                ..
            } => bot_token_env.is_none() && bot_token == REDACTED,
            Self::Pagerduty {
                routing_key,
                routing_key_env,
                ..
            } => routing_key_env.is_none() && routing_key == REDACTED,
            Self::Opsgenie {
                api_key,
                api_key_env,
                ..
            } => api_key_env.is_none() && api_key == REDACTED,
            Self::Generic {
                url,
                url_env,
                secret,
                secret_env,
                headers,
                ..
            } => {
                (url_env.is_none() && url == REDACTED)
                    || (secret_env.is_none() && secret.as_deref() == Some(REDACTED))
                    || headers.values().any(|value| value == REDACTED)
            }
        }
    }

    /// Primary secret field name for refusal messages matching the dashboard's
    /// field error patterns.
    fn primary_redacted_field(&self) -> &'static str {
        match self {
            Self::Slack { .. } | Self::Discord { .. } | Self::Teams { .. } => "webhook_url",
            Self::Telegram { .. } => "bot_token",
            Self::Pagerduty { .. } => "routing_key",
            Self::Opsgenie { .. } => "api_key",
            Self::Generic {
                url,
                url_env,
                secret,
                secret_env,
                ..
            } => {
                if url_env.is_none() && url == REDACTED {
                    "url"
                } else if secret_env.is_none() && secret.as_deref() == Some(REDACTED) {
                    "secret"
                } else {
                    "headers"
                }
            }
        }
    }

    /// Return a redacted copy for API exposure, tagged with its 0-based
    /// position in the saved list so `PUT` can identify it unambiguously.
    pub fn redacted_at(&self, saved_index: usize) -> serde_json::Value {
        let mut obj = self.redacted();
        obj["saved_index"] = saved_index.into();
        obj
    }

    /// Return a redacted copy for API exposure
    pub fn redacted(&self) -> serde_json::Value {
        let events = self.events();
        let events_value: serde_json::Value = if events.is_empty() {
            serde_json::Value::Array(vec![])
        } else {
            serde_json::to_value(events).unwrap_or_default()
        };
        let mut obj = match self {
            Self::Slack { channel, .. } => serde_json::json!({
                "type": "slack",
                "webhook_url": "***",
                "channel": channel,
            }),
            Self::Discord { .. } => serde_json::json!({
                "type": "discord",
                "webhook_url": "***",
            }),
            Self::Teams { .. } => serde_json::json!({
                "type": "teams",
                "webhook_url": "***",
            }),
            Self::Telegram { chat_id, .. } => serde_json::json!({
                "type": "telegram",
                "bot_token": "***",
                "chat_id": chat_id,
            }),
            Self::Pagerduty { events_url, .. } => serde_json::json!({
                "type": "pagerduty",
                "routing_key": "***",
                "events_url": events_url,
            }),
            Self::Opsgenie { region, .. } => serde_json::json!({
                "type": "opsgenie",
                "api_key": "***",
                "region": region,
            }),
            Self::Generic {
                url: _, headers, ..
            } => {
                let redacted_headers: HashMap<_, _> = headers
                    .keys()
                    .cloned()
                    .map(|k| (k, "***".to_string()))
                    .collect();
                serde_json::json!({
                    "type": "generic",
                    "url": "***",
                    "secret": "***",
                    "headers": redacted_headers,
                })
            }
        };
        // Variable names are not secret; show where each value comes from.
        for (field, _, env) in self.secrets() {
            if let Some(env) = env {
                obj[format!("{field}_env")] = env.into();
            }
        }
        if !events.is_empty() {
            obj["events"] = events_value;
        }
        if self.operations() {
            obj["operations"] = true.into();
        }
        obj
    }
}

const REDACTED: &str = "***";

/// Top-level alerting config
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AlertingConfig {
    #[serde(default)]
    pub destinations: Vec<DestinationConfig>,
    #[serde(default)]
    pub events: Vec<AlertEventType>,
}

impl AlertingConfig {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        Ok(Self::load_with_unknown_keys(path)?.0)
    }

    /// [`AlertingConfig::load`], also returning the keys the document contains
    /// but this release ignores. Startup warns about each of them.
    pub fn load_with_unknown_keys<P: AsRef<Path>>(path: P) -> Result<(Self, Vec<String>)> {
        let config = Self::from_yaml(&std::fs::read_to_string(path)?)?;
        let errors = config.0.load_errors();
        anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok(config)
    }

    /// Parse an alerting document and collect its unknown keys. The secret and
    /// placeholder checks stay separate ([`AlertingConfig::load_errors`]) so
    /// `--check` can report every error.
    pub fn from_yaml(content: &str) -> Result<(Self, Vec<String>)> {
        let (config, mut unknown_keys) = match crate::config::parse_secret_yaml(content) {
            Ok(parsed) => parsed,
            Err(error) => {
                // The typed parser's destination error can lose the inner
                // field path; recover the actionable path without echoing
                // values, and otherwise preserve the secret-redacted error.
                if let Ok(document) = crate::config::parse_yaml::<serde_json::Value>(content) {
                    let errors = Self::refused_event_errors(&document);
                    anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
                }
                return Err(error);
            }
        };
        if let Ok(probe) = crate::config::parse_yaml::<DestinationKeys>(content) {
            let refused = probe.refused_api_keys("");
            anyhow::ensure!(refused.is_empty(), "{}", refused.join("; "));
            unknown_keys.extend(probe.unknown());
        }
        Ok((config, unknown_keys))
    }

    /// `${VAR}` placeholders, missing secrets and unusable `*_env` keys, which
    /// startup and reload refuse. Messages name keys and variables, never values.
    pub fn load_errors(&self) -> Vec<String> {
        let mut errors = self.placeholder_errors();
        errors.extend(self.secret_errors());
        errors
    }

    fn placeholder_errors(&self) -> Vec<String> {
        self.destinations
            .iter()
            .enumerate()
            .flat_map(|(i, dest)| {
                let ctx = destination_ctx(i, dest);
                serde_json::to_value(dest)
                    .map(|value| crate::config::env_placeholder_errors(&value))
                    .unwrap_or_default()
                    .into_iter()
                    .map(move |error| format!("{ctx}: {error}"))
            })
            .collect()
    }

    /// Missing secrets and unusable `*_env` keys only. Generic `secret` is optional.
    fn secret_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (i, dest) in self.destinations.iter().enumerate() {
            let ctx = destination_ctx(i, dest);
            for (field, value, env) in dest.secrets() {
                if env.is_none() && field != "secret" && value.is_none_or(str::is_empty) {
                    errors.push(format!("{ctx}: {field} or {field}_env is required"));
                }
            }
            errors.extend(dest.env_errors(&ctx));
        }
        errors
    }

    /// Key paths of refused filter entries in a parsed alerting document, top
    /// level or per destination: the removed `mitigation.escalated` and the
    /// operational events, which `operations: true` selects instead. Paths
    /// only; values are never echoed.
    pub(crate) fn refused_event_errors(value: &serde_json::Value) -> Vec<String> {
        Self::refused_event_errors_at(value, "")
    }

    /// [`Self::refused_event_errors`] with a path prefix for the
    /// inline `alerting` section of `prefixd.yaml`.
    pub(crate) fn refused_event_errors_at(value: &serde_json::Value, prefix: &str) -> Vec<String> {
        fn scan(path: &str, events: Option<&serde_json::Value>, errors: &mut Vec<String>) {
            let Some(events) = events.and_then(serde_json::Value::as_array) else {
                return;
            };
            for (index, event) in events.iter().enumerate() {
                let error = match event.as_str() {
                    Some(REMOVED_ESCALATED_EVENT) => REMOVED_ESCALATED_FILTER_ERROR,
                    Some(
                        crate::domain::OPERATIONS_DEGRADED | crate::domain::OPERATIONS_RECOVERED,
                    ) => OPERATIONS_FILTER_ERROR,
                    _ => continue,
                };
                errors.push(format!("{path}[{index}]: {error}"));
            }
        }

        let mut errors = Vec::new();
        scan(&format!("{prefix}events"), value.get("events"), &mut errors);
        if let Some(destinations) = value
            .get("destinations")
            .and_then(serde_json::Value::as_array)
        {
            for (index, destination) in destinations.iter().enumerate() {
                scan(
                    &format!("{prefix}destinations[{index}].events"),
                    destination.get("events"),
                    &mut errors,
                );
            }
        }
        errors
    }

    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        self.save_with_bytes(path)
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }

    /// Save and return the exact bytes written, for the config revision.
    pub(crate) fn save_with_bytes<P: AsRef<Path>>(
        &self,
        path: P,
    ) -> std::result::Result<Vec<u8>, crate::config::ConfigWriteError> {
        let yaml = serde_saphyr::to_string(self).map_err(anyhow::Error::from)?;
        crate::config::write_config_file(path.as_ref(), &yaml)?;
        Ok(yaml.into_bytes())
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = self.placeholder_errors();

        for (i, dest) in self.destinations.iter().enumerate() {
            let ctx = destination_ctx(i, dest);
            let env_errors = dest.env_errors(&ctx);
            if !env_errors.is_empty() {
                errors.extend(env_errors);
                continue;
            }
            match dest {
                DestinationConfig::Slack {
                    webhook_url,
                    webhook_url_env,
                    ..
                }
                | DestinationConfig::Discord {
                    webhook_url,
                    webhook_url_env,
                    ..
                }
                | DestinationConfig::Teams {
                    webhook_url,
                    webhook_url_env,
                    ..
                } => {
                    let webhook_url =
                        &resolve_secret(webhook_url, webhook_url_env).unwrap_or_default();
                    if webhook_url.is_empty() || webhook_url == REDACTED {
                        errors.push(format!("{}: webhook_url is required", ctx));
                    } else if webhook_url.len() > 1024 {
                        errors.push(format!("{}: webhook_url exceeds 1024 bytes", ctx));
                    } else {
                        validate_destination_url(webhook_url, "webhook_url", &ctx, &mut errors);
                    }
                }
                DestinationConfig::Telegram {
                    bot_token,
                    bot_token_env,
                    chat_id,
                    ..
                } => {
                    let bot_token = &resolve_secret(bot_token, bot_token_env).unwrap_or_default();
                    if bot_token.is_empty() || bot_token == REDACTED {
                        errors.push(format!("{}: bot_token is required", ctx));
                    }
                    if chat_id.is_empty() {
                        errors.push(format!("{}: chat_id is required", ctx));
                    } else if chat_id.len() > 64 {
                        errors.push(format!("{}: chat_id exceeds 64 bytes", ctx));
                    }
                }
                DestinationConfig::Pagerduty {
                    routing_key,
                    routing_key_env,
                    events_url,
                    ..
                } => {
                    let routing_key =
                        &resolve_secret(routing_key, routing_key_env).unwrap_or_default();
                    if routing_key.is_empty() || routing_key == REDACTED {
                        errors.push(format!("{}: routing_key is required", ctx));
                    }
                    if events_url.is_empty() {
                        errors.push(format!("{}: events_url is required", ctx));
                    } else if events_url.len() > 1024 {
                        errors.push(format!("{}: events_url exceeds 1024 bytes", ctx));
                    } else {
                        validate_destination_url(events_url, "events_url", &ctx, &mut errors);
                    }
                }
                DestinationConfig::Opsgenie {
                    api_key,
                    api_key_env,
                    region,
                    ..
                } => {
                    let api_key = &resolve_secret(api_key, api_key_env).unwrap_or_default();
                    if api_key.is_empty() || api_key == REDACTED {
                        errors.push(format!("{}: api_key is required", ctx));
                    }
                    if region != "us" && region != "eu" {
                        errors.push(format!("{}: region must be 'us' or 'eu'", ctx));
                    }
                }
                DestinationConfig::Generic { url, url_env, .. } => {
                    let url = &resolve_secret(url, url_env).unwrap_or_default();
                    if url.is_empty() || url == REDACTED {
                        errors.push(format!("{}: url is required", ctx));
                    } else if url.len() > 1024 {
                        errors.push(format!("{}: url exceeds 1024 bytes", ctx));
                    } else {
                        validate_destination_url(url, "url", &ctx, &mut errors);
                    }
                }
            }
        }

        errors
    }

    /// Merge redacted secret sentinel values (`"***"`) and verify kept `*_env`
    /// bindings strictly by each incoming destination's `saved_index` in
    /// `current.destinations`.
    ///
    /// Nothing is guessed by channel, region, URL or uniqueness:
    /// - Each saved position can be used at most once and must match the
    ///   incoming destination's type.
    /// - `"***"` without a valid unused `saved_index` is refused, naming the
    ///   destination and asking the operator to enter the secret again.
    /// - Changing `chat_id` (Telegram), `events_url` (PagerDuty), `region`
    ///   (OpsGenie) or `url` (Generic) while keeping a saved secret or `*_env`
    ///   key is refused, naming that destination. Only Slack's `channel` may
    ///   change with a kept secret.
    pub fn merge_secrets(
        &mut self,
        current: &AlertingConfig,
        sources: &[Option<usize>],
    ) -> Vec<String> {
        let mut errors = Vec::new();
        let mut used = vec![false; current.destinations.len()];

        for (i, dest) in self.destinations.iter_mut().enumerate() {
            dest.clear_env_sentinels();
            let ctx = destination_ctx(i, dest);
            let source = sources.get(i).copied().flatten();
            let env_binding = dest.env_binding();
            let needs_redacted = dest.has_redacted_secrets();

            // Fresh literal secrets with no `*_env` key need nothing from `current`.
            if env_binding.is_none() && !needs_redacted {
                continue;
            }

            let env_refusal = || {
                format!(
                    "{ctx}: set *_env keys in alerting.yaml on the controller host; the editor \
                     keeps one only for an unchanged destination"
                )
            };
            let field = dest.primary_redacted_field();

            let Some(saved_idx) = source else {
                if env_binding.is_some() {
                    errors.push(env_refusal());
                } else {
                    errors.push(format!(
                        "{ctx}: {field} cannot be kept without saved_index; enter the secret again"
                    ));
                }
                continue;
            };

            let Some(existing) = current.destinations.get(saved_idx) else {
                if env_binding.is_some() {
                    errors.push(env_refusal());
                } else {
                    errors.push(format!(
                        "{ctx}: {field} cannot be kept from saved_index {saved_idx} (out of range); enter the secret again"
                    ));
                }
                continue;
            };

            if used[saved_idx] {
                if env_binding.is_some() {
                    errors.push(env_refusal());
                } else {
                    errors.push(format!(
                        "{ctx}: {field} cannot be kept from saved_index {saved_idx} (already used); enter the secret again"
                    ));
                }
                continue;
            }

            if existing.destination_type() != dest.destination_type() {
                if env_binding.is_some() {
                    errors.push(env_refusal());
                } else {
                    errors.push(format!(
                        "{ctx}: {field} cannot be kept from saved_index {saved_idx} (saved destination is {}); enter the secret again",
                        existing.destination_type()
                    ));
                }
                continue;
            }

            used[saved_idx] = true;

            // Keep an existing `*_env` binding only for the same unchanged saved
            // destination. Runs before any environment lookup so refusals reveal
            // nothing about host variables.
            if let Some(binding) = env_binding
                && !existing.binds(&binding)
            {
                errors.push(env_refusal());
                continue;
            }

            if !needs_redacted {
                continue;
            }

            match (dest, existing) {
                (
                    DestinationConfig::Slack { webhook_url, .. },
                    DestinationConfig::Slack {
                        webhook_url: existing_url,
                        webhook_url_env: existing_env,
                        ..
                    },
                )
                | (
                    DestinationConfig::Discord { webhook_url, .. },
                    DestinationConfig::Discord {
                        webhook_url: existing_url,
                        webhook_url_env: existing_env,
                        ..
                    },
                )
                | (
                    DestinationConfig::Teams { webhook_url, .. },
                    DestinationConfig::Teams {
                        webhook_url: existing_url,
                        webhook_url_env: existing_env,
                        ..
                    },
                ) => {
                    if existing_env.is_some() {
                        errors.push(format!(
                            "{ctx}: webhook_url cannot be kept from saved_index {saved_idx} \
                             (saved destination reads it from webhook_url_env); enter the secret again"
                        ));
                    } else if existing_url.is_empty() {
                        errors.push(format!(
                            "{ctx}: webhook_url cannot be kept from saved_index {saved_idx} \
                             (no saved inline secret); enter the secret again"
                        ));
                    } else {
                        *webhook_url = existing_url.clone();
                    }
                }
                (
                    DestinationConfig::Telegram {
                        bot_token, chat_id, ..
                    },
                    DestinationConfig::Telegram {
                        bot_token: existing_token,
                        bot_token_env: existing_env,
                        chat_id: existing_chat_id,
                        ..
                    },
                ) => {
                    if chat_id != existing_chat_id {
                        errors.push(format!(
                            "{ctx}: bot_token cannot be kept after changing chat_id; enter the secret again"
                        ));
                    } else if existing_env.is_some() {
                        errors.push(format!(
                            "{ctx}: bot_token cannot be kept from saved_index {saved_idx} \
                             (saved destination reads it from bot_token_env); enter the secret again"
                        ));
                    } else if existing_token.is_empty() {
                        errors.push(format!(
                            "{ctx}: bot_token cannot be kept from saved_index {saved_idx} \
                             (no saved inline secret); enter the secret again"
                        ));
                    } else {
                        *bot_token = existing_token.clone();
                    }
                }
                (
                    DestinationConfig::Pagerduty {
                        routing_key,
                        events_url,
                        ..
                    },
                    DestinationConfig::Pagerduty {
                        routing_key: existing_key,
                        routing_key_env: existing_env,
                        events_url: existing_events_url,
                        ..
                    },
                ) => {
                    if events_url != existing_events_url {
                        errors.push(format!(
                            "{ctx}: routing_key cannot be kept after changing events_url; enter the secret again"
                        ));
                    } else if existing_env.is_some() {
                        errors.push(format!(
                            "{ctx}: routing_key cannot be kept from saved_index {saved_idx} \
                             (saved destination reads it from routing_key_env); enter the secret again"
                        ));
                    } else if existing_key.is_empty() {
                        errors.push(format!(
                            "{ctx}: routing_key cannot be kept from saved_index {saved_idx} \
                             (no saved inline secret); enter the secret again"
                        ));
                    } else {
                        *routing_key = existing_key.clone();
                    }
                }
                (
                    DestinationConfig::Opsgenie {
                        api_key, region, ..
                    },
                    DestinationConfig::Opsgenie {
                        api_key: existing_key,
                        api_key_env: existing_env,
                        region: existing_region,
                        ..
                    },
                ) => {
                    if region != existing_region {
                        errors.push(format!(
                            "{ctx}: api_key cannot be kept after changing region; enter the secret again"
                        ));
                    } else if existing_env.is_some() {
                        errors.push(format!(
                            "{ctx}: api_key cannot be kept from saved_index {saved_idx} \
                             (saved destination reads it from api_key_env); enter the secret again"
                        ));
                    } else if existing_key.is_empty() {
                        errors.push(format!(
                            "{ctx}: api_key cannot be kept from saved_index {saved_idx} \
                             (no saved inline secret); enter the secret again"
                        ));
                    } else {
                        *api_key = existing_key.clone();
                    }
                }
                (
                    DestinationConfig::Generic {
                        url,
                        url_env,
                        secret,
                        secret_env,
                        headers,
                        ..
                    },
                    DestinationConfig::Generic {
                        url: existing_url,
                        url_env: existing_url_env,
                        secret: existing_secret,
                        secret_env: existing_secret_env,
                        headers: existing_headers,
                        ..
                    },
                ) => {
                    let redacted_url = url_env.is_none() && url == REDACTED;
                    let redacted_secret =
                        secret_env.is_none() && secret.as_deref() == Some(REDACTED);
                    let mut redacted_headers: Vec<String> = headers
                        .iter()
                        .filter(|(_, value)| value.as_str() == REDACTED)
                        .map(|(key, _)| key.clone())
                        .collect();
                    redacted_headers.sort();

                    if redacted_url {
                        if existing_url_env.is_some() {
                            errors.push(format!(
                                "{ctx}: url cannot be kept from saved_index {saved_idx} \
                                 (saved destination reads it from url_env); enter the secret again"
                            ));
                            continue;
                        }
                        if existing_url.is_empty() {
                            errors.push(format!(
                                "{ctx}: url cannot be kept from saved_index {saved_idx} \
                                 (no saved inline url); enter the secret again"
                            ));
                            continue;
                        }
                        *url = existing_url.clone();
                    } else if url_env.is_none()
                        && (existing_url_env.is_some() || url != existing_url)
                    {
                        // Target URL changed: never forward kept signing secret or
                        // redacted headers to a different endpoint.
                        if redacted_secret {
                            errors.push(format!(
                                "{ctx}: secret cannot be kept after changing url; enter the secret again"
                            ));
                        }
                        for key in redacted_headers {
                            errors.push(format!(
                                "{ctx}: header {key} cannot be kept after changing url; enter the secret again"
                            ));
                        }
                        continue;
                    }

                    if redacted_secret {
                        if existing_secret_env.is_some() {
                            errors.push(format!(
                                "{ctx}: secret cannot be kept from saved_index {saved_idx} \
                                 (saved destination reads it from secret_env); enter the secret again"
                            ));
                        } else {
                            // An absent or empty signing secret stays absent or empty.
                            *secret = existing_secret.clone();
                        }
                    }

                    for key in redacted_headers {
                        match existing_headers.get(&key) {
                            Some(value) => {
                                headers.insert(key, value.clone());
                            }
                            None => errors.push(format!(
                                "{ctx}: cannot resolve redacted header {key} — saved_index {saved_idx} has no such header"
                            )),
                        }
                    }
                }
                _ => unreachable!("destination type equality verified before matching"),
            }
        }

        errors
    }
}

fn destination_ctx(i: usize, dest: &DestinationConfig) -> String {
    format!("destination[{i}] ({})", dest.destination_type())
}

/// The secret's value: the named environment variable when `env` is set,
/// otherwise the inline value. The error names the variable, never a value.
fn resolve_secret(value: &str, env: &Option<String>) -> Result<String, String> {
    match env {
        Some(env) => std::env::var(env)
            .ok()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("environment variable '{env}' is not set or empty")),
        None => Ok(value.to_string()),
    }
}

fn validate_destination_url(value: &str, field: &str, ctx: &str, errors: &mut Vec<String>) {
    let parsed = match reqwest::Url::parse(value) {
        Ok(url) => url,
        Err(_) => {
            errors.push(format!("{}: {} must be a valid URL", ctx, field));
            return;
        }
    };

    if parsed.scheme() != "https" {
        errors.push(format!("{}: {} must use https", ctx, field));
        return;
    }

    let Some(host) = parsed.host_str() else {
        errors.push(format!("{}: {} must include a host", ctx, field));
        return;
    };

    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        errors.push(format!("{}: {} host is not allowed", ctx, field));
        return;
    }

    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        if is_private_or_local_ip(ip.to_canonical()) {
            errors.push(format!("{}: {} host IP is not allowed", ctx, field));
        }
    }
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.is_multicast()
                || v6.is_unspecified()
                || is_ipv6_documentation(v6)
        }
    }
}

fn is_ipv6_documentation(v6: std::net::Ipv6Addr) -> bool {
    let segments = v6.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
}

/// Unlike a list position, the provider endpoint and credential binding
/// survive a reorder or filter edit. Never log these keys or read *_env here.
#[derive(PartialEq, Eq, Hash)]
enum OrderTarget {
    PagerDuty {
        url: String,
        key: String,
        env: Option<String>,
    },
    Opsgenie {
        region: String,
        key: String,
        env: Option<String>,
    },
}

impl OrderTarget {
    fn from_destination(dest: &DestinationConfig) -> Option<Arc<Self>> {
        Some(Arc::new(match dest {
            DestinationConfig::Pagerduty {
                events_url,
                routing_key,
                routing_key_env,
                ..
            } => Self::PagerDuty {
                url: events_url.clone(),
                key: routing_key.clone(),
                env: routing_key_env.clone(),
            },
            DestinationConfig::Opsgenie {
                region,
                api_key,
                api_key_env,
                ..
            } => Self::Opsgenie {
                region: region.clone(),
                key: api_key.clone(),
                env: api_key_env.clone(),
            },
            _ => return None,
        }))
    }
}

type OrderKey = (Arc<OrderTarget>, String);
type Orders = HashMap<OrderKey, Arc<IncidentOrder>>;

/// Ordering state for one incident at one destination.
struct IncidentOrder {
    resolved: watch::Sender<bool>,
    lock: tokio::sync::Mutex<()>,
    tasks: AtomicUsize,
}

impl IncidentOrder {
    fn new() -> Self {
        let (resolved, _) = watch::channel(false);
        Self {
            resolved,
            lock: tokio::sync::Mutex::new(()),
            tasks: AtomicUsize::new(0),
        }
    }

    fn mark_resolved(&self) {
        self.resolved.send_replace(true);
    }

    fn retire_target(&self) {
        // Bump the version to stop registered triggers, but keep the value: a
        // pending resolve must still stop a trigger after the target returns.
        self.resolved.send_modify(|_| {});
    }
}

/// Keeps an ordering entry alive for one spawned delivery and removes it after
/// the last task using it ends.
struct OrderTask {
    service: Arc<AlertingService>,
    key: OrderKey,
    entry: Arc<IncidentOrder>,
    stop: Option<watch::Receiver<bool>>,
}

impl Drop for OrderTask {
    fn drop(&mut self) {
        let mut orders = self.service.lock_orders();
        if self.entry.tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
            orders.remove(&self.key);
        }
    }
}

enum DeliveryStatus {
    Delivered,
    Stopped,
}

/// The alerting service that dispatches to all configured destinations
pub struct AlertingService {
    config: AlertingConfig,
    /// `None` when it could not be built, for example with no readable CA. Every
    /// delivery then fails, but the controller keeps running.
    http_client: Option<reqwest::Client>,
    /// One semaphore per configured destination, in configuration order.
    destination_in_flight: Vec<Arc<Semaphore>>,
    targets: Vec<Option<Arc<OrderTarget>>>,
    /// Per-destination incident ordering for PagerDuty and Opsgenie.
    orders: Arc<Mutex<Orders>>,
    not_owned: Arc<Mutex<not_owned::WarningWindow>>,
    #[cfg(test)]
    opsgenie_base: Option<String>,
    #[cfg(test)]
    telegram_base: Option<String>,
    /// Every alert passed to `notify`, in call order.
    #[cfg(test)]
    pub(crate) notified: Mutex<Vec<Alert>>,
}

impl AlertingService {
    pub fn new(config: AlertingConfig) -> Arc<Self> {
        Self::build(config, Arc::default(), Arc::default())
    }

    /// Ordering and warning windows survive reload. Each delivery keeps
    /// the client, filters and credentials it started with.
    pub(crate) fn reconfigured(&self, config: AlertingConfig) -> Arc<Self> {
        let next = Self::build(
            config,
            Arc::clone(&self.orders),
            Arc::clone(&self.not_owned),
        );
        for ((target, _), entry) in self.lock_orders().iter() {
            if !next
                .targets
                .iter()
                .flatten()
                .any(|current| current == target)
            {
                entry.retire_target();
            }
        }
        next
    }

    fn build(
        config: AlertingConfig,
        orders: Arc<Mutex<Orders>>,
        not_owned: Arc<Mutex<not_owned::WarningWindow>>,
    ) -> Arc<Self> {
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .ok();
        let destination_in_flight = destination_limits(config.destinations.len());
        if http_client.is_none() && !config.destinations.is_empty() {
            tracing::error!(
                reason = "http_client",
                "alerts cannot be sent; check the controller's CA certificates and restart it"
            );
        }

        Arc::new(Self {
            targets: config
                .destinations
                .iter()
                .map(OrderTarget::from_destination)
                .collect(),
            config,
            http_client,
            destination_in_flight,
            orders,
            not_owned,
            #[cfg(test)]
            opsgenie_base: None,
            #[cfg(test)]
            telegram_base: None,
            #[cfg(test)]
            notified: Mutex::default(),
        })
    }

    /// Whether both services publish into one ordering map.
    #[cfg(test)]
    pub(crate) fn shares_orders_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.orders, &other.orders)
    }

    #[cfg(test)]
    pub(crate) fn lock_notified(&self) -> std::sync::MutexGuard<'_, Vec<Alert>> {
        self.notified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_orders(&self) -> std::sync::MutexGuard<'_, Orders> {
        self.orders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn order_key(&self, index: usize, alert: &Alert) -> Option<OrderKey> {
        if alert.event_type == AlertEventType::Test {
            return None;
        }
        let target = self.targets[index].as_ref()?;
        Some((Arc::clone(target), alert.incident_key()?.to_owned()))
    }

    fn register_order_task(self: &Arc<Self>, key: OrderKey, resolved: bool) -> OrderTask {
        let mut orders = self.lock_orders();
        let entry = orders
            .entry(key.clone())
            .or_insert_with(|| Arc::new(IncidentOrder::new()))
            .clone();
        if resolved {
            entry.mark_resolved();
        }
        entry.tasks.fetch_add(1, Ordering::AcqRel);
        OrderTask {
            service: Arc::clone(self),
            key,
            stop: (!resolved).then(|| entry.resolved.subscribe()),
            entry,
        }
    }

    pub fn config(&self) -> &AlertingConfig {
        &self.config
    }

    /// Fire an alert to all destinations (non-blocking, spawns one task per
    /// destination that has capacity). A full destination drops only its own
    /// delivery, never another destination's.
    /// Returns whether at least one destination took the alert into its queue.
    pub fn notify(self: &Arc<Self>, alert: Alert) -> bool {
        #[cfg(test)]
        self.lock_notified().push(alert.clone());
        let resolve = is_resolve_alert(&alert);
        if resolve {
            let orders = self.lock_orders();
            for index in 0..self.targets.len() {
                if let Some(key) = self.order_key(index, &alert)
                    && let Some(entry) = orders.get(&key)
                {
                    entry.mark_resolved();
                }
            }
        }
        if self.config.destinations.is_empty() || !self.has_any_recipient(&alert.event_type) {
            return false;
        }
        let mut queued = false;
        let alert = Arc::new(alert);
        // A request that starts the alert keeps its ID on each delivery's log
        // lines. The span covers only the spawned future.
        let span = tracing::Span::current();
        for (index, dest) in self.config.destinations.iter().enumerate() {
            if !self.should_send(dest, &alert.event_type) {
                continue;
            }
            let Some(permit) = self.reserve_delivery(index, &alert.event_type) else {
                continue;
            };
            queued = true;
            let this = Arc::clone(self);
            let alert = Arc::clone(&alert);
            let span = span.clone();
            let mut order = self
                .order_key(index, &alert)
                .map(|key| self.register_order_task(key, resolve));
            tokio::spawn(
                async move {
                    let _permit = permit;
                    match &mut order {
                        Some(order) => {
                            this.send_destination_ordered(index, &alert, order).await;
                        }
                        None => {
                            let _ = this.send_destination(index, &alert).await;
                        }
                    }
                    drop(order);
                }
                .instrument(span),
            );
        }
        queued
    }

    fn reserve_delivery(
        &self,
        index: usize,
        event_type: &AlertEventType,
    ) -> Option<OwnedSemaphorePermit> {
        match Arc::clone(&self.destination_in_flight[index]).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                let dest_type = self.config.destinations[index].destination_type();
                ALERTS_DROPPED.with_label_values(&[dest_type]).inc();
                tracing::warn!(
                    event_type = %event_type,
                    destination = %dest_type,
                    "dropping alert delivery because destination queue is saturated"
                );
                None
            }
        }
    }

    async fn send_destination(&self, index: usize, alert: &Alert) -> Result<(), String> {
        let dest = &self.config.destinations[index];
        let dest_type = dest.destination_type();
        let result = self.send_with_retry(dest, alert, None).await;
        self.record_delivery(dest_type, alert, &result);
        result.map(|_| ())
    }

    async fn send_destination_ordered(&self, index: usize, alert: &Alert, order: &mut OrderTask) {
        let dest = &self.config.destinations[index];
        let dest_type = dest.destination_type();
        let _lock = order.entry.lock.lock().await;
        let result = self.send_with_retry(dest, alert, order.stop.as_mut()).await;
        self.record_delivery(dest_type, alert, &result);
    }

    fn record_delivery(
        &self,
        dest_type: &str,
        alert: &Alert,
        result: &Result<DeliveryStatus, String>,
    ) {
        match result {
            Ok(DeliveryStatus::Delivered) => {
                ALERTS_SENT.with_label_values(&[dest_type, "success"]).inc();
            }
            Err(error) => {
                ALERTS_SENT.with_label_values(&[dest_type, "error"]).inc();
                tracing::warn!(destination = %dest_type, error = %error, "alert delivery failed");
            }
            Ok(DeliveryStatus::Stopped) => {
                tracing::info!(
                    event_type = %alert.event_type,
                    destination = %dest_type,
                    "alert trigger stopped because the incident resolved"
                );
            }
        }
    }

    fn should_send(&self, dest: &DestinationConfig, event_type: &AlertEventType) -> bool {
        // A test alert is an explicit operator request: it reaches every
        // destination whatever its filter, so the editor can check them all.
        if matches!(event_type, AlertEventType::Test) {
            return true;
        }
        // Operational incidents go only where `operations: true` opts in;
        // lifecycle filters, empty or not, never select them.
        if matches!(
            event_type,
            AlertEventType::OperationsDegraded | AlertEventType::OperationsRecovered
        ) {
            return dest.operations();
        }
        let dest_events = dest.events();
        if !dest_events.is_empty() {
            return dest_events.contains(event_type);
        }
        self.config.events.is_empty() || self.config.events.contains(event_type)
    }

    pub(crate) fn has_any_recipient(&self, event_type: &AlertEventType) -> bool {
        self.config
            .destinations
            .iter()
            .any(|d| self.should_send(d, event_type))
    }

    /// Send to all destinations concurrently, collecting each result with the
    /// destination's position in the running configuration, which identifies
    /// its card in the editor. The position travels with the result because
    /// filters can skip destinations, so a result's array index does not name a
    /// destination. A full destination reports an error for that destination
    /// without waiting or blocking the others.
    pub async fn dispatch(&self, alert: &Alert) -> Vec<(usize, String, Result<(), String>)> {
        let deliveries = self
            .config
            .destinations
            .iter()
            .enumerate()
            .filter(|(_, dest)| self.should_send(dest, &alert.event_type))
            .map(|(index, dest)| {
                let dest_type = dest.destination_type().to_string();
                async move {
                    let result = match self.reserve_delivery(index, &alert.event_type) {
                        Some(permit) => {
                            let _permit = permit;
                            self.send_destination(index, alert).await
                        }
                        None => Err(DELIVERY_DROPPED.to_string()),
                    };
                    (index, dest_type, result)
                }
            });
        join_all(deliveries).await
    }

    async fn send_with_retry(
        &self,
        dest: &DestinationConfig,
        alert: &Alert,
        mut stop: Option<&mut watch::Receiver<bool>>,
    ) -> Result<DeliveryStatus, String> {
        let mut last_err = String::new();
        for attempt in 0..3u32 {
            if attempt > 0 {
                let delay = Duration::from_secs(1 << attempt);
                if let Some(signal) = stop.as_mut() {
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = signal.changed() => return Ok(DeliveryStatus::Stopped),
                    }
                } else {
                    tokio::time::sleep(delay).await;
                }
            }
            if stop.as_ref().is_some_and(|signal| {
                let state = signal.borrow();
                *state || state.has_changed()
            }) {
                return Ok(DeliveryStatus::Stopped);
            }
            match self.send_once(dest, alert).await {
                Ok(()) => return Ok(DeliveryStatus::Delivered),
                Err(Failure { error, retry }) => {
                    last_err = error;
                    tracing::debug!(
                        destination = %dest.destination_type(),
                        attempt = attempt + 1,
                        error = %last_err,
                        "alert delivery attempt failed"
                    );
                    if !retry {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn send_once(&self, dest: &DestinationConfig, alert: &Alert) -> Result<(), Failure> {
        let client = self.http_client.as_ref().ok_or_else(|| {
            Failure::permanent("the HTTP client could not be built; check the CA certificates")
        })?;
        match dest {
            DestinationConfig::Slack {
                webhook_url,
                webhook_url_env,
                channel,
                ..
            } => {
                let webhook_url =
                    resolve_secret(webhook_url, webhook_url_env).map_err(Failure::permanent)?;
                slack::send(client, &webhook_url, channel.as_deref(), alert).await
            }
            DestinationConfig::Discord {
                webhook_url,
                webhook_url_env,
                ..
            } => {
                let webhook_url =
                    resolve_secret(webhook_url, webhook_url_env).map_err(Failure::permanent)?;
                discord::send(client, &webhook_url, alert).await
            }
            DestinationConfig::Teams {
                webhook_url,
                webhook_url_env,
                ..
            } => {
                let webhook_url =
                    resolve_secret(webhook_url, webhook_url_env).map_err(Failure::permanent)?;
                teams::send(client, &webhook_url, alert).await
            }
            DestinationConfig::Telegram {
                bot_token,
                bot_token_env,
                chat_id,
                ..
            } => {
                let bot_token =
                    resolve_secret(bot_token, bot_token_env).map_err(Failure::permanent)?;
                #[cfg(test)]
                if let Some(base) = &self.telegram_base {
                    return telegram::send_to(client, base, chat_id, alert).await;
                }
                telegram::send(client, &bot_token, chat_id, alert).await
            }
            DestinationConfig::Pagerduty {
                routing_key,
                routing_key_env,
                events_url,
                ..
            } => {
                let routing_key =
                    resolve_secret(routing_key, routing_key_env).map_err(Failure::permanent)?;
                pagerduty::send(client, events_url, &routing_key, alert).await
            }
            DestinationConfig::Opsgenie {
                api_key,
                api_key_env,
                region,
                ..
            } => {
                let api_key = resolve_secret(api_key, api_key_env).map_err(Failure::permanent)?;
                #[cfg(test)]
                if let Some(base) = &self.opsgenie_base {
                    return opsgenie::send_to(client, &api_key, base, alert).await;
                }
                opsgenie::send(client, &api_key, region, alert).await
            }
            DestinationConfig::Generic {
                url,
                url_env,
                secret,
                secret_env,
                headers,
                ..
            } => {
                let url = resolve_secret(url, url_env).map_err(Failure::permanent)?;
                let secret = match secret_env {
                    Some(_) => Some(resolve_secret("", secret_env).map_err(Failure::permanent)?),
                    None => secret.clone(),
                };
                generic::send(client, &url, secret.as_deref(), headers, alert).await
            }
        }
    }
}

impl Default for AlertingService {
    fn default() -> Self {
        Self {
            config: AlertingConfig::default(),
            http_client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok(),
            destination_in_flight: destination_limits(0),
            targets: Vec::new(),
            orders: Arc::default(),
            not_owned: Arc::default(),
            #[cfg(test)]
            opsgenie_base: None,
            #[cfg(test)]
            telegram_base: None,
            #[cfg(test)]
            notified: Mutex::default(),
        }
    }
}

fn is_resolve_alert(alert: &Alert) -> bool {
    alert.resolves()
}

// Detector sources have the largest input budget. Escape only at the renderer.
fn actor_name(name: &str) -> String {
    let mut text = clip_to_limit(name, crate::domain::MAX_STRING_LEN).to_owned();
    text.retain(|ch| !ch.is_control());
    text
}

fn provider_details(alert: &Alert, mut put: impl FnMut(&'static str, serde_json::Value)) {
    if let Some((id, kind)) = alert.actor() {
        put("actor_type", kind.into());
        put("actor_id", id.into());
    }
    let Some(incident_id) = &alert.incident_id else {
        return;
    };
    put("incident_id", incident_id.as_str().into());
    if let Some(kind) = alert.incident_kind {
        put("incident_kind", kind.as_str().into());
    }
    if !alert.causes_text.is_empty() {
        put("causes", alert.causes_text.join(", ").into());
    }
    if let Some(opened_at) = alert.opened_at {
        put("opened_at", crate::time::rfc3339(opened_at).into());
    }
    if let Some(resolved_at) = alert.resolved_at {
        put("resolved_at", crate::time::rfc3339(resolved_at).into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{CapturedLogs, capture};

    #[test]
    fn test_alert_event_type_display() {
        assert_eq!(
            AlertEventType::MitigationCreated.to_string(),
            "mitigation.created"
        );
        assert_eq!(
            AlertEventType::MitigationExpired.to_string(),
            "mitigation.expired"
        );
        assert_eq!(
            AlertEventType::OutgoingOnly.to_string(),
            "event.outgoing_only"
        );
        assert_eq!(AlertEventType::Test.to_string(), "test");
    }

    #[test]
    fn legacy_events_stay_accepted_and_test_is_not_filterable() {
        // Stored filters and mutes written by older releases must keep loading.
        for legacy in ["config.reloaded", "guardrail.rejected"] {
            assert!(AlertEventType::ALL_STRINGS.contains(&legacy), "{legacy}");
        }
        for legacy in AlertEventType::ALL_STRINGS {
            let parsed: AlertEventType = serde_json::from_value(serde_json::json!(legacy))
                .unwrap_or_else(|e| panic!("{legacy}: {e}"));
            assert_eq!(parsed.to_string(), *legacy);
        }
        // The test alert is an operator request, not a routable event: it is
        // never offered, and a filter that names it does not load.
        assert!(!AlertEventType::ALL_STRINGS.contains(&"test"));
        assert!(!AlertEventType::ALL.contains(&AlertEventType::Test));
        assert!(serde_json::from_value::<AlertEventType>(serde_json::json!("test")).is_err());
        // The removed escalation event is not listed and does not parse.
        assert!(!AlertEventType::ALL_STRINGS.contains(&"mitigation.escalated"));
        assert!(
            serde_json::from_value::<AlertEventType>(serde_json::json!("mitigation.escalated"))
                .is_err()
        );
        // It still serializes, so test payloads carry `event_type: test`.
        assert_eq!(
            serde_json::to_value(AlertEventType::Test).unwrap(),
            serde_json::json!("test")
        );
        let yaml = "destinations:\n  - type: generic\n    url: https://hooks.example.com/x\n    events: [test]\n";
        assert!(AlertingConfig::from_yaml(yaml).is_err());
        assert!(AlertingConfig::from_yaml("events: [test]\n").is_err());
    }

    /// [`DESTINATION_KEYS`] is the runtime source of truth for which destination
    /// keys are known, so it must equal what serde serializes for each variant.
    #[test]
    fn unknown_destination_keys_track_the_variants() {
        let events = vec![AlertEventType::MitigationCreated];
        let destinations = [
            DestinationConfig::Slack {
                webhook_url: "https://example.invalid/hook".into(),
                webhook_url_env: Some("SLACK_WEBHOOK_URL".into()),
                channel: Some("#alerts".into()),
                events: events.clone(),
                operations: true,
            },
            DestinationConfig::Discord {
                webhook_url: "https://example.invalid/hook".into(),
                webhook_url_env: Some("DISCORD_WEBHOOK_URL".into()),
                events: events.clone(),
                operations: true,
            },
            DestinationConfig::Teams {
                webhook_url: "https://example.invalid/hook".into(),
                webhook_url_env: Some("TEAMS_WEBHOOK_URL".into()),
                events: events.clone(),
                operations: true,
            },
            DestinationConfig::Telegram {
                bot_token: "00123".into(),
                bot_token_env: Some("TELEGRAM_BOT_TOKEN".into()),
                chat_id: "-100123".into(),
                events: events.clone(),
                operations: true,
            },
            DestinationConfig::Pagerduty {
                routing_key: "00123".into(),
                routing_key_env: Some("PAGERDUTY_ROUTING_KEY".into()),
                events_url: "https://events.pagerduty.com/v2/enqueue".into(),
                events: events.clone(),
                operations: true,
            },
            DestinationConfig::Opsgenie {
                api_key: "00123".into(),
                api_key_env: Some("OPSGENIE_API_KEY".into()),
                region: "us".into(),
                events: events.clone(),
                operations: true,
            },
            DestinationConfig::Generic {
                url: "https://example.invalid/hook".into(),
                url_env: Some("GENERIC_URL".into()),
                secret: Some("00123".into()),
                secret_env: Some("GENERIC_SECRET".into()),
                headers: std::collections::HashMap::from([(
                    "X-Custom".to_string(),
                    "1".to_string(),
                )]),
                events: events.clone(),
                operations: true,
            },
        ];
        // Exhaustive, with no wildcard: a new variant fails to compile here
        // until it has a tag, and the lists below fail until it has a sample
        // and a `DESTINATION_KEYS` entry.
        let tag = |destination: &DestinationConfig| match destination {
            DestinationConfig::Slack { .. } => "slack",
            DestinationConfig::Discord { .. } => "discord",
            DestinationConfig::Teams { .. } => "teams",
            DestinationConfig::Telegram { .. } => "telegram",
            DestinationConfig::Pagerduty { .. } => "pagerduty",
            DestinationConfig::Opsgenie { .. } => "opsgenie",
            DestinationConfig::Generic { .. } => "generic",
        };
        // serde's own variant list, from the error an unknown tag produces.
        let error = serde_json::from_value::<DestinationConfig>(serde_json::json!({"type": "-"}))
            .unwrap_err()
            .to_string();
        let mut variants: Vec<&str> = error
            .split("expected one of ")
            .nth(1)
            .unwrap_or_else(|| panic!("{error}"))
            .split(", ")
            .map(|variant| variant.trim_matches('`'))
            .collect();
        variants.sort_unstable();
        let mut sampled: Vec<&str> = destinations.iter().map(tag).collect();
        sampled.sort_unstable();
        let mut tabled: Vec<&str> = DESTINATION_KEYS.iter().map(|(name, _)| *name).collect();
        tabled.sort_unstable();
        let mut types: Vec<&str> = DESTINATION_TYPES.to_vec();
        types.sort_unstable();
        assert_eq!(sampled, variants);
        assert_eq!(tabled, variants);
        assert_eq!(types, variants);
        for destination in destinations {
            assert_eq!(tag(&destination), destination.destination_type());
            let value = serde_json::to_value(&destination).unwrap();
            let mut serialized: Vec<&str> = value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            serialized.sort_unstable();
            let (_, known) = DESTINATION_KEYS
                .iter()
                .find(|(name, _)| *name == destination.destination_type())
                .unwrap();
            let mut known: Vec<&str> = known.to_vec();
            known.push("type");
            known.sort_unstable();
            assert_eq!(serialized, known, "{}", destination.destination_type());
        }
    }

    /// A typo in a destination is reported with its key path, and the value
    /// beside it is never repeated.
    #[test]
    fn unknown_destination_keys_name_the_path_only() {
        const CANARY: &str = "hunter2-canary";
        let probe: DestinationKeys = crate::config::parse_yaml(&format!(
            "destinations:\n  - type: slack\n    webhook_url: https://example.invalid/{CANARY}\n    chanel: ops\n"
        ))
        .unwrap();
        assert_eq!(probe.unknown(), vec!["destinations[0].chanel"]);
        let (_, unknown_keys) = AlertingConfig::from_yaml(&format!(
            "destinations:\n  - type: slack\n    webhook_url: https://example.invalid/{CANARY}\n    chanel: ops\n"
        ))
        .unwrap();
        assert_eq!(unknown_keys, vec!["destinations[0].chanel"]);
        assert!(!unknown_keys.join(" ").contains(CANARY));
    }

    /// The removed escalation event is refused at the top level, alone or
    /// mixed, and on a destination, with its key path and guidance. The path is
    /// reported, never a neighboring secret value.
    #[test]
    fn removed_escalated_event_is_refused_in_alerting_filters() {
        const CANARY: &str = "hunter2-canary";
        for (yaml, path) in [
            (
                "events:\n  - mitigation.escalated\n".to_string(),
                "events[0]",
            ),
            (
                "events:\n  - mitigation.created\n  - mitigation.escalated\n".to_string(),
                "events[1]",
            ),
            (
                "destinations:\n  - type: generic\n    url: https://example.com/hook\n    \
                 secret: hunter2-canary\n    events:\n      - mitigation.created\n      \
                 - mitigation.escalated\n"
                    .to_string(),
                "destinations[0].events[1]",
            ),
        ] {
            let error = format!("{:#}", AlertingConfig::from_yaml(&yaml).unwrap_err());
            assert!(error.contains(path), "{path}: {error}");
            assert!(error.contains(REMOVED_ESCALATED_FILTER_ERROR), "{error}");
            assert!(
                error.contains("empty global list matches all events"),
                "{error}"
            );
            assert!(!error.contains(CANARY), "{error}");
        }

        // The JSON editor path reports the same paths and guidance.
        for (value, path) in [
            (
                serde_json::json!({ "events": ["mitigation.escalated"] }),
                "events[0]",
            ),
            (
                serde_json::json!({
                    "destinations": [{
                        "type": "generic",
                        "events": ["mitigation.escalated"],
                    }],
                }),
                "destinations[0].events[0]",
            ),
        ] {
            let errors = AlertingConfig::refused_event_errors(&value);
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(errors[0].starts_with(&format!("{path}: ")), "{errors:?}");
            assert!(errors[0].contains(REMOVED_ESCALATED_FILTER_ERROR));
        }
        assert!(
            AlertingConfig::refused_event_errors(&serde_json::json!({
                "destinations": [{"type": "generic", "events": ["mitigation.created"]}],
                "events": ["mitigation.created"],
            }))
            .is_empty()
        );
    }

    fn test_dest() -> DestinationConfig {
        DestinationConfig::Slack {
            webhook_url: "https://hooks.slack.com/test".into(),
            webhook_url_env: None,
            channel: None,
            events: vec![],
            operations: false,
        }
    }

    #[test]
    fn test_should_send_empty_filter() {
        let svc = AlertingService::default();
        let dest = test_dest();
        assert!(svc.should_send(&dest, &AlertEventType::MitigationCreated));
    }

    #[test]
    fn test_should_send_global_filter() {
        let config = AlertingConfig {
            destinations: vec![],
            events: vec![AlertEventType::MitigationCreated],
        };
        let svc = AlertingService::new(config);
        let dest = test_dest();
        assert!(svc.should_send(&dest, &AlertEventType::MitigationCreated));
        assert!(!svc.should_send(&dest, &AlertEventType::MitigationExpired));
        assert!(!svc.should_send(&dest, &AlertEventType::OutgoingOnly));
    }

    #[test]
    fn test_should_send_per_destination_override() {
        let config = AlertingConfig {
            destinations: vec![],
            events: vec![
                AlertEventType::MitigationCreated,
                AlertEventType::MitigationExpired,
            ],
        };
        let svc = AlertingService::new(config);
        // Dest overrides global: only withdrawn
        let dest = DestinationConfig::Slack {
            webhook_url: "https://hooks.slack.com/test".into(),
            webhook_url_env: None,
            channel: None,
            events: vec![AlertEventType::MitigationWithdrawn],
            operations: false,
        };
        assert!(!svc.should_send(&dest, &AlertEventType::MitigationCreated));
        assert!(svc.should_send(&dest, &AlertEventType::MitigationWithdrawn));
        assert!(!svc.should_send(&dest, &AlertEventType::MitigationExpired));
    }

    #[test]
    fn test_should_send_dest_empty_inherits_global() {
        let config = AlertingConfig {
            destinations: vec![],
            events: vec![AlertEventType::MitigationCreated],
        };
        let svc = AlertingService::new(config);
        let dest = test_dest(); // events: vec![] -> inherits global
        assert!(svc.should_send(&dest, &AlertEventType::MitigationCreated));
        assert!(!svc.should_send(&dest, &AlertEventType::MitigationExpired));
    }

    fn outgoing_event() -> AttackEvent {
        let input: crate::domain::AttackEventInput = serde_json::from_value(serde_json::json!({
            "timestamp": "2026-12-22T12:00:00Z",
            "source": "fastnetmon",
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood"
        }))
        .unwrap();
        let mut event = AttackEvent::from_input(input);
        event.event_id = uuid::Uuid::parse_str("6f1c2a7e-0d4b-4d8e-9a51-3c2b7f0e8d11").unwrap();
        event
    }

    fn warning_service() -> Arc<AlertingService> {
        let mut service = AlertingService::new(AlertingConfig {
            destinations: vec![test_dest()],
            events: vec![],
        });
        Arc::get_mut(&mut service).unwrap().http_client = None;
        service
    }

    #[test]
    fn not_owned_invalid_address_warns_only_with_the_event_id() {
        let service = warning_service();
        let mut event = outgoing_event();
        event.victim_ip = "invalid-address-canary".into();
        event.source = "detector-canary".into();
        let logs = CapturedLogs::default();
        let guard = capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
        service.notify_not_owned(&event);
        drop(guard);
        assert!(service.lock_notified().is_empty());
        let logs = logs.text();
        assert!(logs.contains(&event.event_id.to_string()), "{logs}");
        assert!(!logs.contains("canary"), "{logs}");
    }

    #[tokio::test(start_paused = true)]
    async fn not_owned_groups_networks_and_exact_sources_until_the_hour() {
        let service = warning_service();
        let mut event = outgoing_event();
        for host in 0..=255 {
            event.victim_ip = format!("192.0.2.{host}");
            service.notify_not_owned(&event);
        }
        event.victim_ip = "::ffff:192.0.2.7".into();
        service.notify_not_owned(&event);
        assert_eq!(service.lock_notified().len(), 1);
        let adjacent = u32::from(std::net::Ipv4Addr::new(192, 0, 2, 1)) + 256;
        event.victim_ip = std::net::Ipv4Addr::from(adjacent).to_string();
        service.notify_not_owned(&event);
        event.source = "FastNetMon".into();
        service.notify_not_owned(&event);
        assert_eq!(service.lock_notified().len(), 3);
        for host in 0..=255 {
            event.victim_ip = format!("2001:db8:1:{host:x}::1");
            service.notify_not_owned(&event);
        }
        assert_eq!(service.lock_notified().len(), 4);
        event.victim_ip = "2001:db8:2::1".into();
        service.notify_not_owned(&event);
        event.source = "fastnetmon".into();
        service.notify_not_owned(&event);
        let first = service.lock_notified().clone();
        assert_eq!(first.len(), 6);
        assert_eq!(
            first
                .iter()
                .map(Alert::incident_key)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            6
        );
        assert!(first[3].message.contains("2001:db8:1::/48"));

        let mut next = service.reconfigured(service.config.clone());
        Arc::get_mut(&mut next).unwrap().http_client = None;
        tokio::time::advance(Duration::from_secs(3599)).await;
        event.victim_ip = "2001:db8:2:ffff::2".into();
        event.event_id = uuid::Uuid::new_v4();
        next.notify_not_owned(&event);
        assert!(next.lock_notified().is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        next.notify_not_owned(&event);
        let sent = next.lock_notified();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].incident_key(), first[5].incident_key());
    }

    #[tokio::test]
    async fn not_owned_filters_do_not_consume_a_warning() {
        let (config, _) = AlertingConfig::from_yaml(
            "events: [event.outgoing_only]\ndestinations:\n  - type: generic\n    url: https://hooks.example.com/x\n",
        ).unwrap();
        let service = AlertingService::new(config);
        let event = outgoing_event();
        service.notify_not_owned(&event);
        assert!(service.lock_notified().is_empty());
        let (config, _) = AlertingConfig::from_yaml(
            "events: [event.outgoing_only]\ndestinations:\n  - type: generic\n    url: https://hooks.example.com/x\n    events: [event.not_owned]\n",
        ).unwrap();
        let mut next = service.reconfigured(config);
        Arc::get_mut(&mut next).unwrap().http_client = None;
        next.notify_not_owned(&event);
        assert_eq!(next.lock_notified().len(), 1);
        assert!(!next.should_send(&next.config.destinations[0], &AlertEventType::OutgoingOnly));
        assert!(!next.should_send(
            &generic_dest(String::new(), vec![AlertEventType::OutgoingOnly]),
            &AlertEventType::NotOwned
        ));
    }

    #[tokio::test]
    async fn not_owned_chat_and_pagers_report_the_gap_and_share_a_stable_incident() {
        let mut event = outgoing_event();
        event.pps = Some(0);
        event.bps = Some(12345);
        event.raw_details =
            Some(serde_json::json!({"_prefixd":{"outgoing_pps":78},"private":"never-render"}));
        let service = warning_service();
        service.notify_not_owned(&event);
        let alert = service.lock_notified().pop().unwrap();
        let generic = serde_json::to_value(&alert).unwrap();
        assert_eq!(generic["event_type"], "event.not_owned");
        assert_eq!(generic["severity"], "warning");
        assert!(alert.mitigation_id.is_none());
        let pd = pagerduty::build_requests(&alert, "routing");
        let ops = opsgenie::build_requests(&alert, "us");
        assert_eq!(pd.len(), 1);
        assert_eq!(ops.len(), 1);
        assert_eq!(pd[0]["event_action"], "trigger");
        assert_eq!(ops[0].action, opsgenie::Action::Create);
        assert!(ops[0].payload["message"].as_str().unwrap().chars().count() <= 130);
        assert_eq!(pd[0]["dedup_key"], ops[0].payload["alias"]);
        for payload in [
            slack::build_payload(&alert, None).to_string(),
            discord::build_payload(&alert).to_string(),
            teams::build_payload(&alert).to_string(),
            telegram::build_message(&alert),
            pd[0].to_string(),
            ops[0].payload.to_string(),
            generic.to_string(),
        ] {
            for needle in [
                "fastnetmon",
                "203.0.113.10",
                "203.0.113.0/24",
                "0 pps",
                "12345 bps",
                "78 outgoing pps",
                "Add the address",
                "mute it at the detector",
                "one hour",
            ] {
                assert!(payload.contains(needle), "{needle}: {payload}");
            }
            assert!(!payload.contains("never-render"));
        }
        event.event_id = uuid::Uuid::new_v4();
        event.victim_ip = "203.0.113.99".into();
        event.pps = None;
        event.bps = None;
        event.raw_details = None;
        let restarted = warning_service();
        restarted.notify_not_owned(&event);
        let repeat = restarted.lock_notified().pop().unwrap();
        assert!(repeat.message.contains("rates not reported"));
        assert_eq!(
            pagerduty::build_payload(&repeat, "routing")["dedup_key"],
            pd[0]["dedup_key"]
        );
        assert_eq!(
            opsgenie::build_payload(&repeat)["alias"],
            ops[0].payload["alias"]
        );
        event.source = "é".repeat(crate::domain::MAX_STRING_LEN / 2);
        restarted.notify_not_owned(&event);
        let long = restarted.lock_notified().pop().unwrap();
        let page = pagerduty::build_payload(&long, "routing");
        assert!(page["payload"]["summary"].as_str().unwrap().len() <= 1024);
        assert_eq!(page["payload"]["custom_details"]["report"], long.message);
    }

    #[test]
    fn outgoing_only_is_filterable_and_needs_opt_in_on_explicit_lists() {
        let dest = test_dest();
        let svc = AlertingService::default();
        assert!(svc.should_send(&dest, &AlertEventType::OutgoingOnly));
        let global_filtered = AlertingService::new(AlertingConfig {
            destinations: vec![],
            events: vec![AlertEventType::MitigationCreated],
        });
        assert!(!global_filtered.should_send(&dest, &AlertEventType::OutgoingOnly));
        let explicit = DestinationConfig::Slack {
            webhook_url: "https://hooks.slack.com/test".into(),
            webhook_url_env: None,
            channel: None,
            events: vec![AlertEventType::MitigationCreated],
            operations: false,
        };
        assert!(!global_filtered.should_send(&explicit, &AlertEventType::OutgoingOnly));
        assert_eq!(
            serde_json::from_value::<AlertEventType>(serde_json::json!("event.outgoing_only"))
                .unwrap(),
            AlertEventType::OutgoingOnly
        );
        assert!(AlertEventType::ALL_STRINGS.contains(&"event.outgoing_only"));
        let (config, _) = AlertingConfig::from_yaml(
            "destinations:\n  - type: generic\n    url: https://hooks.example.com/x\n    events: [event.outgoing_only]\n",
        ).unwrap();
        assert!(
            global_filtered.should_send(&config.destinations[0], &AlertEventType::OutgoingOnly)
        );
    }

    #[test]
    fn outgoing_only_message_names_source_address_rates_and_silence() {
        let event = outgoing_event();
        let alert = Alert::outgoing_only(
            &event,
            "incoming 300 pps / 240000 bps, outgoing 200000 pps / 160000000 bps",
        );
        assert_eq!(alert.event_type, AlertEventType::OutgoingOnly);
        assert_eq!(alert.severity.label(), "warning");
        assert_eq!(alert.victim_ip.as_deref(), Some("203.0.113.10"));
        let event_id = event.event_id.to_string();
        assert_eq!(alert.incident_id.as_deref(), Some(event_id.as_str()));
        assert!(alert.mitigation_id.is_none());
        assert!(!alert.resolves());
        for needle in [
            "fastnetmon",
            "203.0.113.10",
            "incoming 300 pps / 240000 bps",
            "outgoing 200000 pps / 160000000 bps",
            "Some detectors, such as FastNetMon Community, report this host once",
        ] {
            assert!(
                alert.message.contains(needle),
                "{needle}: {}",
                alert.message
            );
        }
        let generic = serde_json::to_value(&alert).unwrap();
        assert_eq!(generic["event_type"], "event.outgoing_only");
        assert_eq!(generic["severity"], "warning");
        assert_eq!(generic["victim_ip"], "203.0.113.10");
        assert_eq!(generic["incident_id"], event_id.as_str());
        for payload in [
            slack::build_payload(&alert, None).to_string(),
            discord::build_payload(&alert).to_string(),
            teams::build_payload(&alert).to_string(),
            telegram::build_message(&alert),
            pagerduty::build_payload(&alert, "key").to_string(),
            opsgenie::build_payload(&alert).to_string(),
            generic.to_string(),
        ] {
            for needle in [
                "fastnetmon",
                "203.0.113.10",
                "Some detectors, such as FastNetMon Community, report this host once",
            ] {
                assert!(payload.contains(needle), "{needle}: {payload}");
            }
            assert!(payload.contains("200000 pps"), "{payload}");
        }
    }

    #[test]
    fn outgoing_only_pagerduty_and_opsgenie_key_by_event_id_and_left_open() {
        let event = outgoing_event();
        let alert = Alert::outgoing_only(&event, "incoming 0 pps, outgoing 1 pps");
        let key = event.event_id.to_string();
        let pd = pagerduty::build_requests(&alert, "routing");
        assert_eq!(pd.len(), 1);
        assert_eq!(pd[0]["event_action"], "trigger");
        assert_eq!(pd[0]["dedup_key"], key.as_str());
        assert_eq!(pd[0]["payload"]["severity"], "warning");
        let ops = opsgenie::build_requests(&alert, "us");
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].action, opsgenie::Action::Create);
        assert_eq!(ops[0].payload["alias"], key.as_str());
        assert_eq!(ops[0].payload["priority"], "P3");
        // A different report gets its own key, so an old open incident cannot
        // swallow it.
        let mut next = outgoing_event();
        next.event_id = uuid::Uuid::new_v4();
        let next = Alert::outgoing_only(&next, "incoming 0 pps, outgoing 1 pps");
        assert_ne!(
            pagerduty::build_payload(&next, "routing")["dedup_key"],
            pd[0]["dedup_key"]
        );
        assert_ne!(
            opsgenie::build_payload(&next)["alias"],
            ops[0].payload["alias"]
        );
    }

    /// Building the client fails when no CA certificate loads. That must fail
    /// only deliveries, to every kind of destination. Each fails at once, with
    /// an error that shows no URL or token, and releases its slot.
    #[tokio::test(start_paused = true)]
    async fn a_missing_http_client_fails_only_the_delivery() {
        let url = "https://alerts.example.org/seed-alert-secret";
        let kinds = DESTINATION_TYPES;
        let destinations: Vec<DestinationConfig> = serde_json::from_value(serde_json::json!([
            {"type": "slack", "webhook_url": url},
            {"type": "discord", "webhook_url": url},
            {"type": "teams", "webhook_url": url},
            {"type": "telegram", "bot_token": "seed-alert-secret", "chat_id": "1"},
            {"type": "pagerduty", "routing_key": "seed-alert-secret", "events_url": url},
            {"type": "opsgenie", "api_key": "seed-alert-secret", "region": "us"},
            {"type": "generic", "url": url, "secret": "seed-alert-secret"},
        ]))
        .unwrap();
        let destination_count = destinations.len();
        let per_destination = MAX_IN_FLIGHT_ALERT_DELIVERIES / destination_count;
        let mut svc = AlertingService::new(AlertingConfig {
            destinations,
            events: vec![],
        });
        Arc::get_mut(&mut svc).unwrap().http_client = None;
        let failed = || {
            kinds
                .iter()
                .map(|kind| ALERTS_SENT.with_label_values(&[*kind, "error"]).get())
                .collect::<Vec<_>>()
        };
        let before = failed();
        let start = tokio::time::Instant::now();
        let results = svc.dispatch(&Alert::test_alert()).await;
        assert!(start.elapsed().is_zero(), "a delivery was retried");
        assert_eq!(results.len(), kinds.len());
        for ((_, kind, result), expected) in results.iter().zip(kinds) {
            assert_eq!(kind, expected);
            // The exact text, so nothing from the destination is in it.
            assert_eq!(
                result.as_ref().unwrap_err(),
                "the HTTP client could not be built; check the CA certificates"
            );
        }
        for ((kind, before), after) in kinds.iter().zip(before).zip(failed()) {
            assert!(after > before, "{kind}: the failure was not counted");
        }

        for _ in 0..3 {
            svc.notify(Alert::test_alert());
        }
        for semaphore in &svc.destination_in_flight {
            assert_eq!(per_destination - semaphore.available_permits(), 3);
        }
        for semaphore in &svc.destination_in_flight {
            while semaphore.available_permits() < per_destination {
                tokio::task::yield_now().await;
            }
        }
        assert!(start.elapsed().is_zero(), "a slot was held for a retry");
    }

    #[test]
    fn test_destination_config_redacted() {
        let dest = DestinationConfig::Slack {
            webhook_url: "https://hooks.slack.com/secret".into(),
            webhook_url_env: None,
            channel: Some("#alerts".into()),
            events: vec![],
            operations: false,
        };
        let redacted = dest.redacted();
        assert_eq!(redacted["webhook_url"], "***");
        assert_eq!(redacted["channel"], "#alerts");
    }

    #[test]
    fn test_alert_serialization() {
        let alert = Alert::test_alert();
        let json = serde_json::to_string(&alert).unwrap();
        assert!(json.contains(r#""event_type":"test""#));
        assert!(json.contains("203.0.113.1"));
        // An enforced alert has no dry-run key, so consumers read it as real.
        assert!(!json.contains("dry_run"));
    }

    #[test]
    fn test_alert_reaches_destinations_whose_filter_excludes_mitigation_created() {
        let config = AlertingConfig {
            destinations: vec![],
            events: vec![AlertEventType::MitigationCreated],
        };
        let svc = AlertingService::new(config);
        // Negative control: before test alerts had their own event type, a
        // destination filtered to withdrawals never received one.
        let dest = DestinationConfig::Slack {
            webhook_url: "https://hooks.slack.com/test".into(),
            webhook_url_env: None,
            channel: None,
            events: vec![AlertEventType::MitigationWithdrawn],
            operations: false,
        };
        assert!(!svc.should_send(&dest, &AlertEventType::MitigationCreated));
        assert!(svc.should_send(&dest, &AlertEventType::Test));
    }

    fn dry_run_mitigation() -> Mitigation {
        use crate::config::OperationMode;
        use crate::domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, MitigationIntent,
        };
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: Some("cust_example".into()),
                service_id: None,
                pop: "iad1".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: "203.0.113.10/32".into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 60,
                reason: "test".into(),

                unban_hold_seconds: 0,
            },
            "203.0.113.10".into(),
            AttackVector::UdpFlood,
        );
        mitigation.origin_mode = Some(OperationMode::DryRun);
        mitigation
    }

    fn end_request(m: &Mitigation, expired: bool) -> WithdrawalRequest {
        let (kind, actor) = if expired {
            ("system", "scheduler")
        } else {
            ("operator", "alice")
        };
        WithdrawalRequest::new(m, expired, kind, actor, "test".into(), false).unwrap()
    }

    #[test]
    fn origin_matches_admission_and_completion_audits() {
        use crate::observability::AuditEntry;
        let mut m = dry_run_mitigation();
        m.activate();
        let mut cases = Vec::new();
        for actor in [
            CreationActor::Operator("token:noc".into()),
            CreationActor::Detector {
                source: "edge".into(),
                actor_type: ActorType::Detector,
                actor_id: "token:ingest".into(),
                automation_revision: 0,
            },
        ] {
            cases.push((
                Alert::mitigation_created(&m, &actor),
                AuditEntry::mitigation_created(&m, &actor),
            ));
        }
        let unban = crate::domain::prepare_detector_withdrawal(
            std::slice::from_ref(&m),
            &m,
            "edge",
            "operator",
            "admin",
            "unban".into(),
            false,
            None,
            m.created_at,
        )
        .unwrap();
        let mut held = m.clone();
        held.deferred_by = Some(crate::domain::DeferredUnban {
            operation_id: uuid::Uuid::new_v4(),
            event_id: m.triggering_event_id,
            source: "alertmanager".into(),
            actor_type: "detector".into(),
            actor: "webhook:alerts".into(),
            reason: "resolved".into(),
            deferred_at: m.created_at,
        });
        let repair = |actor| {
            WithdrawalRequest::new(&m, false, "system", actor, "unsafe".into(), false).unwrap()
        };
        for request in [
            end_request(&m, false),
            end_request(&m, true),
            unban,
            crate::domain::deferred_withdrawal_request(&held, false).unwrap(),
            crate::domain::safelisted_withdrawal_request(&m, true, None).unwrap(),
            repair("source-safety-recheck"),
            repair("inventory-recheck"),
        ] {
            cases.push((
                Alert::mitigation_ended(&m, &request),
                request.audit_entry(&m),
            ));
        }
        for (alert, audit) in cases {
            let (kind, id) = match audit.details["source"].as_str() {
                Some(source) => ("detector", source),
                None => (
                    audit.actor_type.as_str(),
                    audit.actor_id.as_deref().unwrap(),
                ),
            };
            assert_eq!(alert.actor_type.as_deref(), Some(kind), "{id}");
            assert_eq!(alert.actor_id.as_deref(), Some(id));
            let expected = match audit.action.as_str() {
                "create" => AlertEventType::MitigationCreated,
                "withdraw" => AlertEventType::MitigationWithdrawn,
                "expire" => AlertEventType::MitigationExpired,
                action => panic!("unexpected audit action {action}"),
            };
            assert_eq!(alert.event_type, expected);
        }
    }

    const HOSTILE: &str = "noc@channel<!here><@123>`[x](https://a.example)\n&</code>\\_*";
    const CLEAN: &str = "noc@channel<!here><@123>`[x](https://a.example)&</code>\\_*";

    fn actor_alerts() -> impl Iterator<Item = (Alert, &'static str)> {
        let m = dry_run_mitigation();
        ["jane.doe@example.org", "token:noc", "José García", HOSTILE]
            .into_iter()
            .map(move |name| {
                let actor = CreationActor::Operator(name.into());
                let audit = crate::observability::AuditEntry::mitigation_created(&m, &actor);
                assert_eq!(audit.actor_id.as_deref(), Some(name));
                (
                    Alert::mitigation_created(&m, &actor),
                    if name == HOSTILE { CLEAN } else { name },
                )
            })
    }

    #[test]
    fn actor_display_generic() {
        for (alert, name) in actor_alerts() {
            assert_eq!(serde_json::to_value(alert).unwrap()["actor_id"], name);
        }
    }

    #[test]
    fn actor_display_pagerduty() {
        for (alert, name) in actor_alerts() {
            assert_eq!(
                pagerduty::build_payload(&alert, "key")["payload"]["custom_details"]["actor_id"],
                name
            );
        }
    }

    #[test]
    fn actor_display_opsgenie() {
        for (alert, name) in actor_alerts() {
            assert_eq!(opsgenie::build_payload(&alert)["details"]["actor_id"], name);
        }
    }

    #[test]
    fn actor_display_close_note() {
        let m = dry_run_mitigation();
        for (created, name) in actor_alerts() {
            let request = WithdrawalRequest::new(
                &m,
                false,
                "operator",
                created.actor_id.as_deref().unwrap(),
                "test".into(),
                false,
            )
            .unwrap();
            let end = Alert::mitigation_ended(&m, &request);
            assert_eq!(
                opsgenie::build_close_payload(&end)["note"],
                format!("{}: {}. By {name} (operator).", end.title, end.message)
            );
        }
    }

    #[test]
    fn actor_display_slack() {
        for (alert, name) in actor_alerts() {
            let payload = slack::build_payload(&alert, None);
            assert_eq!(
                payload["blocks"][2]["fields"][2],
                serde_json::json!({
                    "type": "plain_text", "text": format!("By {name} (operator)")
                })
            );
        }
    }

    #[test]
    fn actor_display_slack_fallback() {
        for (alert, name) in actor_alerts() {
            let payload = slack::build_payload(&alert, None);
            let expected = if name == CLEAN {
                "noc@channel&lt;!here&gt;&lt;@123&gt;ˋ[x](https://a.example)&amp;&lt;/code&gt;\\_*"
            } else {
                name
            };
            assert_eq!(
                payload["text"],
                format!(
                    "{}: {}. By `{expected} (operator)`",
                    alert.title, alert.message
                )
            );
            assert_eq!(payload["parse"], "none");
            assert!(payload.get("link_names").is_none());
        }
    }

    #[test]
    fn actor_display_discord() {
        for (alert, name) in actor_alerts() {
            let payload = discord::build_payload(&alert);
            let field = &payload["embeds"][0]["fields"][0];
            assert_eq!(field["name"], "By");
            let text = field["value"].as_str().unwrap();
            assert_eq!(text, format!("`{} (operator)`", name.replace('`', "ˋ")));
            assert_eq!(text.matches('`').count(), 2);
            assert_eq!(payload["allowed_mentions"]["parse"], serde_json::json!([]));
        }
    }

    #[test]
    fn actor_display_telegram() {
        for (alert, name) in actor_alerts() {
            let expected = if name == CLEAN {
                "noc@channel&lt;!here&gt;&lt;@123&gt;`[x](https://a.example)&amp;&lt;/code&gt;\\_*"
            } else {
                name
            };
            assert!(
                telegram::build_message(&alert)
                    .lines()
                    .any(|line| line == format!("<b>By</b> <code>{expected} (operator)</code>"))
            );
        }
    }

    #[test]
    fn actor_display_teams() {
        for (alert, name) in actor_alerts() {
            let expected = match name {
                CLEAN => {
                    r"noc\@channel\<\!here\>\<\@123\>\`\[x\]\(https:\/\/a\.example\)\&\<\/code\>\\\_\*"
                }
                "jane.doe@example.org" => r"jane\.doe\@example\.org",
                other => other,
            };
            let card = teams::build_payload(&alert);
            let fact = &card["attachments"][0]["content"]["body"][2]["facts"][2];
            assert_eq!(fact["title"], "By");
            assert_eq!(fact["value"], format!("{expected} (operator)"));
        }
    }

    #[test]
    fn actor_display_source_limits() {
        let m = dry_run_mitigation();
        let source = "é".repeat(crate::domain::MAX_STRING_LEN / 2);
        for name in [source.clone(), format!("{source}extra")] {
            let alert = Alert::mitigation_created(&m, &CreationActor::detector(&name));
            assert_eq!(alert.actor_id.as_deref(), Some(source.as_str()));
        }
        let source = "a".repeat(crate::domain::MAX_STRING_LEN);
        let alert = Alert::mitigation_created(&m, &CreationActor::detector(&source));
        assert_eq!(alert.actor_id.as_deref(), Some(source.as_str()));
        let payload = discord::build_payload(&alert);
        let text = payload["embeds"][0]["fields"][0]["value"].as_str().unwrap();
        assert!(text.ends_with("… (detector)`") && text.encode_utf16().count() <= 1024);
    }

    #[test]
    fn origin_does_not_change_incident_keys() {
        let m = dry_run_mitigation();
        let created = Alert::mitigation_created(&m, &CreationActor::detector("edge"));
        let trigger = pagerduty::build_payload(&created, "key");
        let open = opsgenie::build_payload(&created);
        let id = m.mitigation_id.to_string();
        assert_eq!(trigger["dedup_key"], id);
        assert_eq!(open["alias"], id);
        for expired in [false, true] {
            let end = Alert::mitigation_ended(&m, &end_request(&m, expired));
            let resolve = pagerduty::build_payload(&end, "key");
            assert_eq!(resolve["event_action"], "resolve");
            assert_eq!(resolve["dedup_key"], trigger["dedup_key"]);
            let close = opsgenie::build_requests(&end, "us");
            assert_eq!(
                close[0].url,
                format!("https://api.opsgenie.com/v2/alerts/{id}/close?identifierType=alias")
            );
            let actor = if expired { "scheduler" } else { "alice" };
            assert!(close[0].payload["note"].as_str().unwrap().contains(actor));
            assert_eq!(resolve["payload"]["custom_details"]["actor_id"], actor);
        }
    }

    #[test]
    fn origin_only_appends_two_keys_to_legacy_json() {
        let mut m = dry_run_mitigation();
        m.origin_mode = None;
        m.mitigation_id = uuid::Uuid::nil();
        let mut alert = Alert::mitigation_created(&m, &CreationActor::Operator("alice".into()));
        alert.timestamp = jiff::Timestamp::UNIX_EPOCH;
        let legacy = r#"{"event_type":"mitigation.created","severity":"warning","title":"Mitigation Created","message":"discard mitigation for 203.0.113.10 (udp_flood) in iad1","source":"prefixd","timestamp":"1970-01-01T00:00:00Z","mitigation_id":"00000000-0000-0000-0000-000000000000","victim_ip":"203.0.113.10","customer_id":"cust_example","vector":"udp_flood","action_type":"discard","pop":"iad1"}"#;
        let old: Alert = serde_json::from_str(legacy).unwrap();
        assert_eq!(serde_json::to_string(&old).unwrap(), legacy);
        let encoded = serde_json::to_string(&alert).unwrap();
        assert_eq!(
            encoded,
            format!(
                r#"{},"actor_type":"operator","actor_id":"alice"}}"#,
                legacy.trim_end_matches('}')
            )
        );
    }

    #[test]
    fn dry_run_mitigation_alerts_are_marked_in_every_field() {
        let mut mitigation = dry_run_mitigation();
        for alert in [
            Alert::mitigation_created(&mitigation, &CreationActor::detector("edge")),
            Alert::mitigation_ended(&mitigation, &end_request(&mitigation, false)),
            Alert::mitigation_ended(&mitigation, &end_request(&mitigation, true)),
        ] {
            assert!(alert.dry_run);
            assert!(alert.title.starts_with("Dry Run: "), "{}", alert.title);
            assert!(alert.message.ends_with("dry run, not announced"));
            let json = serde_json::to_value(&alert).unwrap();
            assert_eq!(json["dry_run"], serde_json::json!(true));
        }

        // An enforced mitigation keeps the unchanged title, text and payload.
        mitigation.origin_mode = None;
        let alert = Alert::mitigation_created(&mitigation, &CreationActor::detector("edge"));
        assert!(!alert.dry_run);
        assert_eq!(alert.title, "Mitigation Created");
        assert!(
            serde_json::to_value(&alert)
                .unwrap()
                .get("dry_run")
                .is_none()
        );
    }

    #[test]
    fn slack_payload_annotates_dry_run_alerts() {
        let alert =
            Alert::mitigation_created(&dry_run_mitigation(), &CreationActor::detector("edge"));
        let payload = slack::build_payload(&alert, None);
        let fields = payload["blocks"][2]["fields"].as_array().unwrap();
        assert!(
            fields
                .iter()
                .any(|field| field["text"] == "*Mode:* dry run, not announced")
        );
    }

    #[test]
    fn every_chat_format_marks_dry_run_without_marking_enforced_alerts() {
        let mut mitigation = dry_run_mitigation();
        for dry_run in [true, false] {
            if !dry_run {
                mitigation.origin_mode = None;
            }
            let alert = Alert::mitigation_created(&mitigation, &CreationActor::detector("edge"));
            for payload in [
                slack::build_payload(&alert, None).to_string(),
                discord::build_payload(&alert).to_string(),
                teams::build_payload(&alert).to_string(),
                telegram::build_message(&alert),
            ] {
                assert_eq!(
                    payload.contains("dry run, not announced"),
                    dry_run,
                    "{payload}"
                );
                assert_eq!(payload.contains("Dry Run:"), dry_run, "{payload}");
            }
        }
    }

    #[test]
    fn test_validate_empty_config_ok() {
        let config = AlertingConfig::default();
        assert!(config.validate().is_empty());
    }

    #[test]
    fn test_validate_missing_webhook_url() {
        let config = AlertingConfig {
            destinations: vec![DestinationConfig::Slack {
                webhook_url: "".into(),
                webhook_url_env: None,
                channel: None,
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = config.validate();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("webhook_url is required"));
    }

    #[test]
    fn test_validate_redacted_sentinel_rejected() {
        let config = AlertingConfig {
            destinations: vec![DestinationConfig::Discord {
                webhook_url: "***".into(),
                webhook_url_env: None,
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = config.validate();
        assert!(errors[0].contains("webhook_url is required"));
    }

    #[test]
    fn test_validate_telegram_missing_fields() {
        let config = AlertingConfig {
            destinations: vec![DestinationConfig::Telegram {
                bot_token: "".into(),
                bot_token_env: None,
                chat_id: "".into(),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = config.validate();
        assert_eq!(errors.len(), 2);
    }

    #[test]
    fn test_validate_opsgenie_bad_region() {
        let config = AlertingConfig {
            destinations: vec![DestinationConfig::Opsgenie {
                api_key: "key123".into(),
                api_key_env: None,
                region: "ap".into(),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = config.validate();
        assert!(errors[0].contains("region must be"));
    }

    #[test]
    fn test_validate_rejects_non_https_webhook() {
        let config = AlertingConfig {
            destinations: vec![DestinationConfig::Slack {
                webhook_url: "http://example.com/hook".into(),
                webhook_url_env: None,
                channel: None,
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = config.validate();
        assert!(errors.iter().any(|e| e.contains("must use https")));
    }

    #[test]
    fn test_validate_rejects_link_local_url() {
        let config = AlertingConfig {
            destinations: vec![DestinationConfig::Generic {
                url: "https://169.254.169.254/latest/meta-data".into(),
                url_env: None,
                secret: None,
                secret_env: None,
                headers: HashMap::new(),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = config.validate();
        assert!(errors.iter().any(|e| e.contains("host IP is not allowed")));
    }

    #[test]
    fn destination_url_validation_covers_literal_address_classes() {
        let destinations = [
            ("slack", "webhook_url"),
            ("discord", "webhook_url"),
            ("teams", "webhook_url"),
            ("pagerduty", "events_url"),
            ("generic", "url"),
        ];
        let mut cases = vec![
            (
                "not a URL with request-secret".to_string(),
                Some("must be a valid URL"),
            ),
            (
                "https://[::1/request-secret".to_string(),
                Some("must be a valid URL"),
            ),
            (
                "http://example.com/request-secret".to_string(),
                Some("must use https"),
            ),
            (
                "ftp://example.com/request-secret".to_string(),
                Some("must use https"),
            ),
            (
                "https://localhost/request-secret".to_string(),
                Some("host is not allowed"),
            ),
            (
                "https://sub.LOCALHOST/request-secret".to_string(),
                Some("host is not allowed"),
            ),
            (
                "https://localhost./request-secret".to_string(),
                Some("host is not allowed"),
            ),
            (
                "https://sub.LOCALHOST./request-secret".to_string(),
                Some("host is not allowed"),
            ),
        ];
        for host in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "0.0.0.0",
            "2130706433",
            "[::1]",
            "[0:0:0:0:0:0:0:1]",
            "[fe80::1]",
            "[fc00::1]",
            "[fdff::1]",
            "[::]",
            "[ff02::1]",
            "[2001:db8::1]",
            "[::ffff:10.0.0.1]",
            "[::ffff:172.16.0.1]",
            "[::ffff:192.168.0.1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:7f00:1]",
            "[::ffff:169.254.169.254]",
            "[::ffff:224.0.0.1]",
            "[::ffff:255.255.255.255]",
            "[::ffff:192.0.2.1]",
            "[::ffff:0.0.0.0]",
        ] {
            cases.push((
                format!("https://user:request-secret@{host}/hook?token=request-secret"),
                Some("host IP is not allowed"),
            ));
        }
        for host in [
            "example.com",
            "alerts.example.com",
            "8.8.8.8",
            "[2606:4700:4700::1111]",
            "[::ffff:8.8.8.8]",
        ] {
            cases.push((format!("https://{host}/hook?token=request-secret"), None));
        }

        for (kind, field) in destinations {
            for (url, rejection) in &cases {
                let mut destination = serde_json::json!({ "type": kind });
                destination[field] = url.clone().into();
                if kind == "pagerduty" {
                    destination["routing_key"] = "routing-secret".into();
                }
                let config: AlertingConfig = serde_json::from_value(serde_json::json!({
                    "destinations": [destination],
                }))
                .unwrap();
                let expected = rejection
                    .map(|message| format!("destination[0] ({kind}): {field} {message}"))
                    .into_iter()
                    .collect::<Vec<_>>();
                assert_eq!(config.validate(), expected, "{kind}: {url}");
            }
        }
    }

    fn merge_api_json(
        current: &AlertingConfig,
        incoming_json: serde_json::Value,
    ) -> (AlertingConfig, Vec<String>) {
        let entries: Vec<ApiAlertDestination> =
            serde_json::from_value(incoming_json["destinations"].clone()).unwrap();
        let (sources, destinations): (Vec<_>, Vec<_>) = entries
            .into_iter()
            .map(|entry| (entry.saved_index, entry.destination))
            .unzip();
        let events = incoming_json
            .get("events")
            .cloned()
            .map(|v| serde_json::from_value(v).unwrap())
            .unwrap_or_default();
        let mut incoming = AlertingConfig {
            destinations,
            events,
        };
        let errors = incoming.merge_secrets(current, &sources);
        (incoming, errors)
    }

    #[test]
    fn test_merge_secrets_preserves_existing() {
        let current = AlertingConfig {
            destinations: vec![DestinationConfig::Slack {
                webhook_url: "https://hooks.slack.com/real-secret".into(),
                webhook_url_env: None,
                channel: Some("#alerts".into()),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let mut incoming = AlertingConfig {
            destinations: vec![DestinationConfig::Slack {
                webhook_url: "***".into(),
                webhook_url_env: None,
                channel: Some("#new-channel".into()),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = incoming.merge_secrets(&current, &[Some(0)]);
        assert!(errors.is_empty(), "{errors:?}");
        if let DestinationConfig::Slack {
            webhook_url,
            channel,
            ..
        } = &incoming.destinations[0]
        {
            assert_eq!(webhook_url, "https://hooks.slack.com/real-secret");
            assert_eq!(channel.as_deref(), Some("#new-channel"));
        } else {
            panic!("expected Slack");
        }
    }

    #[test]
    fn test_merge_secrets_new_dest_with_redacted_fails() {
        let current = AlertingConfig::default();
        let mut incoming = AlertingConfig {
            destinations: vec![DestinationConfig::Discord {
                webhook_url: "***".into(),
                webhook_url_env: None,
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let errors = incoming.merge_secrets(&current, &[None]);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("destination[0] (discord)"), "{errors:?}");
        assert!(errors[0].contains("without saved_index"), "{errors:?}");
        assert!(errors[0].contains("enter the secret again"), "{errors:?}");
    }

    #[test]
    fn test_merge_secrets_generic_by_saved_index() {
        let current = AlertingConfig {
            destinations: vec![DestinationConfig::Generic {
                url: "https://example.com/hook".into(),
                url_env: None,
                secret: Some("real-secret".into()),
                secret_env: None,
                headers: HashMap::new(),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let mut incoming = AlertingConfig {
            destinations: vec![DestinationConfig::Generic {
                url: "https://example.com/hook".into(),
                url_env: None,
                secret: Some("***".into()),
                secret_env: None,
                headers: HashMap::new(),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        // Without saved_index, matching by URL is no longer guessed.
        let without_pos = incoming.clone().merge_secrets(&current, &[None]);
        assert_eq!(without_pos.len(), 1, "{without_pos:?}");
        assert!(without_pos[0].contains("without saved_index"));

        let errors = incoming.merge_secrets(&current, &[Some(0)]);
        assert!(errors.is_empty(), "{errors:?}");
        if let DestinationConfig::Generic { secret, .. } = &incoming.destinations[0] {
            assert_eq!(secret.as_deref(), Some("real-secret"));
        }
    }

    fn alerting_from_json(value: serde_json::Value) -> AlertingConfig {
        serde_json::from_value(value).unwrap()
    }

    /// Slack channel may change freely with a kept secret because `saved_index`
    /// pins the source destination: swapping card 0 to `#b` keeps S1 and S2,
    /// and removing card 1 while renaming card 0 to `#b` keeps S1 (never S2).
    #[test]
    fn redacted_slack_channel_swap_and_remove_rename_keep_each_saved_url() {
        let current = alerting_from_json(serde_json::json!({
            "destinations": [
                {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T1/B1/secret-one",
                    "channel": "#a",
                },
                {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T1/B2/secret-two",
                    "channel": "#b",
                },
            ],
        }));

        // Change card 0 to #b while card 1 stays #b: each keeps its own saved URL.
        let (merged, errors) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [
                    { "saved_index": 0, "type": "slack", "webhook_url": "***", "channel": "#b" },
                    { "saved_index": 1, "type": "slack", "webhook_url": "***", "channel": "#b" },
                ],
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        let urls: Vec<_> = merged
            .destinations
            .iter()
            .map(|dest| match dest {
                DestinationConfig::Slack { webhook_url, .. } => webhook_url.as_str(),
                _ => panic!("expected Slack"),
            })
            .collect();
        assert_eq!(
            urls,
            [
                "https://hooks.slack.com/services/T1/B1/secret-one",
                "https://hooks.slack.com/services/T1/B2/secret-two",
            ]
        );

        // Remove card 1 (#b, S2) and rename card 0 (#a -> #b): keeps S1, never steals S2.
        let (merged, errors) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [
                    { "saved_index": 0, "type": "slack", "webhook_url": "***", "channel": "#b" },
                ],
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        let DestinationConfig::Slack { webhook_url, .. } = &merged.destinations[0] else {
            panic!("expected Slack");
        };
        assert_eq!(
            webhook_url,
            "https://hooks.slack.com/services/T1/B1/secret-one"
        );
    }

    #[test]
    fn redacted_slack_reorder_and_delete_keep_each_saved_url() {
        let current = alerting_from_json(serde_json::json!({
            "destinations": [
                {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T1/B1/secret-one",
                    "channel": "#a",
                },
                {
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T1/B2/secret-two",
                    "channel": "#b",
                },
            ],
        }));

        // Reorder [card 1, card 0] keeps [S2, S1].
        let (merged, errors) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [
                    { "saved_index": 1, "type": "slack", "webhook_url": "***", "channel": "#b" },
                    { "saved_index": 0, "type": "slack", "webhook_url": "***", "channel": "#a" },
                ],
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        let urls: Vec<_> = merged
            .destinations
            .iter()
            .map(|dest| match dest {
                DestinationConfig::Slack { webhook_url, .. } => webhook_url.as_str(),
                _ => panic!("expected Slack"),
            })
            .collect();
        assert_eq!(
            urls,
            [
                "https://hooks.slack.com/services/T1/B2/secret-two",
                "https://hooks.slack.com/services/T1/B1/secret-one",
            ]
        );

        // Delete card 0: remaining card 1 keeps S2.
        let (merged, errors) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [
                    { "saved_index": 1, "type": "slack", "webhook_url": "***", "channel": "#b" },
                ],
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        let DestinationConfig::Slack { webhook_url, .. } = &merged.destinations[0] else {
            panic!("expected Slack");
        };
        assert_eq!(
            webhook_url,
            "https://hooks.slack.com/services/T1/B2/secret-two"
        );
    }

    /// Two-step target change with kept secret for every type whose target
    /// cannot change with a kept secret: OpsGenie (`region`), PagerDuty
    /// (`events_url`), Telegram (`chat_id`), and Generic (`url`).
    /// Step 1 refuses and names `destination[0]` (the edited card, not card 1)
    /// without leaking any secret. Step 2 re-enters the secret on card 0 and
    /// preserves card 1's saved secret.
    #[test]
    fn changed_target_with_kept_secret_refuses_edited_card_and_recovers_after_reentry() {
        let cases = [
            (
                "opsgenie",
                "region",
                "api_key",
                serde_json::json!([
                    { "type": "opsgenie", "api_key": "og-secret-1", "region": "us" },
                    { "type": "opsgenie", "api_key": "og-secret-2", "region": "eu" },
                ]),
                serde_json::json!([
                    { "saved_index": 0, "type": "opsgenie", "api_key": "***", "region": "eu" },
                    { "saved_index": 1, "type": "opsgenie", "api_key": "***", "region": "eu" },
                ]),
                serde_json::json!([
                    { "saved_index": 0, "type": "opsgenie", "api_key": "og-secret-1-new", "region": "eu" },
                    { "saved_index": 1, "type": "opsgenie", "api_key": "***", "region": "eu" },
                ]),
                "og-secret-1",
                "og-secret-1-new",
                "og-secret-2",
            ),
            (
                "pagerduty",
                "events_url",
                "routing_key",
                serde_json::json!([
                    { "type": "pagerduty", "routing_key": "pd-secret-1", "events_url": "https://events.pagerduty.com/v2/enqueue" },
                    { "type": "pagerduty", "routing_key": "pd-secret-2", "events_url": "https://events.eu.pagerduty.com/v2/enqueue" },
                ]),
                serde_json::json!([
                    { "saved_index": 0, "type": "pagerduty", "routing_key": "***", "events_url": "https://events.eu.pagerduty.com/v2/enqueue" },
                    { "saved_index": 1, "type": "pagerduty", "routing_key": "***", "events_url": "https://events.eu.pagerduty.com/v2/enqueue" },
                ]),
                serde_json::json!([
                    { "saved_index": 0, "type": "pagerduty", "routing_key": "pd-secret-1-new", "events_url": "https://events.eu.pagerduty.com/v2/enqueue" },
                    { "saved_index": 1, "type": "pagerduty", "routing_key": "***", "events_url": "https://events.eu.pagerduty.com/v2/enqueue" },
                ]),
                "pd-secret-1",
                "pd-secret-1-new",
                "pd-secret-2",
            ),
            (
                "telegram",
                "chat_id",
                "bot_token",
                serde_json::json!([
                    { "type": "telegram", "bot_token": "111:tg-secret-1", "chat_id": "-1001" },
                    { "type": "telegram", "bot_token": "222:tg-secret-2", "chat_id": "-1002" },
                ]),
                serde_json::json!([
                    { "saved_index": 0, "type": "telegram", "bot_token": "***", "chat_id": "-1002" },
                    { "saved_index": 1, "type": "telegram", "bot_token": "***", "chat_id": "-1002" },
                ]),
                serde_json::json!([
                    { "saved_index": 0, "type": "telegram", "bot_token": "111:tg-secret-1-new", "chat_id": "-1002" },
                    { "saved_index": 1, "type": "telegram", "bot_token": "***", "chat_id": "-1002" },
                ]),
                "tg-secret-1",
                "111:tg-secret-1-new",
                "222:tg-secret-2",
            ),
            (
                "generic",
                "url",
                "secret",
                serde_json::json!([
                    {
                        "type": "generic",
                        "url": "https://a.example/hook",
                        "secret": "gen-secret-1",
                        "headers": { "X-Auth": "hdr-secret-1" },
                    },
                    {
                        "type": "generic",
                        "url": "https://b.example/hook",
                        "secret": "gen-secret-2",
                        "headers": { "X-Auth": "hdr-secret-2" },
                    },
                ]),
                serde_json::json!([
                    {
                        "saved_index": 0,
                        "type": "generic",
                        "url": "https://b.example/hook",
                        "secret": "***",
                        "headers": { "X-Auth": "***" },
                    },
                    {
                        "saved_index": 1,
                        "type": "generic",
                        "url": "***",
                        "secret": "***",
                        "headers": { "X-Auth": "***" },
                    },
                ]),
                serde_json::json!([
                    {
                        "saved_index": 0,
                        "type": "generic",
                        "url": "https://b.example/hook",
                        "secret": "gen-secret-1-new",
                        "headers": { "X-Auth": "hdr-secret-1-new" },
                    },
                    {
                        "saved_index": 1,
                        "type": "generic",
                        "url": "***",
                        "secret": "***",
                        "headers": { "X-Auth": "***" },
                    },
                ]),
                "gen-secret-1",
                "gen-secret-1-new",
                "gen-secret-2",
            ),
        ];

        for (
            kind,
            target_field,
            secret_field,
            saved,
            step1,
            step2,
            old_secret1,
            new_secret1,
            secret2,
        ) in cases
        {
            let current = alerting_from_json(serde_json::json!({ "destinations": saved }));
            let (_, errs1) = merge_api_json(&current, serde_json::json!({ "destinations": step1 }));
            assert!(!errs1.is_empty(), "{kind}: expected refusal on step 1");
            for err in &errs1 {
                assert!(
                    err.starts_with(&format!("destination[0] ({kind}):")),
                    "{kind}: must name edited card destination[0], got {errs1:?}"
                );
                assert!(
                    err.contains(&format!("changing {target_field}")),
                    "{kind}: {err}"
                );
                assert!(err.contains("enter the secret again"), "{kind}: {err}");
                assert!(!err.contains(old_secret1), "{kind}: leaked secret: {err}");
                assert!(!err.contains(secret2), "{kind}: leaked secret2: {err}");
                assert!(
                    !err.contains("hdr-secret-1"),
                    "{kind}: leaked header: {err}"
                );
            }

            let (merged2, errs2) =
                merge_api_json(&current, serde_json::json!({ "destinations": step2 }));
            assert!(errs2.is_empty(), "{kind} step 2: {errs2:?}");
            let v = serde_json::to_value(&merged2).unwrap();
            assert_eq!(v["destinations"][0][secret_field], new_secret1, "{kind}");
            assert_eq!(v["destinations"][1][secret_field], secret2, "{kind}");
        }
    }

    /// Every destination type refuses missing `saved_index`, out-of-range
    /// `saved_index`, duplicate `saved_index`, and mismatched destination type
    /// without leaking any saved secret.
    #[test]
    fn every_redacted_destination_type_enforces_saved_index_rules() {
        let cases = [
            (
                "slack",
                serde_json::json!({
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T/B/secret-slack",
                    "channel": "#alerts",
                }),
                serde_json::json!({
                    "type": "slack", "webhook_url": "***", "channel": "#alerts",
                }),
                "discord",
                serde_json::json!({
                    "type": "discord",
                    "webhook_url": "https://discord.com/api/webhooks/9/other-secret",
                }),
                "secret-slack",
            ),
            (
                "discord",
                serde_json::json!({
                    "type": "discord",
                    "webhook_url": "https://discord.com/api/webhooks/1/secret-discord",
                }),
                serde_json::json!({ "type": "discord", "webhook_url": "***" }),
                "slack",
                serde_json::json!({
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T/B/other-secret",
                }),
                "secret-discord",
            ),
            (
                "teams",
                serde_json::json!({
                    "type": "teams",
                    "webhook_url": "https://example.webhook.office.com/webhookb2/secret-teams",
                }),
                serde_json::json!({ "type": "teams", "webhook_url": "***" }),
                "slack",
                serde_json::json!({
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T/B/other-secret",
                }),
                "secret-teams",
            ),
            (
                "telegram",
                serde_json::json!({
                    "type": "telegram", "bot_token": "123:secret-telegram", "chat_id": "12345",
                }),
                serde_json::json!({
                    "type": "telegram", "bot_token": "***", "chat_id": "12345",
                }),
                "slack",
                serde_json::json!({
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T/B/other-secret",
                }),
                "secret-telegram",
            ),
            (
                "pagerduty",
                serde_json::json!({
                    "type": "pagerduty",
                    "routing_key": "secret-pagerduty",
                    "events_url": "https://events.pagerduty.com/v2/enqueue",
                }),
                serde_json::json!({
                    "type": "pagerduty",
                    "routing_key": "***",
                    "events_url": "https://events.pagerduty.com/v2/enqueue",
                }),
                "slack",
                serde_json::json!({
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T/B/other-secret",
                }),
                "secret-pagerduty",
            ),
            (
                "opsgenie",
                serde_json::json!({
                    "type": "opsgenie", "api_key": "secret-opsgenie", "region": "us",
                }),
                serde_json::json!({
                    "type": "opsgenie", "api_key": "***", "region": "us",
                }),
                "slack",
                serde_json::json!({
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T/B/other-secret",
                }),
                "secret-opsgenie",
            ),
            (
                "generic",
                serde_json::json!({
                    "type": "generic",
                    "url": "https://example.com/hook",
                    "secret": "secret-generic",
                }),
                serde_json::json!({
                    "type": "generic", "url": "***", "secret": "***",
                }),
                "slack",
                serde_json::json!({
                    "type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T/B/other-secret",
                }),
                "secret-generic",
            ),
        ];

        for (kind, current_dest, incoming_dest, other_kind, other_dest, secret) in cases {
            let current = alerting_from_json(serde_json::json!({
                "destinations": [current_dest, other_dest],
            }));

            // 1. Missing saved_index.
            let (_, missing_errs) = merge_api_json(
                &current,
                serde_json::json!({ "destinations": [incoming_dest.clone()] }),
            );
            assert_eq!(missing_errs.len(), 1, "{kind} missing: {missing_errs:?}");
            assert!(
                missing_errs[0].contains("without saved_index"),
                "{kind}: {missing_errs:?}"
            );
            assert!(!missing_errs[0].contains(secret));

            // 2. Out-of-range saved_index.
            let mut oob = incoming_dest.clone();
            oob["saved_index"] = 99.into();
            let (_, oob_errs) =
                merge_api_json(&current, serde_json::json!({ "destinations": [oob] }));
            assert_eq!(oob_errs.len(), 1, "{kind} oob: {oob_errs:?}");
            assert!(oob_errs[0].contains("out of range"), "{kind}: {oob_errs:?}");
            assert!(!oob_errs[0].contains(secret));

            // 3. Wrong destination type at saved_index.
            let mut wrong_type = incoming_dest.clone();
            wrong_type["saved_index"] = 1.into();
            let (_, wt_errs) = merge_api_json(
                &current,
                serde_json::json!({ "destinations": [wrong_type] }),
            );
            assert_eq!(wt_errs.len(), 1, "{kind} wrong type: {wt_errs:?}");
            assert!(
                wt_errs[0].contains(&format!("saved destination is {other_kind}")),
                "{kind}: {wt_errs:?}"
            );
            assert!(!wt_errs[0].contains(secret));

            // 4. Same saved_index claimed twice.
            let mut with_pos = incoming_dest.clone();
            with_pos["saved_index"] = 0.into();
            let (merged, dup_errs) = merge_api_json(
                &current,
                serde_json::json!({ "destinations": [with_pos.clone(), with_pos] }),
            );
            assert_eq!(dup_errs.len(), 1, "{kind} dup: {dup_errs:?}");
            assert!(
                dup_errs[0].contains(&format!("destination[1] ({kind})")),
                "{kind}: {dup_errs:?}"
            );
            assert!(dup_errs[0].contains("already used"), "{kind}: {dup_errs:?}");
            assert!(!dup_errs[0].contains(secret), "{kind}: {dup_errs:?}");
            let serialized = serde_json::to_string(&merged).unwrap();
            assert_eq!(
                serialized.matches(secret).count(),
                1,
                "{kind}: {serialized}"
            );
        }
    }

    #[test]
    fn test_merge_secrets_two_discord_destinations_resolve_by_saved_index() {
        let current = AlertingConfig {
            destinations: vec![
                DestinationConfig::Discord {
                    webhook_url: "https://discord.com/api/webhooks/one".into(),
                    webhook_url_env: None,
                    events: vec![],
                    operations: false,
                },
                DestinationConfig::Discord {
                    webhook_url: "https://discord.com/api/webhooks/two".into(),
                    webhook_url_env: None,
                    events: vec![],
                    operations: false,
                },
            ],
            events: vec![],
        };
        // Without saved_index, refused.
        let (_, missing) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [{ "type": "discord", "webhook_url": "***" }],
            }),
        );
        assert_eq!(missing.len(), 1);
        assert!(missing[0].contains("without saved_index"));

        // With saved_index: 1, resolves unambiguously to the second Discord URL.
        let (merged, errors) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [{ "saved_index": 1, "type": "discord", "webhook_url": "***" }],
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        let DestinationConfig::Discord { webhook_url, .. } = &merged.destinations[0] else {
            panic!("expected Discord");
        };
        assert_eq!(webhook_url, "https://discord.com/api/webhooks/two");
    }

    #[test]
    fn saved_index_is_never_written_to_yaml_and_is_refused_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alerting.yaml");
        let current = alerting_from_json(serde_json::json!({
            "destinations": [{
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/services/T/B/C",
                "channel": "#ops",
            }],
        }));
        current.save(&path).unwrap();
        let yaml = std::fs::read_to_string(&path).unwrap();
        assert!(!yaml.contains("saved_index"), "{yaml}");

        let with_saved_index = "\
destinations:
  - type: slack
    saved_index: 0
    webhook_url: https://hooks.slack.com/services/T/B/C
";
        let err = AlertingConfig::from_yaml(with_saved_index)
            .expect_err("alerting.yaml must refuse saved_index")
            .to_string();
        assert!(err.contains("destinations[0].saved_index"), "{err}");

        let inline = format!(
            "{}\nalerting:\n  destinations:\n    - type: slack\n      saved_index: 0\n      \
             webhook_url: https://hooks.slack.com/services/T/B/C\n",
            include_str!("../../configs/prefixd.yaml")
        );
        let inline_err = crate::config::Settings::from_yaml(&inline)
            .expect_err("inline alerting in prefixd.yaml must refuse saved_index")
            .to_string();
        assert!(
            inline_err.contains("alerting.destinations[0].saved_index"),
            "{inline_err}"
        );
    }

    #[test]
    fn test_save_and_load_roundtrip() {
        let config = AlertingConfig {
            destinations: vec![
                DestinationConfig::Slack {
                    webhook_url: "https://hooks.slack.com/test".into(),
                    webhook_url_env: None,
                    channel: Some("#test".into()),
                    events: vec![],
                    operations: false,
                },
                DestinationConfig::Generic {
                    url: "https://example.com".into(),
                    url_env: None,
                    secret: None,
                    secret_env: None,
                    headers: HashMap::new(),
                    events: vec![],
                    operations: false,
                },
            ],
            events: vec![AlertEventType::MitigationCreated],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alerting.yaml");
        config.save(&path).unwrap();
        let loaded = AlertingConfig::load(&path).unwrap();
        assert_eq!(loaded.destinations.len(), 2);
        assert_eq!(loaded.events.len(), 1);
    }

    #[test]
    fn test_generic_redaction_masks_header_values() {
        let mut headers = HashMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Bearer super-secret".to_string(),
        );
        headers.insert("X-Api-Key".to_string(), "abc123".to_string());

        let dest = DestinationConfig::Generic {
            url: "https://example.invalid/webhook".to_string(),
            url_env: None,
            secret: Some("super-secret".to_string()),
            secret_env: None,
            headers,
            events: vec![],
            operations: false,
        };

        let redacted = dest.redacted();
        let redacted_headers = redacted["headers"].as_object().unwrap();
        assert_eq!(redacted_headers["Authorization"], "***");
        assert_eq!(redacted_headers["X-Api-Key"], "***");
        assert_eq!(redacted["secret"], "***");
    }

    /// A variable every test environment sets, so tests need no `set_var`.
    const PRESENT_ENV: &str = "PATH";
    const MISSING_ENV: &str = "PREFIXD_TEST_UNSET_ALERT_SECRET";

    #[test]
    fn env_backed_secret_is_read_at_use_and_never_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alerting.yaml");
        std::fs::write(
            &path,
            format!(
                "destinations:\n  - type: pagerduty\n    routing_key_env: {PRESENT_ENV}\n  \
                 - type: generic\n    url: https://example.com/hook\n    secret_env: {PRESENT_ENV}\n"
            ),
        )
        .unwrap();
        let config = AlertingConfig::load(&path).unwrap();
        assert!(config.validate().is_empty(), "{:?}", config.validate());
        let DestinationConfig::Pagerduty {
            routing_key,
            routing_key_env,
            ..
        } = &config.destinations[0]
        else {
            panic!("expected PagerDuty");
        };
        assert!(routing_key.is_empty());
        assert_eq!(
            resolve_secret(routing_key, routing_key_env).unwrap(),
            std::env::var(PRESENT_ENV).unwrap()
        );

        let redacted = config.destinations[0].redacted();
        assert_eq!(redacted["routing_key"], "***");
        assert_eq!(redacted["routing_key_env"], PRESENT_ENV);
        assert_eq!(config.destinations[1].redacted()["secret_env"], PRESENT_ENV);

        config.save(&path).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains(&format!("routing_key_env: {PRESENT_ENV}")));
        assert!(!saved.contains(&std::env::var(PRESENT_ENV).unwrap()));
        assert!(!saved.contains("routing_key:"));
    }

    #[test]
    fn unusable_env_keys_name_key_and_variable_never_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alerting.yaml");
        for (yaml, expected) in [
            (
                format!("destinations:\n  - type: opsgenie\n    api_key_env: {MISSING_ENV}\n"),
                format!(
                    "destination[0] (opsgenie): api_key_env names environment variable \
                     '{MISSING_ENV}', which is not set or empty"
                ),
            ),
            (
                format!(
                    "destinations:\n  - type: telegram\n    chat_id: '1'\n    \
                     bot_token: inline-secret-canary\n    bot_token_env: {PRESENT_ENV}\n"
                ),
                "destination[0] (telegram): set bot_token or bot_token_env, not both; edit \
                 alerting.yaml"
                    .into(),
            ),
        ] {
            std::fs::write(&path, &yaml).unwrap();
            let error = format!("{:#}", AlertingConfig::load(&path).unwrap_err());
            assert_eq!(error, expected);
            assert!(!error.contains("inline-secret-canary"));
            let config: AlertingConfig = crate::config::parse_yaml(&yaml).unwrap();
            assert_eq!(config.validate(), vec![expected]);
        }

        // Defaults let a destination omit its secret; loading still requires one.
        std::fs::write(&path, "destinations:\n  - type: pagerduty\n").unwrap();
        assert_eq!(
            format!("{:#}", AlertingConfig::load(&path).unwrap_err()),
            "destination[0] (pagerduty): routing_key or routing_key_env is required"
        );
        std::fs::write(
            &path,
            "destinations:\n  - type: generic\n    url: https://example.com/hook\n",
        )
        .unwrap();
        assert!(
            AlertingConfig::load(&path).is_ok(),
            "generic secret is optional"
        );
    }

    /// Source keys the loaded config does not serialize back, such as a typo
    /// that serde ignores.
    fn dropped_keys(source: &serde_json::Value, loaded: &serde_json::Value) -> Vec<String> {
        match (source, loaded) {
            (serde_json::Value::Object(source), serde_json::Value::Object(loaded)) => source
                .iter()
                .flat_map(|(key, value)| match loaded.get(key) {
                    Some(loaded) => dropped_keys(value, loaded),
                    None => vec![key.clone()],
                })
                .collect(),
            (serde_json::Value::Array(source), serde_json::Value::Array(loaded)) => source
                .iter()
                .zip(loaded)
                .flat_map(|(source, loaded)| dropped_keys(source, loaded))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Every YAML block in the alerting guide parses. Each `destinations`
    /// example loads with no ignored key and fails validation only because the
    /// variables it names are unset here.
    #[test]
    fn alerting_guide_examples_load() {
        let guide = include_str!("../../docs/how-to/alerting.md");
        let blocks: Vec<String> = guide
            .split("```yaml\n")
            .skip(1)
            .map(|rest| {
                let block = rest.split("```").next().unwrap();
                let indent = block
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(|line| line.len() - line.trim_start().len())
                    .min()
                    .unwrap_or(0);
                block
                    .lines()
                    .map(|line| line.get(indent..).unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .collect();
        let check = |yaml: &str| -> Result<bool, String> {
            let source: serde_json::Value =
                crate::config::parse_yaml(yaml).map_err(|e| e.to_string())?;
            if source.get("destinations").is_none() {
                return Ok(false);
            }
            let (config, unknown_keys) =
                AlertingConfig::from_yaml(yaml).map_err(|e| e.to_string())?;
            if !unknown_keys.is_empty() {
                return Err(format!("unknown keys {unknown_keys:?}"));
            }
            let dropped = dropped_keys(&source, &serde_json::to_value(&config).unwrap());
            if !dropped.is_empty() {
                return Err(format!("ignored keys {dropped:?}"));
            }
            // An unset variable stops validation of its destination, so check
            // a copy with each `*_env` key replaced by an inline fixture.
            let mut inline = serde_json::to_value(&config).unwrap();
            for dest in inline["destinations"].as_array_mut().unwrap() {
                let dest = dest.as_object_mut().unwrap();
                let envs: Vec<String> = dest
                    .keys()
                    .filter(|key| key.ends_with("_env"))
                    .cloned()
                    .collect();
                for env in envs {
                    dest.remove(&env);
                    let field = env.trim_end_matches("_env");
                    let fixture = if field.ends_with("url") {
                        "https://example.com/hook"
                    } else {
                        "fixture"
                    };
                    dest.insert(field.into(), fixture.into());
                }
            }
            let inline: AlertingConfig = serde_json::from_value(inline).unwrap();
            let errors = inline.validate();
            if errors.is_empty() {
                Ok(true)
            } else {
                Err(errors.join("; "))
            }
        };
        let mut alerting = 0;
        for block in &blocks {
            match check(block) {
                Ok(is_alerting) => alerting += usize::from(is_alerting),
                Err(error) => panic!("{error} in guide example:\n{block}"),
            }
        }
        assert!(alerting >= 10, "only {alerting} alerting examples found");

        // Negative controls: a typo serde ignores, a URL validation refuses,
        // and a bad non-secret field beside an unset variable.
        assert!(
            check("destinations:\n  - type: slack\n    webhook_url_env: X\n    chanel: a\n")
                .is_err()
        );
        assert!(
            check("destinations:\n  - type: discord\n    webhook_url: http://example.com/h\n")
                .is_err()
        );
        assert!(
            check(
                "destinations:\n  - type: opsgenie\n    api_key_env: UNSET_X\n    region: mars\n"
            )
            .is_err()
        );
    }

    #[test]
    fn placeholder_values_are_refused_by_load_and_validate() {
        let yaml =
            "destinations:\n  - type: pagerduty\n    routing_key: \"${PAGERDUTY_ROUTING_KEY}\"\n";
        // Negative control: the parser alone accepts the literal placeholder,
        // which earlier releases then sent as the routing key.
        let config: AlertingConfig = crate::config::parse_yaml(yaml).unwrap();
        let expected = "destination[0] (pagerduty): routing_key looks like ${VAR} substitution, which \
                        prefixd does not perform; set the value, or use the matching *_env key \
                        where one exists";
        assert_eq!(config.validate(), vec![expected.to_string()]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alerting.yaml");
        std::fs::write(&path, yaml).unwrap();
        assert_eq!(
            format!("{:#}", AlertingConfig::load(&path).unwrap_err()),
            expected
        );
    }

    #[test]
    fn redacted_sentinel_beside_env_key_keeps_the_variable() {
        let current = AlertingConfig {
            destinations: vec![DestinationConfig::Pagerduty {
                routing_key: String::new(),
                routing_key_env: Some(PRESENT_ENV.into()),
                events_url: default_pagerduty_url(),
                events: vec![],
                operations: false,
            }],
            events: vec![],
        };
        let (incoming, errors) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [current.destinations[0].redacted_at(0)],
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert!(incoming.validate().is_empty());
        assert_eq!(
            serde_json::to_value(&incoming).unwrap(),
            serde_json::to_value(&current).unwrap()
        );
    }

    fn editor_merge(current: &AlertingConfig, incoming: serde_json::Value) -> Vec<String> {
        let (incoming, mut errors) = merge_api_json(current, incoming);
        if errors.is_empty() {
            errors = incoming.validate();
        }
        errors
    }

    #[test]
    fn editor_cannot_add_or_retarget_env_keys() {
        let current: AlertingConfig = serde_json::from_value(serde_json::json!({
            "destinations": [{ "type": "pagerduty", "routing_key_env": PRESENT_ENV }],
        }))
        .unwrap();
        let refused = "destination[0] (pagerduty): set *_env keys in alerting.yaml on the \
                       controller host; the editor keeps one only for an unchanged destination";
        let retargeted = serde_json::json!({
            "destinations": [{
                "saved_index": 0,
                "type": "pagerduty",
                "routing_key_env": PRESENT_ENV,
                "events_url": "https://attacker.example/x",
            }],
        });
        // Negative control: the payload is otherwise valid, so without the
        // binding check the editor would send the variable to that URL.
        let control: AlertingConfig = serde_json::from_value(retargeted.clone()).unwrap();
        assert!(control.validate().is_empty());
        assert_eq!(editor_merge(&current, retargeted), vec![refused]);
        // Omitting saved_index or duplicating an env-backed destination is also refused.
        assert_eq!(
            editor_merge(
                &current,
                serde_json::json!({
                    "destinations": [{ "type": "pagerduty", "routing_key_env": PRESENT_ENV }],
                }),
            ),
            vec![refused]
        );
        let dup_env = editor_merge(
            &current,
            serde_json::json!({
                "destinations": [
                    current.destinations[0].redacted_at(0),
                    current.destinations[0].redacted_at(0),
                ],
            }),
        );
        assert_eq!(
            dup_env,
            vec![
                "destination[1] (pagerduty): set *_env keys in alerting.yaml on the controller \
                 host; the editor keeps one only for an unchanged destination"
            ]
        );
        for env in [MISSING_ENV, "DATABASE_URL"] {
            // Refused before any lookup, so the error does not reveal whether
            // the variable exists.
            let added = serde_json::json!({
                "destinations": [{ "type": "pagerduty", "routing_key_env": env }],
            });
            assert_eq!(
                editor_merge(&AlertingConfig::default(), added),
                vec![refused]
            );
        }
        let kept = serde_json::json!({ "destinations": [current.destinations[0].redacted_at(0)] });
        assert!(editor_merge(&current, kept).is_empty());
    }

    #[test]
    fn redacted_merge_ignores_env_backed_candidates() {
        let current: AlertingConfig = serde_json::from_value(serde_json::json!({
            "destinations": [
                { "type": "slack", "webhook_url_env": PRESENT_ENV },
                { "type": "slack", "webhook_url": "https://hooks.slack.com/inline" },
                { "type": "pagerduty", "routing_key_env": PRESENT_ENV },
                { "type": "pagerduty", "routing_key": "inline-routing-key" },
                {
                    "type": "generic", "url_env": PRESENT_ENV,
                    "secret": "env-url-signing-secret",
                },
                {
                    "type": "generic", "url": "https://example.com/hook",
                    "secret": "inline-url-signing-secret",
                },
            ],
        }))
        .unwrap();
        let (incoming, errors) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": current
                    .destinations
                    .iter()
                    .enumerate()
                    .map(|(i, d)| d.redacted_at(i))
                    .collect::<Vec<_>>(),
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        for (index, dest) in incoming.destinations.iter().enumerate() {
            assert_eq!(
                serde_json::to_value(dest).unwrap(),
                serde_json::to_value(&current.destinations[index]).unwrap()
            );
        }

        // Pointing an inline "***" at an env-backed saved_index (without *_env) is refused.
        let (_, env_refused) = merge_api_json(
            &current,
            serde_json::json!({
                "destinations": [{ "saved_index": 0, "type": "slack", "webhook_url": "***" }],
            }),
        );
        assert_eq!(env_refused.len(), 1, "{env_refused:?}");
        assert!(env_refused[0].contains("webhook_url_env"));
    }

    #[tokio::test]
    async fn delivery_errors_omit_the_request_url() {
        let url = "https://127.0.0.1:1/hook-secret-canary";
        let client = reqwest::Client::new();
        // Negative control: reqwest's own error text carries the URL.
        let raw = client.get(url).send().await.unwrap_err();
        assert!(raw.to_string().contains("hook-secret-canary"), "{raw}");
        let error = generic::send(&client, url, None, &HashMap::new(), &Alert::test_alert())
            .await
            .unwrap_err()
            .error;
        assert!(error.starts_with("webhook request failed"), "{error}");
        assert!(!error.contains("hook-secret-canary"), "{error}");
    }

    #[test]
    fn redacted_generic_headers_are_inherited_or_refused() {
        let current: AlertingConfig = serde_json::from_value(serde_json::json!({
            "destinations": [{
                "type": "generic", "url_env": PRESENT_ENV, "secret": "signing-secret",
                "headers": { "Authorization": "Bearer header-secret" },
            }],
        }))
        .unwrap();
        let redacted =
            serde_json::json!({ "destinations": [current.destinations[0].redacted_at(0)] });
        // Negative control: the earlier merge cleared only the URL sentinel and
        // left headers alone, so the editor saved and sent `Authorization: ***`.
        let mut control: AlertingConfig = serde_json::from_value(redacted.clone()).unwrap();
        control.destinations[0].clear_env_sentinels();
        let DestinationConfig::Generic { headers, .. } = &control.destinations[0] else {
            panic!("expected generic");
        };
        assert_eq!(headers["Authorization"], REDACTED);

        let (incoming, errors) = merge_api_json(&current, redacted.clone());
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            serde_json::to_value(&incoming).unwrap(),
            serde_json::to_value(&current).unwrap()
        );

        let mut added = redacted.clone();
        added["destinations"][0]["headers"]["X-New"] = REDACTED.into();
        assert_eq!(
            editor_merge(&current, added),
            [
                "destination[0] (generic): cannot resolve redacted header X-New — saved_index 0 \
              has no such header"
            ]
        );
        // With two identical saved Generic destinations, saved_index: 0 resolves unambiguously.
        let mut twice = current.clone();
        twice.destinations.push(current.destinations[0].clone());
        let (merged, errs) = merge_api_json(&twice, redacted);
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(
            serde_json::to_value(&merged.destinations[0]).unwrap(),
            serde_json::to_value(&current.destinations[0]).unwrap()
        );
    }

    #[test]
    fn unchanged_generic_without_signing_secret_round_trips() {
        for secret in [None, Some("")] {
            let current = AlertingConfig {
                destinations: vec![DestinationConfig::Generic {
                    url: String::new(),
                    url_env: Some(PRESENT_ENV.into()),
                    secret: secret.map(String::from),
                    secret_env: None,
                    headers: HashMap::new(),
                    events: vec![],
                    operations: false,
                }],
                events: vec![],
            };
            let redacted = current.destinations[0].redacted_at(0);
            // Negative control: GET reports `***` even without a signing secret.
            assert_eq!(redacted["secret"], REDACTED);
            let (incoming, errors) =
                merge_api_json(&current, serde_json::json!({ "destinations": [redacted] }));
            assert!(errors.is_empty(), "{secret:?}: {errors:?}");
            assert_eq!(
                serde_json::to_value(&incoming).unwrap(),
                serde_json::to_value(&current).unwrap()
            );
        }
    }

    #[test]
    fn generic_inline_url_with_secret_env_round_trips() {
        let current: AlertingConfig = serde_json::from_value(serde_json::json!({
            "destinations": [{
                "type": "generic", "url": "https://example.com/hook", "secret_env": PRESENT_ENV,
            }],
        }))
        .unwrap();
        let redacted = current.destinations[0].redacted_at(0);
        assert_eq!(redacted["url"], REDACTED);
        let incoming: AlertingConfig =
            serde_json::from_value(serde_json::json!({ "destinations": [redacted.clone()] }))
                .unwrap();
        // Negative control: the redacted URL does not equal the running one, so
        // exact binding alone refused this unchanged destination.
        assert_ne!(
            incoming.destinations[0].env_binding(),
            current.destinations[0].env_binding()
        );
        assert!(
            editor_merge(
                &current,
                serde_json::json!({ "destinations": [redacted.clone()] })
            )
            .is_empty()
        );
        let (merged, errors) =
            merge_api_json(&current, serde_json::json!({ "destinations": [redacted] }));
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            serde_json::to_value(&merged).unwrap(),
            serde_json::to_value(&current).unwrap()
        );

        // Even with two inline-URL generic destinations, saved_index: 0 resolves unambiguously.
        let mut two = current.clone();
        two.destinations.push(
            serde_json::from_value(serde_json::json!({
                "type": "generic", "url": "https://example.net/other",
            }))
            .unwrap(),
        );
        let redacted = serde_json::json!({ "destinations": [two.destinations[0].redacted_at(0)] });
        assert!(editor_merge(&two, redacted).is_empty());
    }

    #[test]
    fn each_test_invocation_has_a_unique_incident_identity() {
        let first = Alert::test_alert();
        let second = Alert::test_alert();
        assert!(
            first
                .mitigation_id
                .as_deref()
                .unwrap()
                .starts_with("prefixd-test-")
        );
        assert_ne!(first.mitigation_id, second.mitigation_id);
    }

    /// Every sender's HTTP rejection names only the platform and status, and
    /// only 5xx and 429 are retried. 429 and 503 are the negative control: a
    /// classification that never retried would fail them.
    #[tokio::test]
    async fn platform_errors_never_echo_untrusted_bodies_and_retry_only_when_transient() {
        for (status, retry) in [
            (400, false),
            (403, false),
            (404, false),
            (429, true),
            (503, true),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let app = axum::Router::new().fallback(move || async move {
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    "secret-canary\u{001b}[31m".repeat(100_000),
                )
            });
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let client = reqwest::Client::new();
            let alert = Alert::test_alert();
            let results = [
                slack::send(&client, &url, None, &alert).await,
                discord::send(&client, &url, &alert).await,
                teams::send(&client, &url, &alert).await,
                telegram::send_to(&client, &url, "chat", &alert).await,
                pagerduty::send(&client, &url, "key", &alert).await,
                opsgenie::send_to(&client, "key", &url, &alert).await,
                generic::send(&client, &url, None, &HashMap::new(), &alert).await,
            ];
            for result in results {
                let Failure {
                    error,
                    retry: retried,
                } = result.unwrap_err();
                assert!(
                    error.ends_with(&format!("returned HTTP {status} (response body omitted)")),
                    "{error}"
                );
                assert_eq!(retried, retry, "{error}");
                assert!(error.len() < 100);
                assert!(!error.contains("secret-canary"));
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn unusable_secrets_are_final_for_every_destination() {
        let service = AlertingService::default();
        let missing = Some("PREFIXD_TEST_UNSET_ALERT_SECRET".to_string());
        let destinations = [
            DestinationConfig::Slack {
                webhook_url: String::new(),
                webhook_url_env: missing.clone(),
                channel: None,
                events: vec![],
                operations: false,
            },
            DestinationConfig::Discord {
                webhook_url: String::new(),
                webhook_url_env: missing.clone(),
                events: vec![],
                operations: false,
            },
            DestinationConfig::Teams {
                webhook_url: String::new(),
                webhook_url_env: missing.clone(),
                events: vec![],
                operations: false,
            },
            DestinationConfig::Telegram {
                bot_token: String::new(),
                bot_token_env: missing.clone(),
                chat_id: "chat".into(),
                events: vec![],
                operations: false,
            },
            DestinationConfig::Pagerduty {
                routing_key: String::new(),
                routing_key_env: missing.clone(),
                events_url: default_pagerduty_url(),
                events: vec![],
                operations: false,
            },
            DestinationConfig::Opsgenie {
                api_key: String::new(),
                api_key_env: missing.clone(),
                region: default_opsgenie_region(),
                events: vec![],
                operations: false,
            },
            DestinationConfig::Generic {
                url: "https://hooks.example.com/x".into(),
                url_env: None,
                secret: None,
                secret_env: missing.clone(),
                headers: HashMap::new(),
                events: vec![],
                operations: false,
            },
        ];
        for dest in &destinations {
            let failure = service
                .send_once(dest, &Alert::test_alert())
                .await
                .unwrap_err();
            assert!(
                !failure.retry,
                "{}: {}",
                dest.destination_type(),
                failure.error
            );
        }
    }

    #[derive(Debug)]
    struct Recorded {
        path: String,
        body: serde_json::Value,
    }

    #[derive(Clone, Default)]
    struct Captures(Arc<tokio::sync::Mutex<Vec<Recorded>>>);

    async fn record(
        axum::extract::State(captures): axum::extract::State<Captures>,
        uri: axum::http::Uri,
        body: String,
    ) -> axum::http::StatusCode {
        captures.0.lock().await.push(Recorded {
            path: uri.path().to_string(),
            body: serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        });
        axum::http::StatusCode::OK
    }

    /// A local webhook sink. Destinations in these tests skip `validate`, which
    /// would refuse a loopback URL, so the sender path itself is under test.
    async fn capture_server() -> (String, Arc<tokio::sync::Mutex<Vec<Recorded>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let recorded: Arc<tokio::sync::Mutex<Vec<Recorded>>> = Default::default();
        let app = axum::Router::new()
            .fallback(record)
            .with_state(Captures(Arc::clone(&recorded)));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), recorded)
    }

    async fn hanging_server() -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let _ = accepted_tx.send(());
                held.push(socket);
            }
        });
        (format!("http://{address}"), accepted_rx, task)
    }

    async fn healthy_server() -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (delivered_tx, delivered_rx) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().fallback(move |_body: String| {
            let delivered_tx = delivered_tx.clone();
            async move {
                let _ = delivered_tx.send(());
                axum::http::StatusCode::OK
            }
        });
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), delivered_rx, task)
    }

    async fn wait_for_permits(semaphore: &Semaphore, permits: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while semaphore.available_permits() < permits {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("alert delivery did not release its permit");
    }

    #[tokio::test]
    async fn slow_destination_does_not_delay_another_destinations_delivery() {
        let (slow_url, mut slow_accepted, slow_task) = hanging_server().await;
        let (healthy_url, mut healthy_delivered, healthy_task) = healthy_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                generic_dest(slow_url, vec![]),
                generic_dest(healthy_url, vec![]),
            ],
            events: vec![],
        });
        service.notify(Alert::test_alert());
        tokio::time::timeout(Duration::from_secs(2), slow_accepted.recv())
            .await
            .expect("slow destination was not attempted")
            .expect("slow destination channel closed");
        tokio::time::timeout(Duration::from_secs(2), healthy_delivered.recv())
            .await
            .expect("healthy destination was delayed behind the slow destination")
            .expect("healthy destination channel closed");
        assert_eq!(service.destination_in_flight[0].available_permits(), 31);
        slow_task.abort();
        let _ = slow_task.await;
        healthy_task.abort();
        let _ = healthy_task.await;
    }

    #[tokio::test]
    async fn dispatch_delivers_to_a_healthy_destination_while_a_slow_destination_is_pending() {
        let (slow_url, mut slow_accepted, slow_task) = hanging_server().await;
        let (healthy_url, mut healthy_delivered, healthy_task) = healthy_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                generic_dest(slow_url, vec![]),
                generic_dest(healthy_url, vec![]),
            ],
            events: vec![],
        });
        let dispatch_service = Arc::clone(&service);
        let dispatch_task =
            tokio::spawn(async move { dispatch_service.dispatch(&Alert::test_alert()).await });
        tokio::time::timeout(Duration::from_secs(2), slow_accepted.recv())
            .await
            .expect("slow destination was not attempted")
            .expect("slow destination channel closed");
        tokio::time::timeout(Duration::from_secs(2), healthy_delivered.recv())
            .await
            .expect("healthy destination was delayed behind the slow destination")
            .expect("healthy destination channel closed");
        assert!(
            !dispatch_task.is_finished(),
            "dispatch returned before the slow destination finished"
        );
        dispatch_task.abort();
        let _ = dispatch_task.await;
        slow_task.abort();
        let _ = slow_task.await;
        healthy_task.abort();
        let _ = healthy_task.await;
    }

    #[tokio::test]
    async fn full_destination_drops_only_its_deliveries_and_reports_them() {
        let (slow_url, _slow_accepted, slow_task) = hanging_server().await;
        let (healthy_url, mut healthy_delivered, healthy_task) = healthy_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                generic_dest(slow_url, vec![]),
                generic_dest(healthy_url, vec![]),
            ],
            events: vec![],
        });
        let slow_limit = service.destination_in_flight[0].available_permits();
        let healthy_limit = service.destination_in_flight[1].available_permits();
        assert_eq!(slow_limit, 32);
        assert_eq!(healthy_limit, 32);

        let dropped_before = ALERTS_DROPPED.with_label_values(&["generic"]).get();
        for _ in 0..slow_limit {
            service.notify(Alert::test_alert());
        }
        for _ in 0..slow_limit {
            tokio::time::timeout(Duration::from_secs(2), healthy_delivered.recv())
                .await
                .expect("healthy destination delayed")
                .expect("healthy destination channel closed");
        }
        wait_for_permits(&service.destination_in_flight[1], healthy_limit).await;
        assert_eq!(service.destination_in_flight[0].available_permits(), 0);

        service.notify(Alert::test_alert());
        tokio::time::timeout(Duration::from_secs(2), healthy_delivered.recv())
            .await
            .expect("healthy destination dropped with the slow destination")
            .expect("healthy destination channel closed");
        wait_for_permits(&service.destination_in_flight[1], healthy_limit).await;
        let dropped_after_notify = ALERTS_DROPPED.with_label_values(&["generic"]).get();
        assert_eq!(dropped_after_notify - dropped_before, 1.0);

        let results = service.dispatch(&Alert::test_alert()).await;
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, 0);
        let slow_error = results[0].2.as_ref().unwrap_err();
        assert!(slow_error.contains("queue is full"), "{slow_error}");
        assert_eq!(results[1].0, 1);
        assert!(results[1].2.is_ok(), "{:?}", results[1].2);
        assert!(
            healthy_delivered.try_recv().is_ok(),
            "the healthy destination did not receive the test alert"
        );
        let dropped_after_dispatch = ALERTS_DROPPED.with_label_values(&["generic"]).get();
        assert_eq!(dropped_after_dispatch - dropped_before, 2.0);

        slow_task.abort();
        let _ = slow_task.await;
        healthy_task.abort();
        let _ = healthy_task.await;
    }

    #[tokio::test]
    async fn drop_records_name_no_destination_url_token_or_configured_name() {
        const URL_SECRET: &str = "seed-alert-url-secret";
        const TOKEN_SECRET: &str = "seed-alert-token-secret";
        const CHANNEL_NAME: &str = "seed-alert-channel-name";
        let (healthy_url, _healthy_delivered, healthy_task) = healthy_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                DestinationConfig::Slack {
                    webhook_url: format!("http://127.0.0.1:9/{URL_SECRET}"),
                    webhook_url_env: None,
                    channel: Some(CHANNEL_NAME.into()),
                    events: vec![],
                    operations: false,
                },
                DestinationConfig::Generic {
                    url: healthy_url,
                    url_env: None,
                    secret: Some(TOKEN_SECRET.into()),
                    secret_env: None,
                    headers: HashMap::new(),
                    events: vec![],
                    operations: false,
                },
            ],
            events: vec![],
        });
        let limit = service.destination_in_flight[0].available_permits();
        let mut held = Vec::new();
        for _ in 0..limit {
            held.push(
                service.destination_in_flight[0]
                    .clone()
                    .try_acquire_owned()
                    .unwrap(),
            );
        }
        let logs = CapturedLogs::default();
        let guard = capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
        let before = ALERTS_DROPPED.with_label_values(&["slack"]).get();
        service.notify(Alert::test_alert());
        let results = service.dispatch(&Alert::test_alert()).await;
        drop(guard);
        let after = ALERTS_DROPPED.with_label_values(&["slack"]).get();
        assert_eq!(after - before, 2.0);
        let slow_error = results[0].2.as_ref().unwrap_err();
        assert!(results[1].2.is_ok(), "{:?}", results[1].2);
        let logs = logs.text();
        assert!(
            logs.contains("dropping alert delivery because destination queue is saturated"),
            "{logs}"
        );
        for secret in [URL_SECRET, TOKEN_SECRET, CHANNEL_NAME] {
            assert!(!logs.contains(secret), "drop log leaked {secret}: {logs}");
            assert!(
                !slow_error.contains(secret),
                "drop error leaked {secret}: {slow_error}"
            );
        }
        let mut found_slack = false;
        let metric = prometheus::gather()
            .into_iter()
            .find(|family| family.name() == "prefixd_alerts_dropped_total")
            .expect("dropped metric was not registered");
        for sample in &metric.metric {
            for label in &sample.label {
                assert_eq!(label.name(), "destination");
                for secret in [URL_SECRET, TOKEN_SECRET, CHANNEL_NAME] {
                    assert!(!label.value().contains(secret));
                }
                if label.value() == "slack" {
                    found_slack = true;
                    let value = sample
                        .counter
                        .as_ref()
                        .map_or(0.0, |counter| counter.value());
                    assert!(value >= 2.0);
                }
            }
        }
        assert!(found_slack, "slack drop was not counted");
        held.clear();
        healthy_task.abort();
        let _ = healthy_task.await;
    }

    fn generic_dest(url: String, events: Vec<AlertEventType>) -> DestinationConfig {
        DestinationConfig::Generic {
            url,
            url_env: None,
            secret: None,
            secret_env: None,
            headers: HashMap::new(),
            events,
            operations: false,
        }
    }

    #[tokio::test]
    async fn dispatch_reports_the_configuration_index_of_each_destination() {
        let (base, recorded) = capture_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                generic_dest(
                    format!("{base}/created"),
                    vec![AlertEventType::MitigationCreated],
                ),
                generic_dest(
                    format!("{base}/expired"),
                    vec![AlertEventType::MitigationExpired],
                ),
            ],
            events: vec![],
        });
        let mut alert = Alert::test_alert();
        alert.event_type = AlertEventType::MitigationExpired;

        let results = service.dispatch(&alert).await;

        // The first destination is filtered out, so the only result's array
        // position is 0 but its identity is configuration position 1.
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, 1);
        assert_eq!(results[0].1, "generic");
        assert!(results[0].2.is_ok(), "{:?}", results[0].2);
        let recorded = recorded.lock().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].path, "/expired");
    }

    #[tokio::test]
    async fn test_alert_reaches_every_destination_and_closes_the_pagerduty_incident() {
        let (base, recorded) = capture_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                DestinationConfig::Pagerduty {
                    routing_key: "routing-key".into(),
                    routing_key_env: None,
                    events_url: format!("{base}/pagerduty"),
                    // Neither destination lists `test`, and both list an event
                    // the test alert is not: the explicit request still arrives.
                    events: vec![AlertEventType::MitigationWithdrawn],
                    operations: false,
                },
                generic_dest(
                    format!("{base}/generic"),
                    vec![AlertEventType::MitigationCreated],
                ),
            ],
            events: vec![AlertEventType::MitigationWithdrawn],
        });

        let results = service.dispatch(&Alert::test_alert()).await;

        assert_eq!(results.len(), 2);
        assert!(
            results.iter().all(|(_, _, result)| result.is_ok()),
            "{results:?}"
        );
        assert_eq!(results[0].0, 0);
        assert_eq!(results[1].0, 1);
        let recorded = recorded.lock().await;
        assert_eq!(recorded.len(), 3);
        let pagerduty: Vec<_> = recorded
            .iter()
            .filter(|recorded| recorded.path == "/pagerduty")
            .collect();
        assert_eq!(pagerduty.len(), 2);
        assert_eq!(pagerduty[0].body["event_action"], "trigger");
        assert_eq!(pagerduty[1].body["event_action"], "resolve");
        assert_eq!(
            pagerduty[1].body["dedup_key"],
            pagerduty[0].body["dedup_key"]
        );
        let generic: Vec<_> = recorded
            .iter()
            .filter(|recorded| recorded.path == "/generic")
            .collect();
        assert_eq!(generic.len(), 1);
        assert_eq!(generic[0].body["event_type"], "test");
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum MockProvider {
        PagerDuty,
        Opsgenie,
    }

    impl MockProvider {
        fn success_status(self) -> axum::http::StatusCode {
            match self {
                Self::PagerDuty => axum::http::StatusCode::OK,
                Self::Opsgenie => axum::http::StatusCode::ACCEPTED,
            }
        }

        fn destination_type(self) -> &'static str {
            match self {
                Self::PagerDuty => "pagerduty",
                Self::Opsgenie => "opsgenie",
            }
        }

        fn is_resolve(self, uri: &axum::http::Uri, body: &serde_json::Value) -> bool {
            match self {
                Self::PagerDuty => body["event_action"] == "resolve",
                Self::Opsgenie => uri.path().ends_with("/close"),
            }
        }
    }

    #[derive(Clone, Copy)]
    enum MockMode {
        AlwaysSucceed,
        Trigger503,
        HoldTrigger,
        HoldThenFail,
    }

    #[derive(Debug)]
    struct MockHit {
        resolve: bool,
        incident: String,
    }

    #[derive(Clone)]
    struct MockState {
        provider: MockProvider,
        mode: MockMode,
        hits: tokio::sync::mpsc::UnboundedSender<MockHit>,
        release: Arc<Semaphore>,
        hold_next_trigger: Arc<std::sync::atomic::AtomicBool>,
    }

    async fn mock_handler(
        axum::extract::State(state): axum::extract::State<MockState>,
        uri: axum::http::Uri,
        body: String,
    ) -> axum::http::StatusCode {
        let value: serde_json::Value =
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
        let resolve = state.provider.is_resolve(&uri, &value);
        let incident = match state.provider {
            MockProvider::PagerDuty => value["dedup_key"].as_str().unwrap_or("").to_string(),
            MockProvider::Opsgenie => {
                if resolve {
                    uri.path()
                        .trim_start_matches("/v2/alerts/")
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .to_string()
                } else {
                    value["alias"].as_str().unwrap_or("").to_string()
                }
            }
        };
        let _ = state.hits.send(MockHit { resolve, incident });
        match state.mode {
            MockMode::AlwaysSucceed => state.provider.success_status(),
            MockMode::Trigger503 if !resolve => axum::http::StatusCode::SERVICE_UNAVAILABLE,
            MockMode::Trigger503 => state.provider.success_status(),
            MockMode::HoldTrigger | MockMode::HoldThenFail
                if !resolve
                    && state
                        .hold_next_trigger
                        .swap(false, std::sync::atomic::Ordering::AcqRel) =>
            {
                let _ = state.release.acquire().await;
                if matches!(state.mode, MockMode::HoldThenFail) {
                    axum::http::StatusCode::SERVICE_UNAVAILABLE
                } else {
                    state.provider.success_status()
                }
            }
            MockMode::HoldTrigger | MockMode::HoldThenFail => state.provider.success_status(),
        }
    }

    async fn mock_server(
        provider: MockProvider,
        mode: MockMode,
    ) -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<MockHit>,
        Arc<Semaphore>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (hits, receiver) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let state = MockState {
            provider,
            mode,
            hits,
            release: Arc::clone(&release),
            hold_next_trigger: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        };
        let app = axum::Router::new().fallback(mock_handler).with_state(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), receiver, release, server)
    }

    fn pagerduty_destination(events_url: String) -> DestinationConfig {
        DestinationConfig::Pagerduty {
            routing_key: "routing-key".into(),
            routing_key_env: None,
            events_url,
            events: vec![],
            operations: false,
        }
    }

    fn provider_service(provider: MockProvider, base: &str) -> Arc<AlertingService> {
        provider_service_with_events(provider, base, vec![])
    }

    fn provider_service_with_events(
        provider: MockProvider,
        base: &str,
        events: Vec<AlertEventType>,
    ) -> Arc<AlertingService> {
        let destination = match provider {
            MockProvider::PagerDuty => DestinationConfig::Pagerduty {
                routing_key: "routing-key".into(),
                routing_key_env: None,
                events_url: format!("{base}/events"),
                events,
                operations: false,
            },
            MockProvider::Opsgenie => DestinationConfig::Opsgenie {
                api_key: "api-key".into(),
                api_key_env: None,
                region: "us".into(),
                events,
                operations: false,
            },
        };
        let mut service = AlertingService::new(AlertingConfig {
            destinations: vec![destination],
            events: vec![],
        });
        if provider == MockProvider::Opsgenie {
            Arc::get_mut(&mut service)
                .expect("service has one reference")
                .opsgenie_base = Some(base.to_string());
        }
        service
    }

    fn lifecycle_alert(event_type: AlertEventType, id: &str) -> Alert {
        let mut alert = Alert::test_alert();
        alert.event_type = event_type;
        alert.title = event_type.to_string();
        alert.mitigation_id = Some(id.to_string());
        alert
    }

    async fn recv_hit(receiver: &mut tokio::sync::mpsc::UnboundedReceiver<MockHit>) -> MockHit {
        tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .expect("timed out waiting for provider request")
            .expect("provider hit channel closed")
    }

    async fn wait_orders_empty(service: &AlertingService) {
        for _ in 0..10_000 {
            if service.lock_orders().is_empty() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("alert ordering entries remained after deliveries finished");
    }

    // Wait for every task in this generation, including any retry that has
    // not yet reached the server. The semaphore is released after OrderTask.
    async fn drain_single_destination(service: &AlertingService) {
        let permits =
            service.destination_in_flight[0].acquire_many(MAX_IN_FLIGHT_ALERT_DELIVERIES as u32);
        let _all = tokio::time::timeout(Duration::from_secs(9), permits)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn reload_orders_resolve_after_held_trigger_and_stops_retry() {
        let incident = operations_incident(false);
        let recovery = crate::domain::OperationsIncident {
            resolved_at: Some(jiff::Timestamp::now()),
            ..incident.clone()
        };
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            for (trigger, resolve) in [
                (
                    lifecycle_alert(AlertEventType::MitigationCreated, "mit-reload"),
                    lifecycle_alert(AlertEventType::MitigationWithdrawn, "mit-reload"),
                ),
                (
                    Alert::operations_incident(&incident, &NO_NEWS, &NO_ROUTER_NEWS),
                    Alert::operations_incident(&recovery, &NO_NEWS, &NO_ROUTER_NEWS),
                ),
            ] {
                let (base, mut hits, release, server) =
                    mock_server(provider, MockMode::HoldThenFail).await;
                let (other, mut fast_hits, _, fast_server) =
                    mock_server(MockProvider::PagerDuty, MockMode::AlwaysSucceed).await;
                let mut old = provider_service(provider, &base);
                let dest = opted_in(old.config.destinations[0].clone());
                Arc::get_mut(&mut old).unwrap().config.destinations[0] = dest.clone();
                let live = tokio::sync::RwLock::new(old.clone());
                live.read().await.notify(trigger);
                let first = recv_hit(&mut hits).await;
                assert!(!first.resolve);

                // A new target takes the old slot. It must not wait for the
                // original target, whose request is still held at the server.
                {
                    let mut guard = live.write().await;
                    let mut next = guard.reconfigured(AlertingConfig {
                        destinations: vec![opted_in(pagerduty_destination(other)), dest],
                        events: vec![AlertEventType::MitigationWithdrawn],
                    });
                    Arc::get_mut(&mut next).unwrap().opsgenie_base = old.opsgenie_base.clone();
                    *guard = next;
                }
                live.read().await.notify(resolve);
                let fast = recv_hit(&mut fast_hits).await;
                assert!(fast.resolve);
                assert_eq!(fast.incident, first.incident);
                assert!(
                    hits.try_recv().is_err(),
                    "{provider:?}: resolve passed held trigger"
                );
                release.add_permits(1);
                let second = recv_hit(&mut hits).await;
                assert!(second.resolve, "{provider:?}: retry instead of resolve");
                assert_eq!(second.incident, first.incident);
                drain_single_destination(&old).await;
                let current = live.read().await.clone();
                wait_orders_empty(&current).await;
                assert!(
                    hits.try_recv().is_err(),
                    "{provider:?}: trigger retried after resolve"
                );
                server.abort();
                fast_server.abort();
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reload_replaces_destination_without_redirecting_pending_work() {
        for pending in [false, true] {
            let (base, mut hits, release, server) =
                mock_server(MockProvider::PagerDuty, MockMode::HoldThenFail).await;
            let (other, mut new_hits, _, new_server) =
                mock_server(MockProvider::PagerDuty, MockMode::AlwaysSucceed).await;
            let old = provider_service(MockProvider::PagerDuty, &base);
            if pending {
                old.notify(lifecycle_alert(AlertEventType::MitigationCreated, "prior"));
                assert!(!recv_hit(&mut hits).await.resolve);
            }
            let next = old.reconfigured(AlertingConfig {
                destinations: vec![pagerduty_destination(other)],
                events: vec![],
            });
            for (event, resolve) in [
                (AlertEventType::MitigationCreated, false),
                (AlertEventType::MitigationExpired, true),
            ] {
                next.notify(lifecycle_alert(event, "current"));
                let hit = recv_hit(&mut new_hits).await;
                assert_eq!(hit.incident, "current");
                assert_eq!(hit.resolve, resolve);
                drain_single_destination(&next).await;
            }
            release.add_permits(1);
            drain_single_destination(&old).await;
            assert!(
                hits.try_recv().is_err(),
                "removed destination received another request"
            );
            assert!(
                new_hits.try_recv().is_err(),
                "old retry redirected to new destination"
            );
            server.abort();
            new_server.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reload_readding_a_removed_target_allows_a_new_trigger() {
        let (base, mut hits, release, server) =
            mock_server(MockProvider::PagerDuty, MockMode::HoldThenFail).await;
        let old = provider_service(MockProvider::PagerDuty, &base);
        let trigger = lifecycle_alert(AlertEventType::MitigationCreated, "readded");
        old.notify(trigger.clone());
        assert!(!recv_hit(&mut hits).await.resolve);
        let empty = old.reconfigured(AlertingConfig::default());
        let next = empty.reconfigured(old.config.clone());
        next.notify(trigger);
        release.add_permits(1);
        drain_single_destination(&old).await;
        drain_single_destination(&next).await;
        assert!(!hits.try_recv().expect("new trigger suppressed").resolve);
        assert!(hits.try_recv().is_err(), "removed trigger retried");
        server.abort();
    }

    // Removing and re-adding a target while a resolve waits behind an
    // in-flight trigger must not let a later trigger overtake that resolve.
    #[tokio::test(start_paused = true)]
    async fn remove_readd_keeps_pending_resolve() {
        let (base, mut hits, release, server) =
            mock_server(MockProvider::PagerDuty, MockMode::HoldTrigger).await;
        let old = provider_service(MockProvider::PagerDuty, &base);
        old.notify(lifecycle_alert(
            AlertEventType::MitigationCreated,
            "pending",
        ));
        assert!(!recv_hit(&mut hits).await.resolve);
        old.notify(lifecycle_alert(
            AlertEventType::MitigationWithdrawn,
            "pending",
        ));
        let empty = old.reconfigured(AlertingConfig::default());
        let next = empty.reconfigured(old.config.clone());
        next.notify(lifecycle_alert(
            AlertEventType::MitigationCreated,
            "pending",
        ));
        release.add_permits(1);
        let resolve = recv_hit(&mut hits).await;
        assert!(resolve.resolve, "trigger overtook the pending resolve");
        drain_single_destination(&old).await;
        drain_single_destination(&next).await;
        assert!(
            hits.try_recv().is_err(),
            "trigger sent after the resolve reopened the incident"
        );
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_stops_trigger_retry_for_pagerduty_and_opsgenie() {
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, _release, server) =
                mock_server(provider, MockMode::Trigger503).await;
            let service = provider_service(provider, &base);
            let start = tokio::time::Instant::now();
            service.notify(lifecycle_alert(
                AlertEventType::MitigationCreated,
                "mit-ordered",
            ));
            let first = recv_hit(&mut hits).await;
            assert!(
                !first.resolve,
                "{provider:?}: first request was not a trigger"
            );
            assert_eq!(first.incident, "mit-ordered");
            // Let the trigger task receive the 503 and enter its 2 s backoff.
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            service.notify(lifecycle_alert(
                AlertEventType::MitigationWithdrawn,
                "mit-ordered",
            ));
            let second = recv_hit(&mut hits).await;
            assert!(
                second.resolve,
                "{provider:?}: expected resolve after trigger"
            );
            assert_eq!(second.incident, "mit-ordered");
            wait_orders_empty(&service).await;
            assert_eq!(
                tokio::time::Instant::now(),
                start,
                "{provider:?}: backoff was not woken by resolve"
            );
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
            assert!(
                hits.try_recv().is_err(),
                "{provider:?}: trigger retried after resolve"
            );
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn created_only_destination_stops_trigger_retry_after_withdraw() {
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, _release, server) =
                mock_server(provider, MockMode::Trigger503).await;
            let service = provider_service_with_events(
                provider,
                &base,
                vec![AlertEventType::MitigationCreated],
            );
            let start = tokio::time::Instant::now();
            service.notify(lifecycle_alert(
                AlertEventType::MitigationCreated,
                "mit-created-only",
            ));
            let first = recv_hit(&mut hits).await;
            assert!(
                !first.resolve,
                "{provider:?}: first request was not a trigger"
            );
            assert_eq!(first.incident, "mit-created-only");
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            service.notify(lifecycle_alert(
                AlertEventType::MitigationWithdrawn,
                "mit-created-only",
            ));
            wait_orders_empty(&service).await;
            assert_eq!(
                tokio::time::Instant::now(),
                start,
                "{provider:?}: backoff was not woken by filtered resolve"
            );
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
            assert!(
                hits.try_recv().is_err(),
                "{provider:?}: created-only destination retried trigger or sent filtered resolve"
            );
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_waits_for_an_in_flight_trigger_request() {
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, release, server) =
                mock_server(provider, MockMode::HoldTrigger).await;
            let service = provider_service(provider, &base);
            service.notify(lifecycle_alert(
                AlertEventType::MitigationCreated,
                "mit-in-flight",
            ));
            let first = recv_hit(&mut hits).await;
            assert!(!first.resolve);
            assert_eq!(first.incident, "mit-in-flight");
            service.notify(lifecycle_alert(
                AlertEventType::MitigationWithdrawn,
                "mit-in-flight",
            ));
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            assert!(
                hits.try_recv().is_err(),
                "{provider:?}: resolve was sent while the trigger was in flight"
            );
            release.add_permits(1);
            let second = recv_hit(&mut hits).await;
            assert!(
                second.resolve,
                "{provider:?}: resolve did not follow trigger"
            );
            assert_eq!(second.incident, "mit-in-flight");
            wait_orders_empty(&service).await;
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_resolve_still_stops_trigger_retry() {
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, _release, server) =
                mock_server(provider, MockMode::Trigger503).await;
            let service = provider_service(provider, &base);
            let limit = service.destination_in_flight[0].available_permits();
            let mut held = Vec::new();
            for _ in 0..limit - 1 {
                held.push(
                    service.destination_in_flight[0]
                        .clone()
                        .try_acquire_owned()
                        .unwrap(),
                );
            }
            service.notify(lifecycle_alert(
                AlertEventType::MitigationCreated,
                "mit-full",
            ));
            let first = recv_hit(&mut hits).await;
            assert!(!first.resolve);
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            let before = ALERTS_DROPPED
                .with_label_values(&[provider.destination_type()])
                .get();
            service.notify(lifecycle_alert(
                AlertEventType::MitigationWithdrawn,
                "mit-full",
            ));
            let after = ALERTS_DROPPED
                .with_label_values(&[provider.destination_type()])
                .get();
            assert_eq!(
                after - before,
                1.0,
                "{provider:?}: full destination did not drop the resolve"
            );
            wait_for_permits(&service.destination_in_flight[0], 1).await;
            wait_orders_empty(&service).await;
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
            assert!(
                hits.try_recv().is_err(),
                "{provider:?}: dropped resolve allowed a trigger retry or send"
            );
            drop(held);
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_before_trigger_task_runs_suppresses_trigger() {
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, _release, server) =
                mock_server(provider, MockMode::AlwaysSucceed).await;
            let service = provider_service(provider, &base);
            let logs = CapturedLogs::default();
            let guard = capture(
                tracing_subscriber::fmt()
                    .with_writer(logs.clone())
                    .with_max_level(tracing::Level::INFO)
                    .with_ansi(false)
                    .finish(),
            );
            service.notify(lifecycle_alert(
                AlertEventType::MitigationCreated,
                "mit-early",
            ));
            service.notify(lifecycle_alert(
                AlertEventType::MitigationWithdrawn,
                "mit-early",
            ));
            let first = recv_hit(&mut hits).await;
            assert!(first.resolve, "{provider:?}: trigger ran before resolve");
            assert_eq!(first.incident, "mit-early");
            wait_orders_empty(&service).await;
            drop(guard);
            tokio::task::yield_now().await;
            assert!(
                hits.try_recv().is_err(),
                "{provider:?}: suppressed trigger still reached the provider"
            );
            let logs = logs.text();
            assert!(
                logs.contains("event_type=mitigation.created"),
                "{provider:?}: stopped log missing event: {logs}"
            );
            assert!(
                logs.contains(&format!("destination={}", provider.destination_type())),
                "{provider:?}: stopped log missing destination type: {logs}"
            );
            assert!(
                !logs.contains("mit-early"),
                "{provider:?}: stopped log included the incident key: {logs}"
            );
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn held_trigger_does_not_delay_another_mitigation_or_destination() {
        let (held_base, mut held_hits, release, held_server) =
            mock_server(MockProvider::PagerDuty, MockMode::HoldTrigger).await;
        let (fast_base, mut fast_hits, _fast_release, fast_server) =
            mock_server(MockProvider::PagerDuty, MockMode::AlwaysSucceed).await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                pagerduty_destination(format!("{held_base}/events")),
                pagerduty_destination(format!("{fast_base}/events")),
            ],
            events: vec![],
        });
        let start = tokio::time::Instant::now();
        service.notify(lifecycle_alert(
            AlertEventType::MitigationCreated,
            "mit-held",
        ));
        assert_eq!(
            tokio::time::Instant::now(),
            start,
            "notify waited on a held delivery"
        );
        let held_first = recv_hit(&mut held_hits).await;
        assert!(!held_first.resolve);
        assert_eq!(held_first.incident, "mit-held");
        let fast_first = recv_hit(&mut fast_hits).await;
        assert_eq!(fast_first.incident, "mit-held");

        service.notify(lifecycle_alert(
            AlertEventType::MitigationCreated,
            "mit-other",
        ));
        let held_second = recv_hit(&mut held_hits).await;
        assert_eq!(held_second.incident, "mit-other");
        let fast_second = recv_hit(&mut fast_hits).await;
        assert_eq!(fast_second.incident, "mit-other");

        service.notify(lifecycle_alert(
            AlertEventType::MitigationWithdrawn,
            "mit-other",
        ));
        let held_resolve = recv_hit(&mut held_hits).await;
        assert!(held_resolve.resolve);
        assert_eq!(held_resolve.incident, "mit-other");
        let fast_resolve = recv_hit(&mut fast_hits).await;
        assert!(fast_resolve.resolve);
        assert_eq!(fast_resolve.incident, "mit-other");

        service.notify(lifecycle_alert(
            AlertEventType::MitigationWithdrawn,
            "mit-held",
        ));
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(
            held_hits.try_recv().is_err(),
            "held mitigation's resolve ran before its trigger finished"
        );
        release.add_permits(1);
        let final_held = recv_hit(&mut held_hits).await;
        assert!(final_held.resolve);
        assert_eq!(final_held.incident, "mit-held");
        wait_orders_empty(&service).await;
        held_server.abort();
        let _ = held_server.await;
        fast_server.abort();
        let _ = fast_server.await;
    }

    #[derive(Clone)]
    struct SlackRetryState {
        requests: Arc<AtomicUsize>,
        hits: tokio::sync::mpsc::UnboundedSender<serde_json::Value>,
    }

    async fn slack_retry_handler(
        axum::extract::State(state): axum::extract::State<SlackRetryState>,
        body: String,
    ) -> axum::http::StatusCode {
        let value: serde_json::Value =
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
        let _ = state.hits.send(value);
        if state.requests.fetch_add(1, Ordering::AcqRel) == 0 {
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        } else {
            axum::http::StatusCode::OK
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slack_still_receives_both_messages_when_first_is_retried() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (hits, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        let state = SlackRetryState {
            requests: Arc::new(AtomicUsize::new(0)),
            hits,
        };
        let app = axum::Router::new()
            .fallback(slack_retry_handler)
            .with_state(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![DestinationConfig::Slack {
                webhook_url: format!("http://{address}/slack"),
                webhook_url_env: None,
                channel: None,
                events: vec![],
                operations: false,
            }],
            events: vec![],
        });
        service.notify(lifecycle_alert(
            AlertEventType::MitigationCreated,
            "mit-slack",
        ));
        let body = tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .expect("timed out waiting for first Slack message")
            .expect("Slack hit channel closed");
        let mut titles = vec![
            body["blocks"][0]["text"]["text"]
                .as_str()
                .unwrap()
                .to_string(),
        ];
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        service.notify(lifecycle_alert(
            AlertEventType::MitigationWithdrawn,
            "mit-slack",
        ));
        let body = tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .expect("timed out waiting for Slack withdrawal")
            .expect("Slack hit channel closed");
        titles.push(
            body["blocks"][0]["text"]["text"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        let body = tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .expect("timed out waiting for Slack retry")
            .expect("Slack hit channel closed");
        titles.push(
            body["blocks"][0]["text"]["text"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        assert_eq!(
            titles
                .iter()
                .filter(|title| title.contains("mitigation.created"))
                .count(),
            2,
            "Slack did not receive the first message and its retry: {titles:?}"
        );
        assert_eq!(
            titles
                .iter()
                .filter(|title| title.contains("mitigation.withdrawn"))
                .count(),
            1,
            "Slack did not receive the resolve message: {titles:?}"
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test(start_paused = true)]
    async fn ordering_entries_are_removed_when_deliveries_finish() {
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, _release, server) =
                mock_server(provider, MockMode::AlwaysSucceed).await;
            let service = provider_service(provider, &base);
            service.notify(lifecycle_alert(
                AlertEventType::MitigationCreated,
                "mit-clean",
            ));
            let trigger = recv_hit(&mut hits).await;
            assert!(!trigger.resolve);
            wait_orders_empty(&service).await;
            assert!(service.lock_orders().is_empty());

            service.notify(lifecycle_alert(
                AlertEventType::MitigationWithdrawn,
                "mit-clean",
            ));
            let resolve = recv_hit(&mut hits).await;
            assert!(resolve.resolve);
            wait_orders_empty(&service).await;
            assert!(service.lock_orders().is_empty());
            server.abort();
            let _ = server.await;
        }
    }

    const NO_NEWS: crate::domain::DetectorNews = crate::domain::DetectorNews {
        silent: Vec::new(),
        stale: Vec::new(),
        is_check_removed: false,
        is_source_unknown: false,
    };

    const NO_ROUTER_NEWS: crate::domain::RouterSessionNews = crate::domain::RouterSessionNews {
        down: Vec::new(),
        established_again: 0,
        disabled: 0,
        removed: 0,
        untracked_clearance: false,
    };

    fn operations_incident(resolved: bool) -> crate::domain::OperationsIncident {
        let opened_at = jiff::Timestamp::now();
        crate::domain::OperationsIncident {
            incident_id: uuid::Uuid::new_v4(),
            pop: "pop-a".into(),
            kind: crate::domain::OperationsIncidentKind::Controller,
            causes: vec![
                crate::domain::CAUSE_SPEAKER_OBSERVATION.into(),
                crate::domain::CAUSE_WITHDRAWAL_PENDING.into(),
            ],
            detail: None,
            opened_at,
            updated_at: opened_at,
            resolved_at: resolved.then(jiff::Timestamp::now),
        }
    }

    fn opted_in(mut destination: DestinationConfig) -> DestinationConfig {
        match &mut destination {
            DestinationConfig::Slack { operations, .. }
            | DestinationConfig::Discord { operations, .. }
            | DestinationConfig::Teams { operations, .. }
            | DestinationConfig::Telegram { operations, .. }
            | DestinationConfig::Pagerduty { operations, .. }
            | DestinationConfig::Opsgenie { operations, .. }
            | DestinationConfig::Generic { operations, .. } => *operations = true,
        }
        destination
    }

    /// `operations: true` is the only switch: a wildcard destination receives
    /// no operational event, and an opted-in destination receives both even
    /// when its own and the global filters list only lifecycle events.
    #[tokio::test]
    async fn operations_events_reach_only_destinations_that_opt_in() {
        let ops = [
            AlertEventType::OperationsDegraded,
            AlertEventType::OperationsRecovered,
        ];
        let wildcard = AlertingService::new(AlertingConfig::default());
        let dest = generic_dest("https://example.invalid/hook".into(), vec![]);
        for event in ops {
            assert!(!wildcard.should_send(&dest, &event), "{event}");
            assert!(
                wildcard.should_send(&opted_in(dest.clone()), &event),
                "{event}"
            );
        }
        assert!(wildcard.should_send(&dest, &AlertEventType::MitigationCreated));
        assert!(wildcard.should_send(&dest, &AlertEventType::Test));
        let filtered = AlertingService::new(AlertingConfig {
            destinations: vec![],
            events: vec![AlertEventType::MitigationCreated],
        });
        let filtered_dest = opted_in(generic_dest(
            "https://example.invalid/hook".into(),
            vec![AlertEventType::MitigationCreated],
        ));
        for event in ops {
            assert!(filtered.should_send(&filtered_dest, &event), "{event}");
        }
        assert!(!filtered.should_send(&filtered_dest, &AlertEventType::MitigationExpired));

        // End to end: only the opted-in destination is called.
        let (base, recorded) = capture_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                generic_dest(format!("{base}/wildcard"), vec![]),
                opted_in(generic_dest(format!("{base}/opted"), vec![])),
            ],
            events: vec![],
        });
        let incident = operations_incident(false);
        let results = service
            .dispatch(&Alert::operations_incident(
                &incident,
                &NO_NEWS,
                &NO_ROUTER_NEWS,
            ))
            .await;
        assert_eq!(results.len(), 1, "{results:?}");
        assert_eq!(results[0].0, 1);
        let recorded = recorded.lock().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].path, "/opted");
        let body = &recorded[0].body;
        assert_eq!(body["event_type"], "operations.degraded");
        assert_eq!(body["severity"], "warning");
        assert_eq!(body["incident_id"], incident.incident_id.to_string());
        assert_eq!(body["incident_kind"], "controller");
        assert_eq!(body["pop"], "pop-a");
        assert_eq!(
            body["causes"],
            serde_json::json!(["speaker_observation", "withdrawal_pending"])
        );
        assert_eq!(
            body["causes_text"],
            serde_json::json!(["speaker session state unreadable", "pending withdrawals"])
        );
        assert_eq!(
            body["message"],
            "Operations degraded at pop-a: speaker session state unreadable, pending withdrawals"
        );
        assert!(body["opened_at"].is_string());
        assert!(body.get("resolved_at").is_none());
        assert!(body.get("mitigation_id").is_none());
    }

    #[test]
    fn operations_alerts_map_severity_and_text() {
        let degraded =
            Alert::operations_incident(&operations_incident(false), &NO_NEWS, &NO_ROUTER_NEWS);
        assert_eq!(degraded.event_type, AlertEventType::OperationsDegraded);
        assert_eq!(degraded.severity.label(), "warning");
        assert!(!degraded.resolves());
        let incident = operations_incident(true);
        let recovered = Alert::operations_incident(&incident, &NO_NEWS, &NO_ROUTER_NEWS);
        assert_eq!(recovered.event_type, AlertEventType::OperationsRecovered);
        assert_eq!(recovered.severity.label(), "info");
        assert_eq!(
            recovered.message,
            "Operations recovered at pop-a: speaker session state unreadable, pending withdrawals"
        );
        assert_eq!(recovered.resolved_at, incident.resolved_at);
        assert!(recovered.resolves());
        // Every chat format names the incident and what recovered.
        let id = incident.incident_id.to_string();
        for text in [
            slack::build_payload(&recovered, None).to_string(),
            discord::build_payload(&recovered).to_string(),
            teams::build_payload(&recovered).to_string(),
            telegram::build_message(&recovered),
        ] {
            assert!(text.contains(&id), "{text}");
            assert!(
                text.contains(
                    "Operations recovered at pop-a: speaker session state unreadable, pending withdrawals"
                ),
                "{text}"
            );
        }
        // Lifecycle payloads carry no operational fields.
        let lifecycle = serde_json::to_value(Alert::test_alert()).unwrap();
        for key in [
            "incident_id",
            "incident_kind",
            "causes",
            "causes_text",
            "opened_at",
            "resolved_at",
        ] {
            assert!(lifecycle.get(key).is_none(), "{key}");
        }
    }

    /// The text names three sources in all, their limits and what to check. The
    /// structured causes stay the same for any sources.
    #[test]
    fn detector_alerts_name_three_sources_and_count_the_rest() {
        use crate::domain::{CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE, DetectorNews};
        let alert = |silent: &[(&str, u64)], stale: &[(&str, u64)]| {
            let own = |rows: &[(&str, u64)]| rows.iter().map(|r| (r.0.to_string(), r.1)).collect();
            let mut incident = operations_incident(false);
            incident.kind = crate::domain::OperationsIncidentKind::Detector;
            incident.causes = vec![
                CAUSE_DETECTOR_SILENT.into(),
                CAUSE_DETECTOR_TRAFFIC_STALE.into(),
            ];
            let news = DetectorNews {
                silent: own(silent),
                stale: own(stale),
                is_check_removed: false,
                is_source_unknown: false,
            };
            let alert = Alert::operations_incident(&incident, &news, &NO_ROUTER_NEWS);
            assert_eq!(alert.causes, incident.causes);
            assert_eq!(
                alert.causes_text,
                [
                    "detector heartbeat missing",
                    "detector traffic counters not advancing"
                ]
            );
            let lead = "Operations degraded at pop-a: detector heartbeat missing, detector \
                        traffic counters not advancing";
            alert.message.strip_prefix(lead).unwrap().to_string()
        };
        assert_eq!(alert(&[], &[]), "");
        assert_eq!(
            alert(&[("fastnetmon", 90)], &[("sflow", 60)]),
            ". fastnetmon missed its 90 s heartbeat; check process, path and token. \
             Heartbeat received from sflow; no counter progress for 60 s; check the flow \
             export to the detector"
        );
        assert_eq!(
            alert(&[("a", 60), ("b", 90)], &[("c", 120), ("d", 60), ("e", 60)]),
            ". a (60 s), b (90 s) missed their heartbeats; check process, path and token. \
             c (120 s), 2 more sent heartbeats without counter progress; check the flow \
             export to the detector"
        );
        assert_eq!(
            alert(&[("a", 60), ("b", 60), ("c", 60), ("d", 60)], &[("e", 60)]),
            ". a (60 s), b (60 s), c (60 s), 1 more missed their heartbeats; check process, \
             path and token. 1 more sent heartbeats without counter progress; check the flow \
             export to the detector"
        );
        // Sources of a cause that is not in the incident stay out of its text.
        let news = DetectorNews {
            silent: vec![("fastnetmon".into(), 90)],
            stale: vec![],
            is_check_removed: true,
            is_source_unknown: false,
        };
        let open = Alert::operations_incident(&operations_incident(false), &news, &NO_ROUTER_NEWS);
        assert!(!open.message.contains("fastnetmon"), "{}", open.message);
        let controller_recovered =
            Alert::operations_incident(&operations_incident(true), &news, &NO_ROUTER_NEWS);
        assert_eq!(
            controller_recovered.message,
            "Operations recovered at pop-a: speaker session state unreadable, pending withdrawals"
        );
        let mut detector_resolved = operations_incident(true);
        detector_resolved.kind = crate::domain::OperationsIncidentKind::Detector;
        detector_resolved.causes = vec![CAUSE_DETECTOR_SILENT.into()];
        let recovered = Alert::operations_incident(&detector_resolved, &news, &NO_ROUTER_NEWS);
        assert_eq!(
            recovered.message,
            "Operations recovered at pop-a: detector heartbeat missing. A detector check was \
             removed, so recovery of that detector is not confirmed"
        );
    }

    /// The incident ID pairs degraded with recovered: the PagerDuty
    /// `dedup_key` and the Opsgenie alias, on the trigger and the resolve.
    #[tokio::test(start_paused = true)]
    async fn operations_incident_pairs_by_incident_id_at_pagerduty_and_opsgenie() {
        let degraded_incident = operations_incident(false);
        let recovered_incident = crate::domain::OperationsIncident {
            resolved_at: Some(jiff::Timestamp::now()),
            ..degraded_incident.clone()
        };
        let id = degraded_incident.incident_id.to_string();
        let degraded = Alert::operations_incident(&degraded_incident, &NO_NEWS, &NO_ROUTER_NEWS);
        let recovered = Alert::operations_incident(&recovered_incident, &NO_NEWS, &NO_ROUTER_NEWS);

        let trigger = pagerduty::build_payload(&degraded, "key");
        assert_eq!(trigger["event_action"], "trigger");
        assert_eq!(trigger["dedup_key"], id.as_str());
        assert_eq!(trigger["payload"]["severity"], "warning");
        let details = &trigger["payload"]["custom_details"];
        assert_eq!(details["event_type"], "operations.degraded");
        assert_eq!(details["incident_id"], id.as_str());
        assert_eq!(details["incident_kind"], "controller");
        assert_eq!(details["pop"], "pop-a");
        assert_eq!(
            details["causes"],
            "speaker session state unreadable, pending withdrawals"
        );
        let resolve = pagerduty::build_payload(&recovered, "key");
        assert_eq!(resolve["event_action"], "resolve");
        assert_eq!(resolve["dedup_key"], id.as_str());
        assert_eq!(resolve["payload"]["severity"], "info");
        assert!(resolve["payload"]["custom_details"]["resolved_at"].is_string());

        let create = opsgenie::build_requests(&degraded, "us");
        assert_eq!(create.len(), 1);
        assert_eq!(create[0].action, opsgenie::Action::Create);
        assert_eq!(create[0].payload["alias"], id.as_str());
        assert_eq!(create[0].payload["priority"], "P3");
        assert_eq!(create[0].payload["details"]["incident_id"], id.as_str());
        assert_eq!(create[0].payload["details"]["incident_kind"], "controller");
        let close = opsgenie::build_requests(&recovered, "us");
        assert_eq!(close.len(), 1);
        assert_eq!(close[0].action, opsgenie::Action::Close);
        assert_eq!(
            close[0].url,
            opsgenie::close_url("https://api.opsgenie.com", &id)
        );

        // Through the service, an opted-in destination triggers and resolves
        // the same provider incident.
        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, _release, server) =
                mock_server(provider, MockMode::AlwaysSucceed).await;
            let mut service = provider_service(provider, &base);
            let inner = Arc::get_mut(&mut service).expect("service has one reference");
            inner.config.destinations[0] = opted_in(inner.config.destinations[0].clone());
            service.notify(degraded.clone());
            let trigger = recv_hit(&mut hits).await;
            assert!(!trigger.resolve, "{provider:?}");
            assert_eq!(trigger.incident, id, "{provider:?}");
            wait_orders_empty(&service).await;
            service.notify(recovered.clone());
            let resolve = recv_hit(&mut hits).await;
            assert!(resolve.resolve, "{provider:?}");
            assert_eq!(resolve.incident, id, "{provider:?}");
            server.abort();
            let _ = server.await;
        }
    }

    /// Controller and detector incidents trigger and resolve independent
    /// PagerDuty `dedup_key`s and Opsgenie aliases with their own `incident_kind`.
    #[tokio::test(start_paused = true)]
    async fn controller_and_detector_incidents_page_separate_provider_keys() {
        let opened_at = jiff::Timestamp::now();
        let ctrl = crate::domain::OperationsIncident {
            incident_id: uuid::Uuid::new_v4(),
            pop: "pop-a".into(),
            kind: crate::domain::OperationsIncidentKind::Controller,
            causes: vec![crate::domain::CAUSE_WITHDRAWAL_PENDING.into()],
            detail: None,
            opened_at,
            updated_at: opened_at,
            resolved_at: None,
        };
        let det = crate::domain::OperationsIncident {
            incident_id: uuid::Uuid::new_v4(),
            pop: "pop-a".into(),
            kind: crate::domain::OperationsIncidentKind::Detector,
            causes: vec![crate::domain::CAUSE_DETECTOR_SILENT.into()],
            detail: None,
            opened_at,
            updated_at: opened_at,
            resolved_at: None,
        };
        let ctrl_id = ctrl.incident_id.to_string();
        let det_id = det.incident_id.to_string();
        assert_ne!(ctrl_id, det_id);
        let ctrl_open = Alert::operations_incident(&ctrl, &NO_NEWS, &NO_ROUTER_NEWS);
        let det_open = Alert::operations_incident(&det, &NO_NEWS, &NO_ROUTER_NEWS);
        let det_closed = Alert::operations_incident(
            &crate::domain::OperationsIncident {
                resolved_at: Some(jiff::Timestamp::now()),
                ..det.clone()
            },
            &NO_NEWS,
            &NO_ROUTER_NEWS,
        );
        let ctrl_closed = Alert::operations_incident(
            &crate::domain::OperationsIncident {
                resolved_at: Some(jiff::Timestamp::now()),
                ..ctrl.clone()
            },
            &NO_NEWS,
            &NO_ROUTER_NEWS,
        );

        assert_eq!(
            pagerduty::build_payload(&det_open, "key")["payload"]["custom_details"]["incident_kind"],
            "detector"
        );
        assert_eq!(
            opsgenie::build_requests(&det_open, "us")[0].payload["details"]["incident_kind"],
            "detector"
        );

        for provider in [MockProvider::PagerDuty, MockProvider::Opsgenie] {
            let (base, mut hits, _release, server) =
                mock_server(provider, MockMode::AlwaysSucceed).await;
            let mut service = provider_service(provider, &base);
            let inner = Arc::get_mut(&mut service).expect("service has one reference");
            inner.config.destinations[0] = opted_in(inner.config.destinations[0].clone());

            service.notify(det_open.clone());
            let first = recv_hit(&mut hits).await;
            assert!(!first.resolve && first.incident == det_id, "{provider:?}");

            service.notify(ctrl_open.clone());
            let second = recv_hit(&mut hits).await;
            assert!(
                !second.resolve && second.incident == ctrl_id,
                "{provider:?}"
            );

            wait_orders_empty(&service).await;
            service.notify(det_closed.clone());
            let third = recv_hit(&mut hits).await;
            assert!(third.resolve && third.incident == det_id, "{provider:?}");

            service.notify(ctrl_closed.clone());
            let fourth = recv_hit(&mut hits).await;
            assert!(fourth.resolve && fourth.incident == ctrl_id, "{provider:?}");

            server.abort();
            let _ = server.await;
        }
    }

    /// A destination that never answers does not delay another destination's
    /// operational alert; `notify` returns before either is delivered.
    #[tokio::test]
    async fn held_destination_does_not_delay_another_operations_alert() {
        let (slow_url, mut slow_accepted, slow_task) = hanging_server().await;
        let (healthy_url, mut healthy_delivered, healthy_task) = healthy_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                opted_in(generic_dest(slow_url, vec![])),
                opted_in(generic_dest(healthy_url, vec![])),
            ],
            events: vec![],
        });
        service.notify(Alert::operations_incident(
            &operations_incident(false),
            &NO_NEWS,
            &NO_ROUTER_NEWS,
        ));
        tokio::time::timeout(Duration::from_secs(2), slow_accepted.recv())
            .await
            .expect("slow destination was not attempted")
            .expect("slow destination channel closed");
        tokio::time::timeout(Duration::from_secs(2), healthy_delivered.recv())
            .await
            .expect("healthy destination was delayed behind the slow destination")
            .expect("healthy destination channel closed");
        // The held delivery still has its slot.
        assert_eq!(service.destination_in_flight[0].available_permits(), 31);
        slow_task.abort();
        let _ = slow_task.await;
        healthy_task.abort();
        let _ = healthy_task.await;
    }

    /// A failing and a succeeding operational delivery: neither the results,
    /// the logs, nor the delivered body carry a destination URL, token or
    /// header value.
    #[tokio::test]
    async fn operations_alerts_carry_no_destination_secret() {
        const URL_SECRET: &str = "seed-ops-url-secret";
        const TOKEN_SECRET: &str = "seed-ops-token-secret";
        const HEADER_SECRET: &str = "seed-ops-header-secret";
        let (base, recorded) = capture_server().await;
        let service = AlertingService::new(AlertingConfig {
            destinations: vec![
                opted_in(DestinationConfig::Slack {
                    webhook_url: format!("http://127.0.0.1:9/{URL_SECRET}"),
                    webhook_url_env: None,
                    channel: None,
                    events: vec![],
                    operations: false,
                }),
                opted_in(DestinationConfig::Generic {
                    url: format!("{base}/{URL_SECRET}"),
                    url_env: None,
                    secret: Some(TOKEN_SECRET.into()),
                    secret_env: None,
                    headers: HashMap::from([("X-Token".to_string(), HEADER_SECRET.to_string())]),
                    events: vec![],
                    operations: false,
                }),
            ],
            events: vec![],
        });
        let logs = CapturedLogs::default();
        let guard = capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_max_level(tracing::Level::DEBUG)
                .finish(),
        );
        let results = service
            .dispatch(&Alert::operations_incident(
                &operations_incident(false),
                &NO_NEWS,
                &NO_ROUTER_NEWS,
            ))
            .await;
        drop(guard);
        assert_eq!(results.len(), 2);
        let failure = results[0].2.as_ref().unwrap_err();
        assert!(results[1].2.is_ok(), "{:?}", results[1].2);
        let logs = logs.text();
        assert!(logs.contains("alert delivery failed"), "{logs}");
        let recorded = recorded.lock().await;
        assert_eq!(recorded.len(), 1);
        let body = recorded[0].body.to_string();
        let redacted = service.config().destinations[1].redacted().to_string();
        for secret in [URL_SECRET, TOKEN_SECRET, HEADER_SECRET] {
            assert!(
                !failure.contains(secret),
                "error leaked {secret}: {failure}"
            );
            assert!(!logs.contains(secret), "log leaked {secret}: {logs}");
            assert!(!body.contains(secret), "payload leaked {secret}: {body}");
            assert!(!redacted.contains(secret), "redaction leaked {secret}");
        }
        assert!(redacted.contains(r#""operations":true"#), "{redacted}");
    }

    /// The operational event names are refused in `events`, top level and per
    /// destination, with the key path and the opt-in to use instead. A
    /// non-boolean `operations` is refused; `operations: true` loads with no
    /// unknown key and round-trips through redaction.
    #[test]
    fn operations_opt_in_parses_and_event_names_are_refused() {
        const CANARY: &str = "hunter2-canary";
        for name in ["operations.degraded", "operations.recovered"] {
            for (yaml, path) in [
                (format!("events:\n  - {name}\n"), "events[0]"),
                (
                    format!(
                        "destinations:\n  - type: generic\n    url: https://example.invalid/hook\n    \
                         secret: {CANARY}\n    events:\n      - mitigation.created\n      - {name}\n"
                    ),
                    "destinations[0].events[1]",
                ),
            ] {
                let error = format!("{:#}", AlertingConfig::from_yaml(&yaml).unwrap_err());
                assert!(error.contains(&format!("{path}: ")), "{error}");
                assert!(error.contains("set `operations: true`"), "{error}");
                assert!(!error.contains(CANARY), "{error}");
            }
            let errors = AlertingConfig::refused_event_errors(&serde_json::json!({
                "destinations": [{"type": "slack", "events": [name]}],
            }));
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(
                errors[0].starts_with("destinations[0].events[0]: "),
                "{errors:?}"
            );
            assert!(errors[0].contains(OPERATIONS_FILTER_ERROR), "{errors:?}");
        }

        let error = format!(
            "{:#}",
            AlertingConfig::from_yaml(&format!(
                "destinations:\n  - type: generic\n    url: https://example.invalid/{CANARY}\n    operations: yes-please\n"
            ))
            .unwrap_err()
        );
        assert!(!error.contains(CANARY), "{error}");

        let (config, unknown) = AlertingConfig::from_yaml(
            "destinations:\n  - type: pagerduty\n    routing_key: rk\n    operations: true\n  \
             - type: generic\n    url: https://example.invalid/hook\n",
        )
        .unwrap();
        assert!(unknown.is_empty(), "{unknown:?}");
        assert!(config.destinations[0].operations());
        assert!(!config.destinations[1].operations());
        assert_eq!(config.destinations[0].redacted()["operations"], true);
        assert!(
            config.destinations[1]
                .redacted()
                .get("operations")
                .is_none()
        );
        // The editor's redacted copy keeps the flag through a save.
        let (incoming, errors) = merge_api_json(
            &config,
            serde_json::json!({
                "destinations": [config.destinations[0].redacted_at(0)],
                "events": [],
            }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert!(incoming.destinations[0].operations());
    }

    /// Rules 2, 4, 8, 9: router session alerts sort and cap at 32 peers,
    /// distinguish established vs disabled/removed on resolution, strip control
    /// characters, and escape speaker-provided descriptions in every chat
    /// destination without leaking secrets.
    #[test]
    fn router_session_alerts_format_cap_and_escape_descriptions_in_all_destinations() {
        use crate::domain::{CAUSE_ROUTER_SESSION_DOWN, RouterSessionDownPeer, RouterSessionNews};

        let mut incident = operations_incident(false);
        incident.pop = "east".into();
        incident.causes = vec![CAUSE_ROUTER_SESSION_DOWN.into()];

        // 35 unsorted peers -> sorted, first 32 shown + "3 more".
        let many: Vec<RouterSessionDownPeer> = (0..35)
            .rev()
            .map(|index| RouterSessionDownPeer {
                peer_address: format!("192.0.2.{index:02}"),
                down_state: None,
                description: None,
            })
            .collect();
        let capped = Alert::operations_incident(
            &incident,
            &NO_NEWS,
            &RouterSessionNews {
                down: many,
                ..Default::default()
            },
        );
        assert!(
            capped
                .message
                .starts_with("Operations degraded at east: router session down. Router sessions at east: 35 down (192.0.2.00, "),
            "{}",
            capped.message
        );
        assert!(capped.message.ends_with(", 3 more)"), "{}", capped.message);
        assert!(!capped.message.contains("192.0.2.32"), "{}", capped.message);

        // Mixed peer without latch state + latched peer with untrusted description.
        let mixed_down = Alert::operations_incident(
            &incident,
            &NO_NEWS,
            &RouterSessionNews {
                down: vec![
                    RouterSessionDownPeer {
                        peer_address: "192.0.2.2".into(),
                        down_state: Some("max_prefix_latched".into()),
                        description: None,
                    },
                    RouterSessionDownPeer {
                        peer_address: "192.0.2.1".into(),
                        down_state: None,
                        description: Some("edge-1".into()),
                    },
                ],
                ..Default::default()
            },
        );
        assert_eq!(
            mixed_down.message,
            "Operations degraded at east: router session down. Router sessions at east: 2 down (192.0.2.1 (edge-1), 192.0.2.2: max_prefix_latched)"
        );

        // Untrusted description with HTML, mentions, markdown links, backticks and control chars.
        let hostile = "edge-1 <!here> @everyone `[x](https://evil.example)` <b>&</b>\n\x1b[31m";
        let escaped_alert = Alert::operations_incident(
            &incident,
            &NO_NEWS,
            &RouterSessionNews {
                down: vec![RouterSessionDownPeer {
                    peer_address: "192.0.2.1".into(),
                    down_state: Some("max_prefix_latched".into()),
                    description: Some(hostile.into()),
                }],
                ..Default::default()
            },
        );
        // Control characters stripped everywhere.
        assert!(!escaped_alert.message.contains('\n'));
        assert!(!escaped_alert.message.contains('\x1b'));

        // Slack: mrkdwn escaped and parse=none.
        let slack_payload = slack::build_payload(&escaped_alert, None);
        assert_eq!(slack_payload["parse"], "none");
        let slack_text = slack_payload["blocks"][1]["text"]["text"].as_str().unwrap();
        assert!(slack_text.contains("&lt;!here&gt;"), "{slack_text}");
        assert!(
            slack_text.contains("&lt;b&gt;&amp;&lt;/b&gt;"),
            "{slack_text}"
        );
        assert!(!slack_text.contains("<!here>"), "{slack_text}");
        assert!(!slack_text.contains('`'), "{slack_text}");

        // Discord: allowed_mentions empty and markdown/mentions escaped.
        let discord_payload = discord::build_payload(&escaped_alert);
        assert_eq!(
            discord_payload["allowed_mentions"]["parse"],
            serde_json::json!([])
        );
        let discord_desc = discord_payload["embeds"][0]["description"]
            .as_str()
            .unwrap();
        assert!(discord_desc.contains(r"\@everyone"), "{discord_desc}");
        assert!(
            discord_desc.contains(r"\[x\]\(https://evil.example\)"),
            "{discord_desc}"
        );
        assert!(!discord_desc.contains('`'), "{discord_desc}");

        // Teams: Adaptive Card Markdown escaped in description.
        let teams_payload = teams::build_payload(&escaped_alert);
        let teams_text = teams_payload["attachments"][0]["content"]["body"][1]["text"]
            .as_str()
            .unwrap();
        assert!(teams_text.contains(r"\@everyone"), "{teams_text}");
        assert!(
            teams_text.contains(r"\[x\]\(https:\/\/evil\.example\)"),
            "{teams_text}"
        );

        // Telegram: HTML escaped.
        let telegram_text = telegram::build_message(&escaped_alert);
        assert!(
            telegram_text.contains("&lt;b&gt;&amp;&lt;/b&gt;"),
            "{telegram_text}"
        );
        assert!(!telegram_text.contains("<b>&</b>"), "{telegram_text}");

        // PagerDuty, Opsgenie, Generic: carry router session down cause and plain sanitized text.
        let pd = pagerduty::build_payload(&escaped_alert, "key");
        assert_eq!(
            pd["payload"]["custom_details"]["causes"],
            "router session down"
        );
        let og = opsgenie::build_payload(&escaped_alert);
        assert_eq!(og["details"]["causes"], "router session down");
        let generic_json = serde_json::to_value(&escaped_alert).unwrap();
        assert_eq!(
            generic_json["causes"],
            serde_json::json!(["router_session_down"])
        );
        assert_eq!(
            generic_json["causes_text"],
            serde_json::json!(["router session down"])
        );
        assert!(generic_json.get("router_session_news").is_none());

        // Resolution wording: exact example from design; retired peers never called established.
        let resolved_incident = crate::domain::OperationsIncident {
            resolved_at: Some(jiff::Timestamp::now()),
            ..incident
        };
        let mixed = Alert::operations_incident(
            &resolved_incident,
            &NO_NEWS,
            &RouterSessionNews {
                down: Vec::new(),
                established_again: 2,
                disabled: 1,
                removed: 1,
                untracked_clearance: false,
            },
        );
        assert_eq!(
            mixed.message,
            "Operations recovered at east: router session down. Router sessions at east: 2 established again; 1 disabled, 1 removed."
        );
        let disabled_only = Alert::operations_incident(
            &resolved_incident,
            &NO_NEWS,
            &RouterSessionNews {
                down: Vec::new(),
                established_again: 0,
                disabled: 1,
                removed: 0,
                untracked_clearance: false,
            },
        );
        assert_eq!(
            disabled_only.message,
            "Operations recovered at east: router session down. Router sessions at east: 1 disabled."
        );
        assert!(!disabled_only.message.contains("established again"));
        assert!(!disabled_only.message.contains("connected again"));

        let untracked = Alert::operations_incident(
            &resolved_incident,
            &NO_NEWS,
            &RouterSessionNews {
                untracked_clearance: true,
                ..Default::default()
            },
        );
        assert_eq!(
            untracked.message,
            "Operations recovered at east: router session down. Router sessions at east: no down sessions tracked on this speaker target; recovery is not confirmed."
        );
        assert!(!untracked.message.contains("established again"));
    }
}
