//! What an observing playbook would have done (ADR 044). A record, never intent.
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ActionType, AttackVector, EventOutcome, MatchCriteria, PolicySelection};
use crate::error::ApiErrorCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObservedResult {
    /// The rule passed prefixd's checks. Not a claim that it would install or work.
    WouldApply,
    Refused,
    /// The playbook's own corroboration thresholds were not met.
    AwaitingCorroboration,
    /// The rule could not be judged, for example during a withdrawal.
    NotEvaluated,
}

impl ObservedResult {
    pub const ALL: [Self; 4] = [
        Self::WouldApply,
        Self::Refused,
        Self::AwaitingCorroboration,
        Self::NotEvaluated,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WouldApply => "would_apply",
            Self::Refused => "refused",
            Self::AwaitingCorroboration => "awaiting_corroboration",
            Self::NotEvaluated => "not_evaluated",
        }
    }
}

/// One event, one observing playbook and one rule it would have sent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ObservedRule {
    pub observation_id: Uuid,
    pub pop: String,
    /// The event as received. It has no stored event when prefixd refused it first.
    pub event_id: Uuid,
    pub external_event_id: Option<String>,
    pub source: String,
    pub victim_ip: String,
    /// The vector the rule would have recorded, after any amplification fallback.
    pub vector: AttackVector,
    pub observed_at: DateTime<Utc>,
    pub playbook: String,
    /// Changes when the playbook is edited, not when it is renamed or switched.
    pub playbook_hash: String,
    /// Null, like the rule fields below, when policy refused before it made a rule.
    pub selection: Option<PolicySelection>,
    pub scope_hash: String,
    pub match_criteria: Option<MatchCriteria>,
    pub action_type: Option<ActionType>,
    pub rate_bps: Option<u64>,
    pub ttl_seconds: u32,
    pub unban_hold_seconds: u32,
    pub result: ObservedResult,
    pub code: Option<ApiErrorCode>,
    pub reason: Option<String>,
    /// A real rule that already held this match when the event was observed.
    pub live_mitigation_id: Option<Uuid>,
    /// What really happened to the event, also when it was refused before storage.
    pub event_outcome: EventOutcome,
    /// The real rules the event created, extended or kept after a refusal.
    pub event_mitigation_ids: Vec<Uuid>,
    /// When the detector's unban would have reached the rule.
    pub unbanned_at: Option<DateTime<Utc>>,
}

/// The unban that marks observed rules.
#[derive(Clone, Debug)]
pub struct ObservedUnban {
    pub pop: String,
    pub source: String,
    /// Canonical destination, as rows store it.
    pub victim_ip: String,
    pub vector: AttackVector,
    /// Set when only the ban with this event ID ends.
    pub episode: Option<String>,
    pub at: DateTime<Utc>,
}

impl ObservedUnban {
    pub(crate) fn vectors(&self) -> Vec<&'static str> {
        use AttackVector::*;
        [
            UdpFlood,
            SynFlood,
            AckFlood,
            IcmpFlood,
            UdpAmplification,
            Unknown,
        ]
        .into_iter()
        .filter(|rule| self.vector.unban_selects(*rule))
        .map(|rule| rule.as_str())
        .collect()
    }

    pub(crate) fn selects(&self, row: &ObservedRule) -> bool {
        row.pop == self.pop
            && row.source == self.source
            && row.victim_ip == self.victim_ip
            && row.result == ObservedResult::WouldApply
            && row.unbanned_at.is_none()
            && self.vector.unban_selects(row.vector)
            && (self.episode.is_none() || self.episode == row.external_event_id)
            && row.observed_at + Duration::seconds(row.ttl_seconds.into()) > self.at
    }
}
