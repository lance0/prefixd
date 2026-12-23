//! What an observing playbook would have done (ADR 044). A record, never intent.
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    ActionType, AttackVector, EventOutcome, MatchCriteria, Mitigation, PolicySelection,
    WithdrawalRequest,
};
use crate::error::ApiErrorCode;

/// Rows kept for each POP. The oldest go first.
pub const MAX_OBSERVED_RULES: i64 = 200_000;
pub const OBSERVED_RULE_DAYS: i64 = 30;
/// Rows removed by one statement.
pub(crate) const OBSERVED_BATCH: i64 = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObservedResult {
    /// The rule passed prefixd's checks. Not a claim that it would install or work.
    WouldApply,
    Refused,
    /// The playbook's own corroboration thresholds were not met.
    AwaitingCorroboration,
    /// The rule could not be judged. Not a refusal.
    NotEvaluated,
}

/// What enforce mode would have done with a rule that `would_apply`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObservedEffect {
    Create,
    /// A live rule has the same match. It keeps its own action and rate, and
    /// only its expiry and hold can change.
    Extend,
}

/// What enforce mode would have refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RefusalScope {
    /// The whole event, before any rule was tried.
    Event,
    /// This rule. Other rules of the same event can still apply.
    Rule,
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
    /// Storage order, which is also the order of the decisions, whatever the
    /// clock did. It has gaps. PostgreSQL assigns it.
    #[serde(default)]
    pub sequence: i64,
    pub observation_id: Uuid,
    pub pop: String,
    /// prefixd's own event ID. It has no stored event when prefixd refused it
    /// first. A retry of a stored event that failed keeps its ID.
    pub event_id: Uuid,
    pub external_event_id: Option<String>,
    pub source: String,
    pub victim_ip: String,
    /// Normalized report direction. Null for older rows or an unspecified direction.
    pub direction: Option<super::Direction>,
    /// The vector the rule would have recorded, after any amplification fallback.
    pub vector: AttackVector,
    /// When prefixd began to admit the event's rules. For an event that ended
    /// before that, the moment before policy was applied, not the later refusal.
    pub observed_at: Timestamp,
    /// When live rules, quotas and the safelist were read, which is later. Null
    /// when they were not read.
    pub checked_at: Option<Timestamp>,
    pub playbook: String,
    /// Changes when the playbook is edited, not when it is renamed or switched.
    pub playbook_hash: String,
    /// Null, like the rule fields below, when policy refused before it made a rule.
    pub selection: Option<PolicySelection>,
    pub scope_hash: String,
    pub match_criteria: Option<MatchCriteria>,
    /// The playbook's own action, rate, TTL and hold. The `effective` fields
    /// below say what would really have been installed.
    pub action_type: Option<ActionType>,
    pub rate_bps: Option<u64>,
    pub ttl_seconds: u32,
    pub unban_hold_seconds: u32,
    pub result: ObservedResult,
    /// Set only for `refused`.
    pub refusal_scope: Option<RefusalScope>,
    pub code: Option<ApiErrorCode>,
    pub reason: Option<String>,
    /// Set only for `would_apply`, like the fields up to
    /// `effective_unban_hold_until`.
    pub effect: Option<ObservedEffect>,
    /// The live rule that would have been extended.
    pub live_mitigation_id: Option<Uuid>,
    pub effective_action_type: Option<ActionType>,
    pub effective_rate_bps: Option<u64>,
    pub effective_expires_at: Option<Timestamp>,
    /// Null without a hold.
    pub effective_unban_hold_until: Option<Timestamp>,
    /// What prefixd really decided about the event, also when it was refused
    /// before storage. The detector can still have received a `503`.
    pub event_outcome: EventOutcome,
    /// The real rules the event created, extended or kept after a refusal.
    pub event_mitigation_ids: Vec<Uuid>,
    /// When a matching unban report of the same source arrived. Not proof that the
    /// rule would have ended: a hold, or another report, can have kept it.
    pub unban_reported_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct ObservedTotals {
    pub oldest_kept: Option<Timestamp>,
    pub playbooks: Vec<PlaybookTotals>,
    pub has_more: bool,
    pub observing_without_records: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PlaybookTotals {
    pub playbook: String,
    pub playbook_hash: String,
    pub observing: bool,
    pub first_observed_at: Timestamp,
    pub last_observed_at: Timestamp,
    pub events: u64,
    pub results: ObservedCounts,
    pub refusals: std::collections::BTreeMap<String, u64>,
    pub real_outcomes: std::collections::BTreeMap<String, u64>,
    pub added_rules: u64,
    pub added_rule_seconds: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ObservedCounts {
    pub would_apply: u64,
    pub refused: u64,
    pub awaiting_corroboration: u64,
    pub not_evaluated: u64,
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
    /// Victim-wide outgoing release, never an exact episode resolution.
    pub outgoing: bool,
    pub at: Timestamp,
}

impl ObservedUnban {
    /// The rule vectors that this unban selects, or the others.
    pub(crate) fn vectors(&self, selected: bool) -> Vec<&'static str> {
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
        .filter(|rule| self.vector.unban_selects(*rule) == selected)
        .map(|rule| rule.as_str())
        .collect()
    }

    pub(crate) fn selects(&self, row: &ObservedRule) -> bool {
        row.pop == self.pop
            && row.source == self.source
            && row.victim_ip == self.victim_ip
            && row.result == ObservedResult::WouldApply
            && row.unban_reported_at.is_none()
            && self.vector.unban_selects(row.vector)
            && (self.episode.is_none() || self.episode == row.external_event_id)
            && row.effective_expires_at.is_some_and(|end| end > self.at)
    }
}

/// The live state one ban's observations are judged against, from one snapshot.
#[derive(Clone, Debug)]
pub struct ObservationSnapshot {
    /// When the snapshot was taken, after any wait for a connection.
    pub read_at: Timestamp,
    pub pending: Vec<WithdrawalRequest>,
    pub active: Vec<Mitigation>,
    pub safelisted: bool,
    pub customer: Option<u32>,
    pub pop: u32,
    pub global: u32,
    /// Detector prefix rules of the customer; `None` without a customer.
    pub prefix: Option<u32>,
    /// New rules and diversions in the rate window, without this event's own.
    pub recent: u32,
}

/// Which live state an observation needs.
#[derive(Clone, Copy, Debug)]
pub struct ObservationScope<'a> {
    pub pop: &'a str,
    pub victim_ip: &'a str,
    pub customer_id: Option<&'a str>,
    pub event_id: Uuid,
}
