use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const CAUSE_WITHDRAWAL_PENDING: &str = "withdrawal_pending";
pub const CAUSE_SPEAKER_OBSERVATION: &str = "speaker_observation";
pub const CAUSE_RECONCILIATION_FAILING: &str = "reconciliation_failing";

/// A cause code in plain words, for alert text.
pub fn operations_cause_text(cause: &str) -> &str {
    match cause {
        CAUSE_WITHDRAWAL_PENDING => "pending withdrawals",
        CAUSE_SPEAKER_OBSERVATION => "speaker session state unreadable",
        CAUSE_RECONCILIATION_FAILING => "reconciliation passes failing",
        other => other,
    }
}

pub const OPERATIONS_DEGRADED: &str = "operations.degraded";
pub const OPERATIONS_RECOVERED: &str = "operations.recovered";

/// One open operations incident for a POP, or a retained resolved episode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OperationsIncident {
    pub incident_id: Uuid,
    pub pop: String,
    pub causes: Vec<String>,
    pub opened_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

impl OperationsIncident {
    pub fn is_open(&self) -> bool {
        self.resolved_at.is_none()
    }
}

/// Result of recording degraded causes; `opened` and `updated` are transitions.
#[derive(Debug, Clone)]
pub struct OperationsIncidentTransition {
    pub incident: OperationsIncident,
    pub opened: bool,
    pub updated: bool,
    /// The open episode, or its causes, differ from what the caller expected.
    /// Nothing was written; the caller adopts `incident` before changing it.
    pub stale: bool,
}

/// Whether an open row still matches what a writer last knew of it.
pub fn operations_episode_matches(
    row: &OperationsIncident,
    expected: Option<(uuid::Uuid, &[String])>,
) -> bool {
    expected.is_some_and(|(id, causes)| {
        let mut known = causes.to_vec();
        known.sort();
        let mut stored = row.causes.clone();
        stored.sort();
        row.incident_id == id && known == stored
    })
}

/// Validate and sort cause codes before persistence.
pub fn normalize_operations_causes(causes: &[&str]) -> Option<Vec<String>> {
    if causes.is_empty() {
        return None;
    }
    let mut sorted: Vec<String> = causes.iter().map(|cause| (*cause).to_string()).collect();
    sorted.sort();
    sorted.dedup();
    if sorted.iter().any(|cause| {
        !matches!(
            cause.as_str(),
            CAUSE_WITHDRAWAL_PENDING | CAUSE_SPEAKER_OBSERVATION | CAUSE_RECONCILIATION_FAILING
        )
    }) {
        return None;
    }
    Some(sorted)
}
