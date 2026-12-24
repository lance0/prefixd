use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const CAUSE_WITHDRAWAL_PENDING: &str = "withdrawal_pending";
pub const CAUSE_SPEAKER_OBSERVATION: &str = "speaker_observation";
pub const CAUSE_RECONCILIATION_FAILING: &str = "reconciliation_failing";
pub const CAUSE_DETECTOR_SILENT: &str = "detector_silent";
pub const CAUSE_DETECTOR_TRAFFIC_STALE: &str = "detector_traffic_stale";

/// A cause code in plain words, for alert text.
pub fn operations_cause_text(cause: &str) -> &str {
    match cause {
        CAUSE_WITHDRAWAL_PENDING => "pending withdrawals",
        CAUSE_SPEAKER_OBSERVATION => "speaker session state unreadable",
        CAUSE_RECONCILIATION_FAILING => "reconciliation passes failing",
        CAUSE_DETECTOR_SILENT => "detector heartbeat missing",
        CAUSE_DETECTOR_TRAFFIC_STALE => "detector traffic counters not advancing",
        other => other,
    }
}

/// The detectors behind an alert. The stored incident has only cause codes.
#[derive(Debug, Default)]
pub struct DetectorNews {
    /// Sources without a heartbeat within their interval in seconds, by name.
    pub silent: Vec<(String, u64)>,
    /// Sources that check in without counter progress within their interval.
    pub stale: Vec<(String, u64)>,
    /// A source stopped counting because its check was removed from the
    /// settings. That says nothing about the detector.
    pub is_check_removed: bool,
    /// The incident was adopted with a detector cause. The stored row does not
    /// say which detector failed.
    pub is_source_unknown: bool,
}

impl DetectorNews {
    /// Sentences for the causes of an open incident, naming at most three
    /// sources in all.
    pub fn degraded_text(&self, causes: &[String]) -> String {
        const NAMED: usize = 3;
        let mut left = NAMED;
        let mut text = String::new();
        for (cause, sources, many, check) in [
            (
                CAUSE_DETECTOR_SILENT,
                &self.silent,
                "missed their heartbeats",
                "check process, path and token",
            ),
            (
                CAUSE_DETECTOR_TRAFFIC_STALE,
                &self.stale,
                "sent heartbeats without counter progress",
                "check the flow export to the detector",
            ),
        ] {
            if sources.is_empty() || !causes.iter().any(|known| known == cause) {
                continue;
            }
            let named = &sources[..sources.len().min(left)];
            left -= named.len();
            let more = sources.len() - named.len();
            text += ". ";
            text += &match named {
                [(source, limit)] if more == 0 && cause == CAUSE_DETECTOR_SILENT => {
                    format!("{source} missed its {limit} s heartbeat")
                }
                [(source, limit)] if more == 0 => {
                    format!("Heartbeat received from {source}; no counter progress for {limit} s")
                }
                [] => format!("{more} more {many}"),
                _ => {
                    let mut list: Vec<String> = named
                        .iter()
                        .map(|(source, limit)| format!("{source} ({limit} s)"))
                        .collect();
                    if more > 0 {
                        list.push(format!("{more} more"));
                    }
                    format!("{} {many}", list.join(", "))
                }
            };
            text += "; ";
            text += check;
        }
        text
    }

    /// What the recovery of an incident does not prove about the detectors.
    pub fn recovered_text(&self) -> String {
        let mut text = String::new();
        if self.is_source_unknown {
            text += ". The failed detector is not known after a restart";
        }
        if self.is_check_removed {
            text += ". A detector check was removed, so recovery of that detector is not confirmed";
        }
        text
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
    pub opened_at: Timestamp,
    pub updated_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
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
            CAUSE_WITHDRAWAL_PENDING
                | CAUSE_SPEAKER_OBSERVATION
                | CAUSE_RECONCILIATION_FAILING
                | CAUSE_DETECTOR_SILENT
                | CAUSE_DETECTOR_TRAFFIC_STALE
        )
    }) {
        return None;
    }
    Some(sorted)
}
