use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const CAUSE_WITHDRAWAL_PENDING: &str = "withdrawal_pending";
pub const CAUSE_SPEAKER_OBSERVATION: &str = "speaker_observation";
pub const CAUSE_RECONCILIATION_FAILING: &str = "reconciliation_failing";
pub const CAUSE_ROUTER_SESSION_DOWN: &str = "router_session_down";
pub const CAUSE_DETECTOR_SILENT: &str = "detector_silent";
pub const CAUSE_DETECTOR_TRAFFIC_STALE: &str = "detector_traffic_stale";

/// Maximum confirmed-down peers listed in one router session incident detail.
pub const MAX_ROUTER_SESSION_DETAIL_PEERS: usize = 32;

/// Operations incident class: controller and detector faults page independently (ADR 047).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OperationsIncidentKind {
    Controller,
    Detector,
}

impl OperationsIncidentKind {
    pub const ALL: [Self; 2] = [Self::Controller, Self::Detector];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::Detector => "detector",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "controller" => Some(Self::Controller),
            "detector" => Some(Self::Detector),
            _ => None,
        }
    }

    pub fn allows_cause(self, cause: &str) -> bool {
        match self {
            Self::Controller => matches!(
                cause,
                CAUSE_WITHDRAWAL_PENDING
                    | CAUSE_SPEAKER_OBSERVATION
                    | CAUSE_RECONCILIATION_FAILING
                    | CAUSE_ROUTER_SESSION_DOWN
            ),
            Self::Detector => {
                matches!(cause, CAUSE_DETECTOR_SILENT | CAUSE_DETECTOR_TRAFFIC_STALE)
            }
        }
    }
}

impl fmt::Display for OperationsIncidentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A cause code in plain words, for alert text.
pub fn operations_cause_text(cause: &str) -> &str {
    match cause {
        CAUSE_WITHDRAWAL_PENDING => "pending withdrawals",
        CAUSE_SPEAKER_OBSERVATION => "speaker session state unreadable",
        CAUSE_RECONCILIATION_FAILING => "reconciliation passes failing",
        CAUSE_ROUTER_SESSION_DOWN => "router session down",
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
            text += ". The failed detector is not known";
        }
        if self.is_check_removed {
            text += ". A detector check was removed, so recovery of that detector is not confirmed";
        }
        text
    }
}

/// Persisted state for one router peer seen enabled and Established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterSessionPeer {
    pub peer_address: String,
    pub confirmed_down: bool,
    pub down_state: Option<String>,
    pub description: Option<String>,
}

/// Delta of armed/confirmed router peers for one `(pop, target_id)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterSessionPeerChanges {
    pub target_id: Uuid,
    pub upserts: Vec<RouterSessionPeer>,
    pub deletes: Vec<String>,
}

impl RouterSessionPeerChanges {
    pub fn is_empty(&self) -> bool {
        self.upserts.is_empty() && self.deletes.is_empty()
    }
}

/// One confirmed-down router peer shown in incident detail and alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterSessionDownPeer {
    pub peer_address: String,
    /// Non-empty only when an administrative latch or prefix-count limit keeps
    /// the session down (`max_prefix_latched`, `session_crash_latched`,
    /// `pfx_ct`). Ordinary BGP FSM states are omitted; live state stays in
    /// `router_sessions`.
    pub down_state: Option<String>,
    pub description: Option<String>,
}

/// How a confirmed-down router peer left the incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterSessionClearance {
    Established,
    Disabled,
    Removed,
}

/// Router session detail attached to a controller operations alert.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterSessionNews {
    /// Confirmed-down peers at the transition, sorted by peer identity.
    pub down: Vec<RouterSessionDownPeer>,
    /// Peers that left confirmed-down in this incident by outcome.
    pub established_again: usize,
    pub disabled: usize,
    pub removed: usize,
    /// True when `router_session_down` cleared with no confirmed-down peers
    /// tracked on the current speaker target (for example after moving to a
    /// different speaker target while the incident was open).
    pub untracked_clearance: bool,
}

/// Bound and strip control characters from a speaker-provided peer description.
pub fn sanitize_peer_description(description: Option<&str>) -> Option<String> {
    let raw = description?;
    let cleaned: String = raw
        .chars()
        .filter_map(|ch| {
            if matches!(ch, '\n' | '\r' | '\t') {
                Some(' ')
            } else if ch.is_control() {
                None
            } else {
                Some(ch)
            }
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Format confirmed-down peers with count, up to 32 sorted peer addresses,
/// descriptions (passed through `escape_description`) and any latch state.
pub fn format_router_sessions_down(
    pop: &str,
    down: &[RouterSessionDownPeer],
    mut escape_description: impl FnMut(&str) -> String,
) -> Option<String> {
    if down.is_empty() {
        return None;
    }
    let mut sorted: Vec<&RouterSessionDownPeer> = down.iter().collect();
    sorted.sort_by(|left, right| left.peer_address.cmp(&right.peer_address));
    let shown = sorted.len().min(MAX_ROUTER_SESSION_DETAIL_PEERS);
    let remaining = sorted.len() - shown;
    let mut items: Vec<String> = sorted[..shown]
        .iter()
        .map(|peer| {
            let identity = match peer.description.as_deref() {
                Some(description) if !description.is_empty() => format!(
                    "{} ({})",
                    peer.peer_address,
                    escape_description(description)
                ),
                _ => peer.peer_address.clone(),
            };
            match peer.down_state.as_deref() {
                Some(state) if !state.is_empty() => format!("{identity}: {state}"),
                _ => identity,
            }
        })
        .collect();
    if remaining > 0 {
        items.push(format!("{remaining} more"));
    }
    Some(format!(
        "Router sessions at {pop}: {} down ({})",
        sorted.len(),
        items.join(", ")
    ))
}

/// Format how confirmed-down router sessions left the incident. Retired peers
/// (disabled or removed) are never described as established or healthy.
pub fn format_router_sessions_cleared(
    pop: &str,
    established_again: usize,
    disabled: usize,
    removed: usize,
) -> Option<String> {
    let mut retired = Vec::new();
    if disabled > 0 {
        retired.push(format!("{disabled} disabled"));
    }
    if removed > 0 {
        retired.push(format!("{removed} removed"));
    }
    let body = match (established_again > 0, !retired.is_empty()) {
        (true, true) => format!(
            "{established_again} established again; {}",
            retired.join(", ")
        ),
        (true, false) => format!("{established_again} established again"),
        (false, true) => retired.join(", "),
        (false, false) => return None,
    };
    Some(format!("Router sessions at {pop}: {body}."))
}

/// Format clearance when `router_session_down` clears on a speaker target that
/// tracks none of the peers that opened the incident (for example after a
/// drained target move). Never reports those sessions as established again.
pub fn format_router_sessions_cleared_untracked(pop: &str) -> String {
    format!(
        "Router sessions at {pop}: no down sessions tracked on this speaker target; recovery is not confirmed."
    )
}

impl RouterSessionNews {
    /// Detail sentence for an open controller alert, escaping peer descriptions
    /// with `escape_description`.
    pub fn degraded_text(
        &self,
        pop: &str,
        causes: &[String],
        escape_description: impl FnMut(&str) -> String,
    ) -> String {
        if causes
            .iter()
            .any(|cause| cause == CAUSE_ROUTER_SESSION_DOWN)
        {
            if let Some(detail) = format_router_sessions_down(pop, &self.down, escape_description) {
                return format!(". {detail}");
            }
            return String::new();
        }
        // `router_session_down` cleared while another controller cause remains open.
        self.cleared_suffix(pop)
    }

    /// Resolution sentence when `router_session_down` cleared.
    pub fn recovered_text(&self, pop: &str) -> String {
        self.cleared_suffix(pop)
    }

    fn cleared_suffix(&self, pop: &str) -> String {
        if let Some(detail) =
            format_router_sessions_cleared(pop, self.established_again, self.disabled, self.removed)
        {
            return format!(". {detail}");
        }
        if self.untracked_clearance {
            return format!(". {}", format_router_sessions_cleared_untracked(pop));
        }
        String::new()
    }

    pub fn has_descriptions(&self) -> bool {
        self.down
            .iter()
            .any(|peer| peer.description.as_deref().is_some_and(|d| !d.is_empty()))
    }
}

pub const OPERATIONS_DEGRADED: &str = "operations.degraded";
pub const OPERATIONS_RECOVERED: &str = "operations.recovered";

/// One open operations incident for a POP and class, or a retained resolved episode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OperationsIncident {
    pub incident_id: Uuid,
    pub pop: String,
    pub kind: OperationsIncidentKind,
    pub causes: Vec<String>,
    /// Operator detail for membership or latch changes that do not page again
    /// (for example, confirmed-down router peers and any latch state).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub opened_at: Timestamp,
    pub updated_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
}

impl OperationsIncident {
    pub fn is_open(&self) -> bool {
        self.resolved_at.is_none()
    }
}

/// Result of recording degraded causes; `opened` and `updated` are cause
/// transitions that notify alert destinations. `detail_updated` means only the
/// detail text changed while causes stayed the same (no new page).
#[derive(Debug, Clone)]
pub struct OperationsIncidentTransition {
    pub incident: OperationsIncident,
    pub opened: bool,
    pub updated: bool,
    pub detail_updated: bool,
    /// The open episode, or its causes, differ from what the caller expected.
    /// Nothing was written; the caller adopts `incident` before changing it.
    pub stale: bool,
}

/// Incident write paired with optional peer changes in one controller commit.
#[derive(Debug, Clone)]
pub enum ControllerIncidentWrite<'a> {
    None,
    Upsert {
        causes: &'a [String],
        detail: Option<&'a str>,
        expected: Option<(Uuid, &'a [String])>,
    },
    Resolve {
        incident_id: Uuid,
        causes: &'a [String],
        detail: Option<&'a str>,
    },
}

/// Atomic database commit for controller operations (peer state + incident).
#[derive(Debug, Clone)]
pub struct ControllerOperationsCommit<'a> {
    pub peer_changes: Option<&'a RouterSessionPeerChanges>,
    pub incident: ControllerIncidentWrite<'a>,
}

/// Result of `RepositoryTrait::commit_controller_operations`.
#[derive(Debug, Clone)]
pub enum ControllerOperationsCommitResult {
    PeersOnly,
    Upsert(OperationsIncidentTransition),
    Resolved(Option<OperationsIncident>),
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

/// Validate and sort cause codes for one incident class before persistence.
pub fn normalize_operations_causes_for_kind(
    kind: OperationsIncidentKind,
    causes: &[&str],
) -> Option<Vec<String>> {
    if causes.is_empty() {
        return None;
    }
    let mut sorted: Vec<String> = causes.iter().map(|cause| (*cause).to_string()).collect();
    sorted.sort();
    sorted.dedup();
    if sorted.iter().any(|cause| !kind.allows_cause(cause)) {
        return None;
    }
    Some(sorted)
}
