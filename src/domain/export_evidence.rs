//! Per-peer export evidence for active mitigations: the speaker's export
//! dispositions joined with its peer sessions. Observation only.
//!
//! A committed disposition means the route is in that peer's Adj-RIB-Out. It
//! does not prove the peer received, accepted, installed or enforces it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::bgp::{ExportDisposition, PeerExport, PeerStatus};

/// What is known about one blackhole's export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportObservation {
    /// Read to the last page.
    Observed,
    /// The speaker holds no local route at the key; reconciliation repairs it.
    NoLocalRoute,
    /// The read failed or was partial: export is unknown, not empty.
    Error,
    /// The speaker cannot report export (GoBGP).
    Unsupported,
    /// Not read yet: no reconciliation pass has observed this blackhole.
    NotObserved,
}

/// A configured peer without an Established session: it is exported nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct NotEstablishedPeer {
    pub peer_address: String,
    /// Optional separately observed FSM state, such as `active` or `idle`.
    pub state: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct DispositionCounts {
    pub committed: usize,
    pub withheld: usize,
    pub pending: usize,
}

impl DispositionCounts {
    fn add(&mut self, disposition: ExportDisposition) {
        match disposition {
            ExportDisposition::Committed => self.committed += 1,
            ExportDisposition::Withheld => self.withheld += 1,
            ExportDisposition::Pending => self.pending += 1,
            ExportDisposition::NotEstablished => {}
        }
    }

    pub fn get(&self, disposition: ExportDisposition) -> usize {
        match disposition {
            ExportDisposition::Committed => self.committed,
            ExportDisposition::Withheld => self.withheld,
            ExportDisposition::Pending => self.pending,
            ExportDisposition::NotEstablished => 0,
        }
    }
}

/// Bounded reasons an observed blackhole is committed to no Established peer.
/// They are the `reason` label of `prefixd_blackhole_unexported`.
pub const UNEXPORTED_REASONS: [&str; 12] = [
    "no_established_peer",
    "export_policy",
    "family_suppressed",
    "family_not_negotiated",
    "not_selected",
    "outbound_prefix_limit",
    "exact_export_rejected",
    "export_rule",
    "pending",
    "selection_deferred",
    "mixed",
    "other",
];

/// An observed blackhole committed to no Established peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ExportWarning {
    /// One of the bounded unexported reasons.
    #[schema(example = "export_policy")]
    pub reason: &'static str,
    pub message: &'static str,
}

fn unexported(peers: &[PeerExport]) -> ExportWarning {
    let base = |peer: &PeerExport| peer.reason.split(':').next().unwrap_or_default().to_owned();
    let reason = match peers {
        [] => "no_established_peer",
        // Graceful Restart selection deferral after a speaker restart.
        _ if peers.iter().all(|peer| {
            peer.disposition == ExportDisposition::Pending && base(peer) == "selection_deferred"
        }) =>
        {
            "selection_deferred"
        }
        _ if peers
            .iter()
            .all(|peer| peer.disposition == ExportDisposition::Pending) =>
        {
            "pending"
        }
        [first, ..]
            if peers.iter().all(|peer| {
                peer.disposition == ExportDisposition::Withheld && base(peer) == base(first)
            }) =>
        {
            let first = base(first);
            // The withheld reason codes rustbgpd documents.
            UNEXPORTED_REASONS[1..8]
                .iter()
                .find(|known| **known == first)
                .copied()
                .unwrap_or("other")
        }
        _ => "mixed",
    };
    let message = match reason {
        "no_established_peer" => "No peer session is Established, so no router is sent the route.",
        "export_policy" => {
            "Export policy denies it toward every Established peer; check the speaker's export policy."
        }
        "family_suppressed" => {
            "Every Established session withholds its address family, for example an IPv6 \
             route on a session without an IPv6 next hop."
        }
        "family_not_negotiated" => "No Established session negotiated its address family.",
        "not_selected" => "Another path for the prefix is selected toward every Established peer.",
        "outbound_prefix_limit" => "Every Established peer's outbound prefix limit is reached.",
        "exact_export_rejected" => "Every Established session refuses its exact encoding.",
        "export_rule" => "Another export rule stops it toward every Established peer.",
        "pending" => "Export to every Established peer has not settled yet.",
        "selection_deferred" => {
            "The speaker accepted it and holds it from selection after its restart."
        }
        "mixed" => "It is withheld or pending toward every Established peer; see each peer.",
        _ => {
            "It is withheld from every Established peer for an unclassified reason; see each peer."
        }
    };
    ExportWarning { reason, message }
}

/// Why a read produced an `Error` observation. Internal to the controller:
/// excluded from API payloads so diagnosis does not parse error text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ExportReadCause {
    #[default]
    Failed,
    BudgetExhausted,
}

/// Export evidence shared by blackholes and FlowSpec; the schema name is retained for compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BlackholeExportEvidence {
    pub status: ExportObservation,
    /// Retained evidence from before the controller last lost ownership.
    pub historical: bool,
    /// Time of the last successful export read for this rule, null until one succeeds.
    pub observed_at: Option<Timestamp>,
    /// One row per Established peer from a complete read, possibly historical.
    pub peers: Vec<PeerExport>,
    /// Configured peers without an Established session. A complete export read
    /// supplies addressed peers even when optional session observation failed.
    /// Null when neither read establishes membership: unknown, not none.
    pub not_established_peers: Option<Vec<NotEstablishedPeer>>,
    pub counts: DispositionCounts,
    /// Present when an observed route is committed to no Established peer.
    /// On `error`, the last complete read's warning, not current export.
    pub warning: Option<ExportWarning>,
    pub error: Option<String>,
    /// Internal cause of an `Error` status; never serialized or documented.
    #[serde(skip)]
    #[schema(ignore)]
    read_cause: ExportReadCause,
    /// The row and its local route as the same pass read them before the
    /// export; never serialized.
    #[serde(skip)]
    #[schema(ignore)]
    pub(crate) row: Option<super::ObservedRow>,
    /// The peers in `peers` with a committed export; never serialized.
    #[serde(skip)]
    #[schema(ignore)]
    pub(crate) exported: Vec<ExportedPeer>,
}

/// One peer that a rule is exported to, for the reports of the router reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportedPeer {
    pub address: IpAddr,
    /// When a pass of this controller first found the export, and every pass since.
    pub first_seen: Instant,
    /// `None` when the speaker does not report it.
    pub session_started: Option<Instant>,
}

fn evidence_peers_stale(
    evidence: &BlackholeExportEvidence,
    sessions: &[PeerStatus],
    now: Timestamp,
) -> bool {
    let Some(observed_at) = evidence.observed_at else {
        return false;
    };
    if observed_at > now {
        // The complete export read followed the peer observation; session ages
        // sampled before that cannot be compared with this evidence.
        return false;
    }
    let evidence_age = (now - observed_at).as_millis() as f64 / 1000.0;
    for listed in &evidence.peers {
        let Some(current) = sessions
            .iter()
            .find(|session| {
                session.address == listed.peer_address || session.name == listed.peer_address
            })
            .or_else(|| {
                sessions
                    .iter()
                    .find(|session| session.name == listed.peer_address)
            })
        else {
            return true;
        };
        if current.is_admin_disabled() || !current.is_up() {
            return true;
        }
        if let Some(session_age) = current.session_age_seconds
            && session_age + 2.0 < evidence_age
        {
            return true;
        }
    }
    false
}

impl BlackholeExportEvidence {
    pub fn unobserved(status: ExportObservation) -> Self {
        Self {
            status,
            historical: false,
            observed_at: None,
            peers: vec![],
            not_established_peers: None,
            counts: DispositionCounts::default(),
            warning: None,
            error: None,
            read_cause: ExportReadCause::Failed,
            row: None,
            exported: vec![],
        }
    }

    /// Note the committed peers once the read has ended. `sessions` are from before
    /// it, so a session start comes out a little late. When the session restarts in
    /// between, it is the start of the old session until the next pass.
    pub(crate) fn note_exports(&mut self, sessions: Option<&[PeerStatus]>, mono: Instant) {
        let started = |address: &str| {
            let sessions = sessions.unwrap_or_default();
            let session = sessions.iter().find(|session| session.address == address)?;
            let age = Duration::try_from_secs_f64(session.session_age_seconds?).ok()?;
            mono.checked_sub(age)
        };
        self.exported = (self.peers.iter())
            .filter(|peer| peer.disposition == ExportDisposition::Committed)
            .filter_map(|peer| {
                Some(ExportedPeer {
                    address: peer.peer_address.parse().ok()?,
                    first_seen: mono,
                    session_started: started(&peer.peer_address),
                })
            })
            .collect();
    }

    /// Mark an error observation as cut off by the pass budget rather than a
    /// failed RPC. Internal: the public error field keeps its existing text.
    pub(crate) fn set_read_cause(&mut self, cause: ExportReadCause) {
        self.read_cause = cause;
    }

    /// Whether an `Error` observation was the pass budget cutting the read off.
    pub(crate) fn budget_exhausted(&self) -> bool {
        self.status == ExportObservation::Error
            && self.read_cause == ExportReadCause::BudgetExhausted
    }

    /// One read's evidence. `sessions` is the pass's peer read, if it succeeded.
    pub fn from_read(
        read: &crate::error::Result<Option<Vec<PeerExport>>>,
        sessions: Option<&[PeerStatus]>,
        observed_at: Timestamp,
    ) -> Self {
        let read = match read {
            Ok(read) => read,
            Err(error) => {
                return Self {
                    error: Some(error.to_string()),
                    ..Self::unobserved(ExportObservation::Error)
                };
            }
        };
        let not_established_peers = sessions.map(|sessions| {
            sessions
                .iter()
                .filter(|peer| !peer.state.is_established())
                .map(|peer| NotEstablishedPeer {
                    peer_address: peer.address.clone(),
                    state: Some(peer.state.to_string()),
                })
                .collect()
        });
        let mut evidence = Self {
            observed_at: Some(observed_at),
            not_established_peers,
            ..Self::unobserved(ExportObservation::Observed)
        };
        match read {
            Some(peers) => {
                // Export rows fence addressed membership; ListNeighbors only
                // enriches FSM state and supplies interfaces awaiting discovery.
                let mut down = Vec::new();
                for peer in peers {
                    if peer.disposition == ExportDisposition::NotEstablished {
                        down.push(NotEstablishedPeer {
                            peer_address: peer.peer_address.clone(),
                            state: sessions.and_then(|sessions| {
                                sessions
                                    .iter()
                                    .find(|session| {
                                        session.address == peer.peer_address
                                            && !session.state.is_established()
                                    })
                                    .map(|session| session.state.to_string())
                            }),
                        });
                        continue;
                    }
                    evidence.counts.add(peer.disposition);
                    evidence.peers.push(peer.clone());
                }
                down.extend(
                    evidence
                        .not_established_peers
                        .iter()
                        .flatten()
                        .filter(|peer| peer.peer_address.starts_with("interface:"))
                        .filter(|peer| {
                            !peers.iter().any(|row| {
                                row.peer_address
                                    .split_once('%')
                                    .is_some_and(|(_, interface)| {
                                        peer.peer_address.strip_prefix("interface:")
                                            == Some(interface)
                                    })
                            })
                        })
                        .cloned(),
                );
                evidence.not_established_peers = Some(down);
                if evidence.counts.committed == 0 {
                    evidence.warning = Some(unexported(&evidence.peers));
                }
            }
            None => evidence.status = ExportObservation::NoLocalRoute,
        }
        evidence
    }
}

/// An observed blackhole committed to no Established peer, for health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct UnexportedBlackhole {
    pub mitigation_id: Uuid,
    /// Time of the successful read that produced this warning.
    pub observed_at: Timestamp,
    /// This warning is not fresh in the current pass: its own read failed, its
    /// ownership tenure ended, the candidate inventory failed in this tenure, or
    /// a listed Established peer changed state or restarted.
    pub retained: bool,
    #[schema(example = "203.0.113.10/32")]
    pub prefix: String,
    #[serde(flatten)]
    pub warning: ExportWarning,
}

/// Authenticated health summary of the last export observation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct BlackholeExportSummary {
    /// At least one route or `observed_at` predates the last loss of ownership,
    /// or a listed Established peer changed state or restarted.
    pub historical: bool,
    /// Time of the last pass with a successful export read, null until then.
    pub observed_at: Option<Timestamp>,
    /// Active enforced blackholes in that pass.
    pub blackholes: usize,
    /// Peer dispositions summed over the observed blackholes.
    pub counts: DispositionCounts,
    /// Blackholes whose read failed: export unknown.
    pub errors: usize,
    /// Active blackholes whose fresh read reported no local route on the speaker.
    pub no_local_route: usize,
    /// Observed blackholes committed to no Established peer.
    pub unexported: Vec<UnexportedBlackhole>,
}

/// FlowSpec export health, using the same evidence semantics as blackholes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct FlowSpecExportSummary {
    pub historical: bool,
    /// Time of the last pass with a successful export read, null until then.
    pub observed_at: Option<Timestamp>,
    pub rules: usize,
    pub counts: DispositionCounts,
    pub errors: usize,
    pub no_local_route: usize,
    pub unexported: Vec<UnexportedBlackhole>,
}

impl From<BlackholeExportSummary> for FlowSpecExportSummary {
    fn from(summary: BlackholeExportSummary) -> Self {
        Self {
            historical: summary.historical,
            observed_at: summary.observed_at,
            rules: summary.blackholes,
            counts: summary.counts,
            errors: summary.errors,
            no_local_route: summary.no_local_route,
            unexported: summary.unexported,
        }
    }
}

#[derive(Debug)]
struct InventoryFailure {
    error: String,
    epoch: u64,
}

#[derive(Debug, Default)]
struct Snapshot {
    inventory_error: Option<InventoryFailure>,
    observed_at: Option<Timestamp>,
    observed_epoch: Option<u64>,
    routes: HashMap<Uuid, StoredEvidence>,
}

#[derive(Debug)]
struct StoredEvidence {
    prefix: String,
    evidence: BlackholeExportEvidence,
    epoch: u64,
}

/// The last pass's evidence, held in memory. Reconciliation replaces it once
/// per pass; API and health reads never call the speaker.
#[derive(Debug, Default)]
pub struct ExportEvidenceStore(RwLock<Snapshot>);

impl ExportEvidenceStore {
    /// Replace the snapshot with one pass's evidence, by mitigation ID, with prefix.
    pub fn replace(
        &self,
        observed_at: Timestamp,
        epoch: u64,
        routes: HashMap<Uuid, (String, BlackholeExportEvidence)>,
    ) {
        let mut snapshot = self.0.write().unwrap_or_else(|poison| poison.into_inner());
        let mut last_success = snapshot.observed_at;
        let mut last_success_epoch = snapshot.observed_epoch;
        let routes = routes
            .into_iter()
            .map(|(id, (prefix, mut evidence))| {
                let mut route_epoch = epoch;
                if evidence.status == ExportObservation::Error {
                    // Move the complete observation as a unit. Only the failure
                    // and its cause belong to this pass.
                    if let Some(previous) = snapshot.routes.remove(&id) {
                        route_epoch = previous.epoch;
                        evidence = BlackholeExportEvidence {
                            status: ExportObservation::Error,
                            error: evidence.error,
                            read_cause: evidence.read_cause,
                            row: evidence.row,
                            ..previous.evidence
                        };
                        if route_epoch == epoch {
                            evidence.counts = Default::default();
                        }
                    }
                } else if evidence.observed_at.is_some() {
                    last_success = Some(observed_at);
                    last_success_epoch = Some(epoch);
                    // Another controller can have changed the rule between two epochs.
                    let before = (snapshot.routes.get(&id)).filter(|old| old.epoch == epoch);
                    let before = before.map_or(&[][..], |old| &old.evidence.exported);
                    for peer in &mut evidence.exported {
                        if let Some(old) = before.iter().find(|old| old.address == peer.address) {
                            peer.first_seen = old.first_seen;
                        }
                    }
                }
                (
                    id,
                    StoredEvidence {
                        prefix,
                        evidence,
                        epoch: route_epoch,
                    },
                )
            })
            .collect();
        *snapshot = Snapshot {
            inventory_error: None,
            observed_at: last_success,
            observed_epoch: last_success_epoch,
            routes,
        };
    }

    /// The candidate set is unknown in `epoch`: keep prior complete
    /// observations, never an empty set. A failure from an earlier epoch does
    /// not apply to a later tenure.
    pub fn inventory_failed(&self, epoch: u64, error: String) {
        self.0
            .write()
            .unwrap_or_else(|poison| poison.into_inner())
            .inventory_error = Some(InventoryFailure { error, epoch });
    }

    /// Borrow one route for projection without cloning peer details or errors.
    pub(crate) fn with_route(
        &self,
        id: Uuid,
        epoch: Option<u64>,
        visit: impl FnOnce(Option<&BlackholeExportEvidence>, bool, bool),
    ) {
        let snapshot = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        let stored = snapshot.routes.get(&id);
        let inventory_failed = snapshot
            .inventory_error
            .as_ref()
            .is_some_and(|failure| Some(failure.epoch) == epoch);
        visit(
            stored.map(|s| &s.evidence),
            stored.is_some_and(|s| Some(s.epoch) != epoch),
            inventory_failed,
        );
    }

    pub fn get(&self, mitigation_id: Uuid, epoch: Option<u64>) -> Option<BlackholeExportEvidence> {
        let snapshot = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        let inventory_error = snapshot
            .inventory_error
            .as_ref()
            .filter(|failure| Some(failure.epoch) == epoch)
            .map(|failure| failure.error.as_str());
        let mut evidence = match snapshot.routes.get(&mitigation_id) {
            Some(stored) => {
                let mut evidence = stored.evidence.clone();
                evidence.historical = epoch != Some(stored.epoch);
                evidence
            }
            None if inventory_error.is_some() => {
                BlackholeExportEvidence::unobserved(ExportObservation::Error)
            }
            None => return None,
        };
        if let Some(error) = inventory_error {
            evidence.status = ExportObservation::Error;
            evidence.error = Some(error.to_owned());
            if !evidence.historical {
                evidence.counts = Default::default();
            }
        }
        Some(evidence)
    }

    /// Whether the last pass did not see a blackhole sent to every provider
    /// selected for it. A failed read keeps the known rows, so it counts.
    pub(crate) fn upstream_not_sent(
        &self,
        epoch: Option<u64>,
        config: &crate::config::BlackholeConfig,
    ) -> bool {
        let known: Vec<_> = {
            let snapshot = self.0.read().unwrap_or_else(|poison| poison.into_inner());
            (snapshot.routes.iter())
                .filter(|(_, stored)| {
                    (stored.evidence.row.as_ref()).is_some_and(|row| row.upstreams.is_some())
                })
                .map(|(id, _)| *id)
                .collect()
        };
        (known.into_iter())
            .filter_map(|id| self.get(id, epoch))
            .any(|evidence| super::not_sent(&evidence, config))
    }

    pub fn summary(&self, epoch: Option<u64>) -> BlackholeExportSummary {
        let snapshot = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        Self::summarize_snapshot(&snapshot, epoch, true, None, None)
    }

    /// Health summary: a prior complete observation is no longer current when
    /// a listed Established peer is now missing, disabled or not Established,
    /// or its current session is younger than the evidence.
    pub fn health_summary(
        &self,
        epoch: Option<u64>,
        sessions: Option<&[PeerStatus]>,
        now: Timestamp,
    ) -> BlackholeExportSummary {
        let snapshot = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        Self::summarize_snapshot(&snapshot, epoch, true, sessions, Some(now))
    }

    /// `errors` counts every stored route whose own read failed, including a
    /// route kept from an earlier tenure, plus an inventory-level failure only
    /// when it was recorded in `epoch`. Historical dispositions and warnings
    /// are not presented as current; ownership loss invents no RPC failure.
    pub fn current_summary(&self, epoch: Option<u64>) -> BlackholeExportSummary {
        let snapshot = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        Self::summarize_snapshot(&snapshot, epoch, false, None, None)
    }

    fn summarize_snapshot(
        snapshot: &Snapshot,
        epoch: Option<u64>,
        with_historical: bool,
        sessions: Option<&[PeerStatus]>,
        now: Option<Timestamp>,
    ) -> BlackholeExportSummary {
        let inventory_failed = snapshot
            .inventory_error
            .as_ref()
            .is_some_and(|failure| Some(failure.epoch) == epoch);
        let mut summary = BlackholeExportSummary {
            // Without a rule there is no evidence that could be old, and nothing
            // to read that would end it.
            historical: !snapshot.routes.is_empty()
                && snapshot.observed_at.is_some()
                && snapshot.observed_epoch != epoch,
            observed_at: snapshot.observed_at,
            blackholes: snapshot.routes.len(),
            ..Default::default()
        };
        for (id, stored) in &snapshot.routes {
            let evidence = &stored.evidence;
            let route_historical = epoch != Some(stored.epoch);
            let peers_stale = sessions
                .zip(now)
                .is_some_and(|(sessions, now)| evidence_peers_stale(evidence, sessions, now));
            summary.historical |= route_historical || peers_stale;
            let retained = evidence.status == ExportObservation::Error
                || route_historical
                || inventory_failed
                || peers_stale;
            match evidence.status {
                ExportObservation::Error => summary.errors += 1,
                ExportObservation::NoLocalRoute if !retained => summary.no_local_route += 1,
                _ => {}
            }
            if retained && !with_historical {
                continue;
            }
            if !inventory_failed {
                summary.counts.committed += evidence.counts.committed;
                summary.counts.withheld += evidence.counts.withheld;
                summary.counts.pending += evidence.counts.pending;
            }
            if let (Some(warning), Some(observed_at)) = (&evidence.warning, evidence.observed_at) {
                summary.unexported.push(UnexportedBlackhole {
                    mitigation_id: *id,
                    observed_at,
                    retained,
                    prefix: stored.prefix.clone(),
                    warning: warning.clone(),
                });
            }
        }
        if inventory_failed {
            // One inventory-level failure when no candidate keys are known yet.
            summary.errors = snapshot.routes.len().max(1);
        }
        summary.unexported.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::{PeerAdminState, PeerStatus, SessionState};

    fn health_summary_with_session(
        observed_at: Timestamp,
        now: Timestamp,
        sessions: Option<Vec<PeerStatus>>,
    ) -> BlackholeExportSummary {
        let store = ExportEvidenceStore::default();
        let id = Uuid::new_v4();
        let evidence = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "192.0.2.1",
                ExportDisposition::Committed,
                "",
            )])),
            None,
            observed_at,
        );
        store.replace(
            observed_at,
            1,
            HashMap::from([(id, ("192.0.2.1/32".to_string(), evidence))]),
        );
        store.health_summary(Some(1), sessions.as_deref(), now)
    }

    fn established_session(address: &str, age: Option<f64>) -> PeerStatus {
        PeerStatus {
            name: address.into(),
            address: address.into(),
            state: SessionState::Established,
            session_age_seconds: age,
            ..PeerStatus::default()
        }
    }

    #[test]
    fn first_export_lasts_until_the_peer_or_the_ownership_is_lost() {
        let store = ExportEvidenceStore::default();
        let id = Uuid::new_v4();
        let at = |seconds| Timestamp::from_second(1_000_000 + seconds).unwrap();
        let sessions = [established_session("192.0.2.1", Some(40.0))];
        let begin = Instant::now();
        let from = |seconds: i64| Duration::from_secs(seconds.unsigned_abs());
        let pass = |seconds: i64, epoch, read: crate::error::Result<Option<Vec<PeerExport>>>| {
            let mut evidence =
                BlackholeExportEvidence::from_read(&read, Some(&sessions), at(seconds));
            evidence.note_exports(Some(&sessions), begin + from(seconds + 5));
            store.replace(
                at(seconds),
                epoch,
                HashMap::from([(id, ("192.0.2.10/32".to_string(), evidence))]),
            );
            store.get(id, Some(epoch)).unwrap().exported
        };
        let sent = |disposition| Ok(Some(vec![peer("192.0.2.1", disposition, "")]));
        let exported = |first: i64, read: i64| {
            [ExportedPeer {
                address: "192.0.2.1".parse().unwrap(),
                first_seen: begin + from(first),
                session_started: Some(begin + from(read) - from(40)),
            }]
        };
        use ExportDisposition::{Committed, Withheld};
        // The time after the read, not the one from before it.
        assert_eq!(pass(0, 1, sent(Committed)), exported(5, 5));
        assert_eq!(pass(30, 1, sent(Committed)), exported(5, 35));
        let failed = Err(crate::error::PrefixdError::Internal("unavailable".into()));
        assert_eq!(pass(60, 1, failed), exported(5, 35));
        assert_eq!(pass(90, 1, sent(Committed)), exported(5, 95));
        assert_eq!(pass(120, 1, sent(Withheld)), []);
        assert_eq!(pass(150, 1, sent(Committed)), exported(155, 155));
        assert_eq!(pass(180, 2, sent(Committed)), exported(185, 185));
    }

    #[test]
    fn an_unusable_session_age_is_unknown() {
        for age in [None, Some(f64::NAN), Some(f64::INFINITY), Some(-1.0)] {
            let sessions = [established_session("192.0.2.1", age)];
            let peers =
                ["192.0.2.1", "fe80::1%eth0"].map(|a| peer(a, ExportDisposition::Committed, ""));
            let now = Timestamp::now();
            let mut evidence =
                BlackholeExportEvidence::from_read(&Ok(Some(peers.into())), None, now);
            evidence.note_exports(Some(&sessions), Instant::now());
            assert_eq!(evidence.exported.len(), 1);
            assert_eq!(evidence.exported[0].session_started, None);
        }
    }

    #[test]
    fn inventory_failure_applies_only_to_its_own_epoch() {
        let store = ExportEvidenceStore::default();
        let id = Uuid::new_v4();
        let observed_at = Timestamp::now();
        let committed = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "192.0.2.1",
                ExportDisposition::Committed,
                "",
            )])),
            None,
            observed_at,
        );
        store.replace(
            observed_at,
            7,
            HashMap::from([(id, ("192.0.2.10/32".to_string(), committed))]),
        );
        store.inventory_failed(7, "seeded_failure".into());
        let current = store.get(id, Some(7)).unwrap();
        assert_eq!(current.status, ExportObservation::Error);
        assert!(!current.historical);
        assert_eq!(store.current_summary(Some(7)).errors, 1);

        let historical = store.get(id, Some(8)).unwrap();
        assert!(historical.historical);
        assert_eq!(historical.status, ExportObservation::Observed);
        assert_eq!(store.current_summary(Some(8)).errors, 0);

        let warning = BlackholeExportEvidence::from_read(&Ok(Some(vec![])), None, observed_at);
        store.replace(
            observed_at,
            8,
            HashMap::from([(id, ("192.0.2.10/32".to_string(), warning))]),
        );
        store.inventory_failed(8, "inventory unavailable".into());
        assert!(store.current_summary(Some(8)).unexported.is_empty());
        for epoch in [Some(8), None, Some(9)] {
            let summary = store.summary(epoch);
            assert_eq!(summary.historical, epoch != Some(8));
            assert!(summary.unexported[0].retained);
            assert_eq!(summary.unexported[0].observed_at, observed_at);
        }
    }

    #[test]
    fn health_summary_marks_listed_peer_left_or_too_young_as_stale() {
        let now = Timestamp::now();
        let observed_at = now - jiff::SignedDuration::from_secs(100);
        // Continuous session (older than evidence) and sessions without continuity data are current.
        for session in [
            established_session("192.0.2.1", Some(200.0)),
            established_session("192.0.2.1", None),
        ] {
            let summary = health_summary_with_session(observed_at, now, Some(vec![session]));
            assert!(!summary.historical, "{summary:?}");
        }
        // The two-second allowance absorbs rounding/clock differences toward continuity;
        // a clearly younger session is stale.
        let within_tolerance = established_session("192.0.2.1", Some(99.0));
        assert!(
            !health_summary_with_session(observed_at, now, Some(vec![within_tolerance])).historical
        );
        for session in [
            established_session("192.0.2.1", Some(97.0)),
            PeerStatus {
                state: SessionState::Active,
                ..established_session("192.0.2.1", Some(200.0))
            },
            PeerStatus {
                admin_state: PeerAdminState::AdminDisabled,
                ..established_session("192.0.2.1", Some(200.0))
            },
            // An Established FSM held down by a latch or unknown admin state is down.
            PeerStatus {
                admin_state: PeerAdminState::MaxPrefixLatched,
                ..established_session("192.0.2.1", Some(200.0))
            },
            PeerStatus {
                admin_state: PeerAdminState::AdminStateUnknown,
                ..established_session("192.0.2.1", Some(200.0))
            },
        ] {
            assert!(health_summary_with_session(observed_at, now, Some(vec![session])).historical);
        }
        assert!(health_summary_with_session(observed_at, now, Some(Vec::new())).historical);
    }

    #[test]
    fn health_summary_skips_session_comparison_when_evidence_postdates_observation() {
        let now = Timestamp::now();
        let observed_at = now + jiff::SignedDuration::from_secs(5);
        let active = PeerStatus {
            state: SessionState::Active,
            ..established_session("192.0.2.1", Some(0.0))
        };
        let summary = health_summary_with_session(observed_at, now, Some(vec![active]));
        assert!(!summary.historical, "{summary:?}");
    }

    #[test]
    fn failed_refresh_keeps_peers_and_their_original_session_age() {
        let store = ExportEvidenceStore::default();
        let id = Uuid::new_v4();
        let now = Timestamp::now();
        let observed_at = now - jiff::SignedDuration::from_secs(100);
        let complete = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "192.0.2.1",
                ExportDisposition::Committed,
                "",
            )])),
            None,
            observed_at,
        );
        store.replace(
            observed_at,
            1,
            HashMap::from([(id, ("192.0.2.1/32".to_string(), complete))]),
        );
        let failed = BlackholeExportEvidence::from_read(
            &Err(crate::error::PrefixdError::Internal(
                "speaker unavailable".into(),
            )),
            None,
            now,
        );
        store.replace(
            now,
            1,
            HashMap::from([(id, ("192.0.2.1/32".to_string(), failed))]),
        );
        let answer = store.get(id, Some(1)).unwrap();
        assert_eq!(answer.status, ExportObservation::Error);
        assert_eq!(answer.peers[0].peer_address, "192.0.2.1");
        assert_eq!(answer.observed_at, Some(observed_at));
        let sessions = [established_session("192.0.2.1", Some(1.0))];
        let summary = store.health_summary(Some(1), Some(&sessions), now);
        assert!(summary.historical, "{summary:?}");
    }

    #[test]
    fn bound_interfaces_keep_percent_in_their_identity() {
        let sessions = ["eth%0", "0"].map(|interface| PeerStatus {
            name: format!("interface:{interface}"),
            address: format!("interface:{interface}"),
            state: SessionState::Idle,
            ..PeerStatus::default()
        });
        let evidence = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "fe80::1%eth%0",
                ExportDisposition::Committed,
                "",
            )])),
            Some(&sessions),
            Timestamp::now(),
        );
        assert_eq!(
            evidence.not_established_peers,
            Some(vec![NotEstablishedPeer {
                peer_address: "interface:0".into(),
                state: Some("idle".into()),
            }])
        );
        assert_eq!(evidence.counts.committed, 1);
    }

    #[test]
    fn configured_export_membership_survives_missing_or_raced_sessions() {
        use ExportDisposition::{Committed, NotEstablished};
        let peers = vec![
            peer("fe80::1%eth0", Committed, ""),
            peer("fe80::1%eth1", NotEstablished, "not_established"),
        ];
        let sessions = [
            PeerStatus {
                name: "eth0".into(),
                address: "fe80::1%eth0".into(),
                state: SessionState::Active,
                ..PeerStatus::default()
            },
            PeerStatus {
                name: "eth1".into(),
                address: "fe80::1%eth1".into(),
                state: SessionState::Established,
                ..PeerStatus::default()
            },
            PeerStatus {
                name: "stale".into(),
                address: "192.0.2.99".into(),
                state: SessionState::Idle,
                ..PeerStatus::default()
            },
            PeerStatus {
                name: "interface:swp1".into(),
                address: "interface:swp1".into(),
                state: SessionState::Idle,
                ..PeerStatus::default()
            },
            PeerStatus {
                name: "interface:eth0".into(),
                address: "interface:eth0".into(),
                state: SessionState::Idle,
                ..PeerStatus::default()
            },
            PeerStatus {
                name: "interface:eth1".into(),
                address: "interface:eth1".into(),
                state: SessionState::Idle,
                ..PeerStatus::default()
            },
        ];
        for sessions in [None, Some(sessions.as_slice())] {
            let evidence = BlackholeExportEvidence::from_read(
                &Ok(Some(peers.clone())),
                sessions,
                Timestamp::now(),
            );
            assert_eq!(evidence.peers, peers[..1]);
            assert_eq!(
                evidence.counts,
                DispositionCounts {
                    committed: 1,
                    withheld: 0,
                    pending: 0
                }
            );
            assert!(evidence.warning.is_none());
            let down = evidence.not_established_peers.unwrap();
            assert_eq!(
                down[0],
                NotEstablishedPeer {
                    peer_address: "fe80::1%eth1".into(),
                    state: None
                }
            );
            assert_eq!(down.len(), if sessions.is_some() { 2 } else { 1 });
            if sessions.is_some() {
                assert_eq!(
                    down[1],
                    NotEstablishedPeer {
                        peer_address: "interface:swp1".into(),
                        state: Some("idle".into())
                    }
                );
            }
        }
        let all_down = BlackholeExportEvidence::from_read(
            &Ok(Some(peers[1..].to_vec())),
            None,
            Timestamp::now(),
        );
        assert_eq!(all_down.counts, DispositionCounts::default());
        assert!(all_down.peers.is_empty());
        assert_eq!(all_down.warning.unwrap().reason, "no_established_peer");
        let withheld = peer("192.0.2.1", ExportDisposition::Withheld, "export_policy");
        let denied = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![withheld.clone(), peers[1].clone()])),
            None,
            Timestamp::now(),
        );
        assert_eq!(denied.warning.unwrap().reason, "export_policy");
        let empty = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![])),
            Some(&sessions),
            Timestamp::now(),
        );
        assert!(
            empty
                .not_established_peers
                .unwrap()
                .iter()
                .all(|peer| peer.peer_address.starts_with("interface:"))
        );
    }

    fn peer(address: &str, disposition: ExportDisposition, reason: &str) -> PeerExport {
        PeerExport {
            peer_address: address.into(),
            disposition,
            reason: reason.into(),
            explain_code: String::new(),
            detail: String::new(),
            advertised_path_id: 0,
        }
    }

    fn reason(peers: Vec<PeerExport>) -> Option<&'static str> {
        BlackholeExportEvidence::from_read(&Ok(Some(peers)), None, Timestamp::now())
            .warning
            .map(|warning| warning.reason)
    }

    #[test]
    fn a_failed_refresh_preserves_historical_rows_until_each_route_is_read_again() {
        let store = ExportEvidenceStore::default();
        let ids = [Uuid::new_v4(), Uuid::new_v4()];
        let observed_at = Timestamp::now();
        let committed = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "192.0.2.1",
                ExportDisposition::Committed,
                "",
            )])),
            None,
            observed_at,
        );
        let routes = || {
            ids.into_iter()
                .map(|id| (id, ("192.0.2.10/32".into(), committed.clone())))
                .collect()
        };
        store.replace(observed_at, 0, routes());
        assert!(!store.get(ids[0], Some(0)).unwrap().historical);
        for epoch in [None, Some(1)] {
            let historical = store.get(ids[0], epoch).unwrap();
            assert!(historical.historical);
            assert_eq!(historical.observed_at, Some(observed_at));
            assert_eq!(historical.peers, committed.peers);
            assert!(store.summary(epoch).historical);
        }

        let later = observed_at + jiff::SignedDuration::from_secs(30);
        let failed = BlackholeExportEvidence::from_read(
            &Err(crate::error::PrefixdError::Internal(
                "speaker unavailable".into(),
            )),
            None,
            later,
        );
        store.replace(
            later,
            1,
            [
                (ids[0], ("192.0.2.10/32".into(), failed)),
                (ids[1], ("192.0.2.11/32".into(), committed.clone())),
            ]
            .into(),
        );
        let historical = store.get(ids[0], Some(1)).unwrap();
        assert_eq!(historical.status, ExportObservation::Error);
        assert!(historical.historical);
        assert_eq!(historical.observed_at, Some(observed_at));
        assert_eq!(historical.peers, committed.peers);
        assert_eq!(historical.counts, committed.counts);
        assert_eq!(
            historical.error.as_deref(),
            Some("internal error: speaker unavailable")
        );
        assert!(
            !store.get(ids[1], Some(1)).unwrap().historical,
            "freshness is per route"
        );
        assert!(store.summary(Some(1)).historical);
        assert_eq!(store.summary(Some(1)).errors, 1);

        let missing = BlackholeExportEvidence::from_read(&Ok(None), None, later);
        store.replace(
            later,
            1,
            [(ids[0], ("192.0.2.10/32".into(), missing))].into(),
        );
        let current = store.get(ids[0], Some(1)).unwrap();
        assert!(!current.historical);
        assert_eq!(current.status, ExportObservation::NoLocalRoute);
        assert_eq!(current.observed_at, Some(later));
        assert!(current.peers.is_empty());
        assert!(!store.summary(Some(1)).historical);
    }

    #[test]
    fn committed_to_no_established_peer_warns_with_a_bounded_reason() {
        use ExportDisposition::{Committed, Pending, Withheld};
        assert_eq!(
            reason(vec![
                peer("192.0.2.1", Committed, ""),
                peer("192.0.2.2", Withheld, "export_policy"),
            ]),
            None
        );
        assert_eq!(reason(vec![]), Some("no_established_peer"));
        let cases = [
            (vec![("export_policy", Withheld)], "export_policy"),
            (
                vec![
                    ("family_suppressed:missing_ipv6_next_hop", Withheld),
                    ("family_suppressed:other", Withheld),
                ],
                "family_suppressed",
            ),
            (
                vec![("exact_export_rejected:missing_ipv6_next_hop", Withheld)],
                "exact_export_rejected",
            ),
            (vec![("not_yet_committed", Pending)], "pending"),
            (
                vec![
                    ("selection_deferred", Pending),
                    ("selection_deferred", Pending),
                ],
                "selection_deferred",
            ),
            (
                vec![
                    ("selection_deferred", Pending),
                    ("not_yet_committed", Pending),
                ],
                "pending",
            ),
            (
                vec![("selection_deferred", Pending), ("export_policy", Withheld)],
                "mixed",
            ),
            (
                vec![("export_policy", Withheld), ("not_selected", Withheld)],
                "mixed",
            ),
            (
                vec![("export_policy", Withheld), ("outbound_resync", Pending)],
                "mixed",
            ),
            (vec![("a_future_code", Withheld)], "other"),
        ];
        for (rows, expected) in cases {
            let peers = rows
                .into_iter()
                .enumerate()
                .map(|(index, (code, disposition))| {
                    peer(&format!("192.0.2.{index}"), disposition, code)
                })
                .collect();
            assert_eq!(reason(peers), Some(expected));
            assert!(UNEXPORTED_REASONS.contains(&expected));
        }
    }

    /// Operator text describes local send-side state only.
    #[test]
    fn warning_text_never_claims_installation_or_enforcement() {
        for reason in UNEXPORTED_REASONS {
            let peers = match reason {
                "no_established_peer" => vec![],
                "pending" => vec![peer("192.0.2.1", ExportDisposition::Pending, "x")],
                "selection_deferred" => vec![peer(
                    "192.0.2.1",
                    ExportDisposition::Pending,
                    "selection_deferred",
                )],
                "mixed" => vec![
                    peer("192.0.2.1", ExportDisposition::Pending, "x"),
                    peer("192.0.2.2", ExportDisposition::Withheld, "x"),
                ],
                "other" => vec![peer("192.0.2.1", ExportDisposition::Withheld, "new")],
                code => vec![peer("192.0.2.1", ExportDisposition::Withheld, code)],
            };
            let warning = unexported(&peers);
            assert_eq!(warning.reason, reason);
            let text = warning.message.to_lowercase();
            assert!(
                !text.contains("install") && !text.contains("enforc"),
                "{text}"
            );
        }
        assert_eq!(
            unexported(&[peer(
                "192.0.2.1",
                ExportDisposition::Withheld,
                "export_policy"
            )])
            .message,
            "Export policy denies it toward every Established peer; check the speaker's export policy."
        );
    }

    #[test]
    fn failed_read_and_missing_route_are_not_empty_success() {
        let sessions = [
            PeerStatus {
                name: "192.0.2.1".into(),
                address: "192.0.2.1".into(),
                state: SessionState::Established,
                ..PeerStatus::default()
            },
            PeerStatus {
                name: "192.0.2.2".into(),
                address: "192.0.2.2".into(),
                state: SessionState::Active,
                ..PeerStatus::default()
            },
        ];
        let now = Timestamp::now();
        let failed = BlackholeExportEvidence::from_read(
            &Err(crate::error::PrefixdError::Internal("read failed".into())),
            Some(&sessions),
            now,
        );
        assert_eq!(failed.status, ExportObservation::Error);
        assert_eq!(failed.observed_at, None);
        assert_eq!(failed.warning, None, "unknown export is not unexported");
        assert_eq!(failed.error.as_deref(), Some("internal error: read failed"));
        let missing = BlackholeExportEvidence::from_read(&Ok(None), None, now);
        assert_eq!(missing.status, ExportObservation::NoLocalRoute);
        assert_eq!(missing.warning, None);
        assert_eq!(missing.not_established_peers, None);
        let empty = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "192.0.2.2",
                ExportDisposition::NotEstablished,
                "not_established",
            )])),
            Some(&sessions),
            now,
        );
        assert_eq!(empty.status, ExportObservation::Observed);
        assert_eq!(empty.warning.unwrap().reason, "no_established_peer");
        assert_eq!(
            empty.not_established_peers.unwrap(),
            [NotEstablishedPeer {
                peer_address: "192.0.2.2".into(),
                state: Some("active".into()),
            }]
        );

        let store = ExportEvidenceStore::default();
        assert_eq!(store.summary(Some(0)), BlackholeExportSummary::default());
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        store.replace(
            now,
            0,
            [
                (ids[0], ("192.0.2.10/32".to_owned(), failed)),
                (
                    ids[1],
                    (
                        "192.0.2.11/32".to_owned(),
                        BlackholeExportEvidence::from_read(&Ok(Some(vec![])), None, now),
                    ),
                ),
                (ids[2], ("192.0.2.12/32".to_owned(), missing)),
            ]
            .into(),
        );
        let summary = store.summary(Some(0));
        assert_eq!(
            (summary.blackholes, summary.errors, summary.no_local_route),
            (3, 1, 1)
        );
        assert_eq!(summary.unexported.len(), 1);
        assert_eq!(summary.unexported[0].mitigation_id, ids[1]);
        assert_eq!(
            store.get(ids[0], Some(0)).unwrap().status,
            ExportObservation::Error
        );
    }

    #[test]
    fn per_rule_retained_tracks_peer_flap_takeover_and_fresh_no_local_route() {
        let store = ExportEvidenceStore::default();
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let now = Timestamp::now();
        let old = now - jiff::SignedDuration::from_secs(100);
        let denied_p1 = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "192.0.2.1",
                ExportDisposition::Withheld,
                "export_policy",
            )])),
            None,
            old,
        );
        let denied_p2 = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![peer(
                "192.0.2.2",
                ExportDisposition::Withheld,
                "export_policy",
            )])),
            None,
            now,
        );

        // Peer p1 flapped (age 10s < evidence age 100s) while p2 stayed Established (age 200s).
        // Even with zero read errors, Rule A's warning is retained while fresh Rule B stays current.
        store.replace(
            old,
            1,
            HashMap::from([(ids[0], ("203.0.113.1/32".into(), denied_p1.clone()))]),
        );
        let sessions = [
            established_session("192.0.2.1", Some(10.0)),
            established_session("192.0.2.2", Some(200.0)),
        ];
        let flap_only = store.health_summary(Some(1), Some(&sessions), now);
        assert!(flap_only.historical);
        assert_eq!(flap_only.errors, 0);
        assert_eq!(flap_only.unexported.len(), 1);
        assert!(flap_only.unexported[0].retained);

        // Partial failure after peer flap: Rule A fails (keeps old peer p1), Rule B is fresh.
        let failed = BlackholeExportEvidence::from_read(
            &Err(crate::error::PrefixdError::Internal("unavailable".into())),
            None,
            now,
        );
        store.replace(
            now,
            1,
            HashMap::from([
                (ids[0], ("203.0.113.1/32".into(), failed.clone())),
                (ids[1], ("203.0.113.2/32".into(), denied_p2.clone())),
            ]),
        );
        let partial = store.health_summary(Some(1), Some(&sessions), now);
        assert!(partial.historical);
        assert_eq!(partial.errors, 1);
        assert_eq!(partial.unexported.len(), 2);
        assert_eq!(partial.unexported[0].mitigation_id, ids[0]);
        assert!(partial.unexported[0].retained);
        assert_eq!(partial.unexported[1].mitigation_id, ids[1]);
        assert!(!partial.unexported[1].retained);

        // Takeover to epoch 2: old NoLocalRoute from epoch 1 does not count as fresh no_local_route,
        // while a fresh NoLocalRoute in epoch 2 counts even beside a retained epoch-1 error.
        let missing_old = BlackholeExportEvidence::from_read(&Ok(None), None, old);
        let missing_now = BlackholeExportEvidence::from_read(&Ok(None), None, now);
        store.replace(
            old,
            1,
            HashMap::from([
                (ids[0], ("203.0.113.1/32".into(), denied_p1)),
                (ids[2], ("203.0.113.3/32".into(), missing_old)),
            ]),
        );
        let after_takeover = store.summary(Some(2));
        assert!(after_takeover.historical);
        assert_eq!(after_takeover.no_local_route, 0);
        assert!(after_takeover.unexported[0].retained);

        store.replace(
            now,
            2,
            HashMap::from([
                (ids[0], ("203.0.113.1/32".into(), failed)),
                (ids[1], ("203.0.113.2/32".into(), denied_p2)),
                (ids[2], ("203.0.113.3/32".into(), missing_now)),
            ]),
        );
        let mixed = store.summary(Some(2));
        assert!(mixed.historical);
        assert_eq!(mixed.errors, 1);
        assert_eq!(mixed.no_local_route, 1);
        assert_eq!(mixed.unexported.len(), 2);
        assert!(mixed.unexported[0].retained);
        assert!(!mixed.unexported[1].retained);
    }

    #[test]
    fn observed_at_keeps_its_tenure_and_empty_pass_does_not_advance_it() {
        let store = ExportEvidenceStore::default();
        let t0 = Timestamp::UNIX_EPOCH;
        let t30 = t0 + jiff::SignedDuration::from_secs(30);
        let t60 = t0 + jiff::SignedDuration::from_secs(60);
        let t90 = t0 + jiff::SignedDuration::from_secs(90);
        let t120 = t0 + jiff::SignedDuration::from_secs(120);
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        let committed = |at| {
            BlackholeExportEvidence::from_read(
                &Ok(Some(vec![peer(
                    "192.0.2.1",
                    ExportDisposition::Committed,
                    "",
                )])),
                None,
                at,
            )
        };
        let failed = |at| {
            BlackholeExportEvidence::from_read(
                &Err(crate::error::PrefixdError::Internal("unavailable".into())),
                None,
                at,
            )
        };

        // Empty pass before any read succeeds leaves observed_at null.
        store.replace(t0, 1, HashMap::new());
        let empty = store.summary(Some(1));
        assert_eq!(empty.observed_at, None);
        assert!(!empty.historical);

        // Observe Rule A in epoch 1, then Rule A ends: empty pass keeps t0, stays current in epoch 1.
        store.replace(
            t0,
            1,
            HashMap::from([(id_a, ("203.0.113.1/32".into(), committed(t0)))]),
        );
        store.replace(t30, 1, HashMap::new());
        let after_end = store.summary(Some(1));
        assert_eq!(after_end.observed_at, Some(t0));
        assert!(!after_end.historical);

        // Takeover to epoch 2: an empty pass keeps t0 but has nothing historical; a first failed read has.
        store.replace(t60, 2, HashMap::new());
        let empty_new_epoch = store.summary(Some(2));
        assert_eq!(empty_new_epoch.observed_at, Some(t0));
        assert!(!empty_new_epoch.historical);

        store.replace(
            t90,
            2,
            HashMap::from([(id_b, ("203.0.113.2/32".into(), failed(t90)))]),
        );
        let failed_new_epoch = store.summary(Some(2));
        assert_eq!(failed_new_epoch.observed_at, Some(t0));
        assert!(failed_new_epoch.historical);
        assert_eq!(failed_new_epoch.errors, 1);

        // First successful read in epoch 2 advances observed_at and clears historical.
        store.replace(
            t120,
            2,
            HashMap::from([(id_b, ("203.0.113.2/32".into(), committed(t120)))]),
        );
        let recovered = store.summary(Some(2));
        assert_eq!(recovered.observed_at, Some(t120));
        assert!(!recovered.historical);
        assert_eq!(recovered.errors, 0);
    }
}
