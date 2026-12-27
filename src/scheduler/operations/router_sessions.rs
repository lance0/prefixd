//! Per-peer router session tracking for `router_session_down` operations
//! incidents (ADR 047). Evaluation is pure and staged so peer rows and
//! controller incident transitions commit in one database transaction.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

use crate::bgp::{PeerAdminState, PeerStatus};
use crate::domain::{
    RouterSessionClearance, RouterSessionDownPeer, RouterSessionNews, RouterSessionPeer,
    RouterSessionPeerChanges, format_router_sessions_cleared, format_router_sessions_down,
    sanitize_peer_description,
};

use super::ConditionSignal;

/// Complete result of one `PeerObserver::session_status` call from
/// reconciliation, tagged with a per-epoch sequence number and monotonic sample
/// time so five-second evaluator ticks never advance holds on a single snapshot.
#[derive(Clone)]
pub(crate) enum PeerSessionsSample {
    Unsupported {
        sequence: u64,
    },
    Failed {
        sequence: u64,
    },
    Observed {
        sequence: u64,
        observed: Instant,
        peers: Arc<Vec<PeerStatus>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedPeer {
    confirmed_down: bool,
    down_state: Option<String>,
    description: Option<String>,
    /// True when PostgreSQL still holds `confirmed_down = true` for this peer
    /// even though no controller incident currently carries `router_session_down`.
    /// Cleared in the next peer commit without resetting running holds.
    needs_persist_clear: bool,
    down_since: Option<Instant>,
    recovery_since: Option<Instant>,
    retire_since: Option<Instant>,
}

impl TrackedPeer {
    fn from_row(row: RouterSessionPeer, needs_persist_clear: bool) -> Self {
        Self {
            confirmed_down: row.confirmed_down,
            down_state: row.down_state,
            description: row.description,
            needs_persist_clear,
            down_since: None,
            recovery_since: None,
            retire_since: None,
        }
    }

    fn matches_row(&self, row: &RouterSessionPeer) -> bool {
        self.confirmed_down == row.confirmed_down
            && self.down_state == row.down_state
            && self.description == row.description
    }

    fn clear_timers(&mut self) {
        self.down_since = None;
        self.recovery_since = None;
        self.retire_since = None;
    }
}

fn normalize_adopted_peer(row: RouterSessionPeer, orphaned_confirmed: bool) -> RouterSessionPeer {
    if orphaned_confirmed {
        RouterSessionPeer {
            peer_address: row.peer_address,
            confirmed_down: false,
            down_state: None,
            description: None,
        }
    } else {
        row
    }
}

/// Staged outcome of one evaluator step for router sessions. Nothing is applied
/// to memory until any paired database transaction commits.
pub(super) struct RouterSessionEvaluation {
    pub changes: RouterSessionPeerChanges,
    next_peers: BTreeMap<String, TrackedPeer>,
    next_cleared: BTreeMap<String, RouterSessionClearance>,
    next_sequence: u64,
    next_observed_at: Option<Instant>,
    pub signal: ConditionSignal,
    /// True when the last confirmed-down peer just finished its full recovery
    /// or retirement hold on fresh samples, so `decide_kind` clears
    /// `router_session_down` without waiting a second hold.
    pub hold_satisfied: bool,
    /// False on a failed, stale or missing read, or when an armed peer reports
    /// an unrecognized admin state.
    pub read_complete: bool,
    pub open_detail: Option<String>,
    pub cleared_detail: Option<String>,
    pub news: RouterSessionNews,
}

#[derive(Default)]
pub(super) struct RouterSessionTracker {
    loaded: bool,
    peers: BTreeMap<String, TrackedPeer>,
    last_sequence: u64,
    last_observed_at: Option<Instant>,
    cleared_in_episode: BTreeMap<String, RouterSessionClearance>,
}

impl RouterSessionTracker {
    pub(super) fn is_loaded(&self) -> bool {
        self.loaded
    }

    pub(super) fn mark_unloaded(&mut self) {
        self.loaded = false;
    }

    pub(super) fn clear_episode_outcomes(&mut self) {
        self.cleared_in_episode.clear();
    }

    /// Adopt persisted armed/confirmed peers from PostgreSQL. A peer is
    /// confirmed down only together with an open controller incident that has
    /// `router_session_down`; any orphaned `confirmed_down` row is treated as
    /// armed and not down and queued to be cleared on the next commit. On
    /// initial load or after an uncertain write (`!loaded`), every hold starts
    /// fresh from new samples; on periodic reread (`loaded`), unchanged peers
    /// (after normalizing any orphaned row) keep their running holds.
    pub(super) fn adopt_peers(
        &mut self,
        rows: Vec<RouterSessionPeer>,
        has_open_router_cause: bool,
    ) {
        if !self.loaded {
            self.peers = rows
                .into_iter()
                .map(|row| {
                    let orphaned = row.confirmed_down && !has_open_router_cause;
                    let effective = normalize_adopted_peer(row, orphaned);
                    (
                        effective.peer_address.clone(),
                        TrackedPeer::from_row(effective, orphaned),
                    )
                })
                .collect();
            self.last_observed_at = None;
            self.loaded = true;
            return;
        }
        let mut adopted = BTreeMap::new();
        for row in rows {
            let orphaned = row.confirmed_down && !has_open_router_cause;
            let effective = normalize_adopted_peer(row, orphaned);
            let key = effective.peer_address.clone();
            let entry = match self.peers.remove(&key) {
                Some(mut existing) if existing.matches_row(&effective) => {
                    existing.needs_persist_clear = orphaned;
                    existing
                }
                _ => TrackedPeer::from_row(effective, orphaned),
            };
            adopted.insert(key, entry);
        }
        self.peers = adopted;
    }

    pub(super) fn confirming_down(&self) -> bool {
        self.peers
            .values()
            .any(|peer| !peer.confirmed_down && peer.down_since.is_some())
    }

    /// Restart holds when a step could not read the database and saw a
    /// failed, stale or unsupported peer sample. A fresh sample restarts only
    /// the holds it contradicts; confirmed outages and other state remain.
    pub(super) fn observe_unwritten(
        &mut self,
        sample: Option<&PeerSessionsSample>,
        freshness: Duration,
        now: Instant,
    ) {
        let blind = match sample {
            None
            | Some(PeerSessionsSample::Unsupported { .. })
            | Some(PeerSessionsSample::Failed { .. }) => true,
            Some(PeerSessionsSample::Observed { observed, .. }) => {
                now.duration_since(*observed) > freshness
            }
        };
        if blind {
            for peer in self.peers.values_mut() {
                peer.clear_timers();
            }
            self.last_observed_at = None;
            return;
        }
        let Some(PeerSessionsSample::Observed { peers, .. }) = sample else {
            return;
        };
        let mut inventory: BTreeMap<&str, &PeerStatus> = BTreeMap::new();
        for peer in peers.iter() {
            if !peer.name.is_empty() {
                inventory.insert(peer.name.as_str(), peer);
            }
        }
        for (name, tracked) in self.peers.iter_mut() {
            let Some(status) = inventory.get(name.as_str()) else {
                // Absent: contradicts the down and recovery holds.
                tracked.down_since = None;
                tracked.recovery_since = None;
                continue;
            };
            if status.admin_state == PeerAdminState::AdminStateUnknown {
                tracked.clear_timers();
            } else if status.is_admin_disabled() {
                tracked.down_since = None;
                tracked.recovery_since = None;
            } else if status.is_up() {
                if tracked.confirmed_down {
                    tracked.down_since = None;
                    tracked.retire_since = None;
                } else {
                    tracked.clear_timers();
                }
            } else {
                // Enabled and down: contradicts recovery and retirement.
                tracked.recovery_since = None;
                tracked.retire_since = None;
            }
        }
    }

    pub(super) fn evaluate(
        &self,
        pop: &str,
        target_id: Option<Uuid>,
        sample: Option<&PeerSessionsSample>,
        freshness: Duration,
        hold: Duration,
        now: Instant,
    ) -> RouterSessionEvaluation {
        let empty_changes = RouterSessionPeerChanges {
            target_id: target_id.unwrap_or_else(Uuid::nil),
            upserts: Vec::new(),
            deletes: Vec::new(),
        };
        let blind = |next_sequence: u64, read_complete: bool| {
            let mut next_peers = self.peers.clone();
            for peer in next_peers.values_mut() {
                peer.clear_timers();
            }
            let down = confirmed_down_peers(&next_peers);
            let open_detail = format_router_sessions_down(pop, &down, str::to_owned);
            let (established_again, disabled, removed) = count_clearances(&self.cleared_in_episode);
            RouterSessionEvaluation {
                changes: empty_changes.clone(),
                next_peers,
                next_cleared: self.cleared_in_episode.clone(),
                next_sequence,
                next_observed_at: None,
                signal: ConditionSignal::Unknown,
                hold_satisfied: false,
                read_complete,
                open_detail,
                cleared_detail: None,
                news: RouterSessionNews {
                    down,
                    established_again,
                    disabled,
                    removed,
                    untracked_clearance: false,
                },
            }
        };

        let Some(sample) = sample else {
            return blind(self.last_sequence, false);
        };
        match sample {
            PeerSessionsSample::Unsupported { sequence, .. } => {
                // Unsupported speaker capability does not make health evidence
                // incomplete unless a router outage is already confirmed.
                let has_confirmed = self.peers.values().any(|peer| peer.confirmed_down);
                blind(*sequence, !has_confirmed)
            }
            PeerSessionsSample::Failed { sequence, .. } => blind(*sequence, false),
            PeerSessionsSample::Observed {
                sequence,
                observed,
                peers,
            } => {
                if now.duration_since(*observed) > freshness {
                    return blind(self.last_sequence, false);
                }
                if *sequence == self.last_sequence {
                    // Same snapshot already processed: do not advance holds on
                    // five-second evaluator ticks.
                    let down = confirmed_down_peers(&self.peers);
                    let any_unknown_admin = peers.iter().any(|peer| {
                        peer.admin_state == PeerAdminState::AdminStateUnknown
                            && self.peers.contains_key(&peer.name)
                    });
                    let signal = if !down.is_empty() {
                        ConditionSignal::Degraded
                    } else if any_unknown_admin {
                        ConditionSignal::Unknown
                    } else {
                        ConditionSignal::Healthy
                    };
                    let open_detail = format_router_sessions_down(pop, &down, str::to_owned);
                    let (established_again, disabled, removed) =
                        count_clearances(&self.cleared_in_episode);
                    return RouterSessionEvaluation {
                        changes: empty_changes,
                        next_peers: self.peers.clone(),
                        next_cleared: self.cleared_in_episode.clone(),
                        next_sequence: self.last_sequence,
                        next_observed_at: self.last_observed_at,
                        signal,
                        hold_satisfied: false,
                        read_complete: !any_unknown_admin,
                        open_detail,
                        cleared_detail: None,
                        news: RouterSessionNews {
                            down,
                            established_again,
                            disabled,
                            removed,
                            untracked_clearance: false,
                        },
                    };
                }

                let mut next_peers = self.peers.clone();
                if self
                    .last_observed_at
                    .is_some_and(|prev| observed.duration_since(prev) > freshness)
                {
                    for peer in next_peers.values_mut() {
                        peer.clear_timers();
                    }
                }
                let mut next_cleared = self.cleared_in_episode.clone();
                let had_confirmed_down = next_peers.values().any(|peer| peer.confirmed_down);
                let mut changes = empty_changes;
                let mut any_unknown_admin = false;
                let mut retired_now = Vec::new();

                let mut inventory: BTreeMap<&str, &PeerStatus> = BTreeMap::new();
                for peer in peers.iter() {
                    if !peer.name.is_empty() {
                        inventory.insert(peer.name.as_str(), peer);
                    }
                }

                for (&peer_name, status) in &inventory {
                    if status.admin_state == PeerAdminState::AdminStateUnknown {
                        if let Some(tracked) = next_peers.get_mut(peer_name) {
                            tracked.clear_timers();
                            any_unknown_admin = true;
                        }
                        continue;
                    }
                    if status.is_admin_disabled() {
                        if let Some(tracked) = next_peers.get_mut(peer_name) {
                            tracked.down_since = None;
                            tracked.recovery_since = None;
                            let since = *tracked.retire_since.get_or_insert(*observed);
                            if observed.duration_since(since) >= hold {
                                retired_now.push((
                                    peer_name.to_string(),
                                    tracked.confirmed_down,
                                    RouterSessionClearance::Disabled,
                                ));
                            } else if tracked.needs_persist_clear {
                                tracked.needs_persist_clear = false;
                                changes.upserts.push(RouterSessionPeer {
                                    peer_address: peer_name.to_string(),
                                    confirmed_down: false,
                                    down_state: None,
                                    description: None,
                                });
                            }
                        }
                        continue;
                    }
                    if status.is_up() {
                        match next_peers.get_mut(peer_name) {
                            None => {
                                next_peers.insert(
                                    peer_name.to_string(),
                                    TrackedPeer {
                                        confirmed_down: false,
                                        down_state: None,
                                        description: None,
                                        needs_persist_clear: false,
                                        down_since: None,
                                        recovery_since: None,
                                        retire_since: None,
                                    },
                                );
                                changes.upserts.push(RouterSessionPeer {
                                    peer_address: peer_name.to_string(),
                                    confirmed_down: false,
                                    down_state: None,
                                    description: None,
                                });
                            }
                            Some(tracked) if !tracked.confirmed_down => {
                                tracked.clear_timers();
                                if tracked.needs_persist_clear {
                                    tracked.needs_persist_clear = false;
                                    changes.upserts.push(RouterSessionPeer {
                                        peer_address: peer_name.to_string(),
                                        confirmed_down: false,
                                        down_state: None,
                                        description: None,
                                    });
                                }
                            }
                            Some(tracked) => {
                                tracked.down_since = None;
                                tracked.retire_since = None;
                                let since = *tracked.recovery_since.get_or_insert(*observed);
                                if observed.duration_since(since) >= hold {
                                    tracked.confirmed_down = false;
                                    tracked.down_state = None;
                                    tracked.description = None;
                                    tracked.needs_persist_clear = false;
                                    tracked.clear_timers();
                                    changes.upserts.push(RouterSessionPeer {
                                        peer_address: peer_name.to_string(),
                                        confirmed_down: false,
                                        down_state: None,
                                        description: None,
                                    });
                                    next_cleared.insert(
                                        peer_name.to_string(),
                                        RouterSessionClearance::Established,
                                    );
                                }
                            }
                        }
                        continue;
                    }
                    // Enabled and not Established (includes latches and GoBGP pfx_ct).
                    let Some(tracked) = next_peers.get_mut(peer_name) else {
                        // Never-up peers stay visible in health/doctor without paging.
                        continue;
                    };
                    // Keep only a state that says why the session stays down
                    // (latches / prefix-count limit); ordinary BGP FSM churn
                    // stays in `router_sessions` and must not rewrite rows.
                    let down_state = status.admin_state.down_state_name().map(str::to_owned);
                    let description = sanitize_peer_description(status.description.as_deref());
                    tracked.retire_since = None;
                    if !tracked.confirmed_down {
                        let since = *tracked.down_since.get_or_insert(*observed);
                        if observed.duration_since(since) >= hold {
                            tracked.confirmed_down = true;
                            tracked.down_state = down_state.clone();
                            tracked.description = description.clone();
                            tracked.needs_persist_clear = false;
                            tracked.clear_timers();
                            next_cleared.remove(peer_name);
                            changes.upserts.push(RouterSessionPeer {
                                peer_address: peer_name.to_string(),
                                confirmed_down: true,
                                down_state,
                                description,
                            });
                        } else if tracked.needs_persist_clear {
                            tracked.needs_persist_clear = false;
                            changes.upserts.push(RouterSessionPeer {
                                peer_address: peer_name.to_string(),
                                confirmed_down: false,
                                down_state: None,
                                description: None,
                            });
                        }
                    } else {
                        tracked.recovery_since = None;
                        if tracked.down_state != down_state || tracked.description != description {
                            tracked.down_state = down_state.clone();
                            tracked.description = description.clone();
                            changes.upserts.push(RouterSessionPeer {
                                peer_address: peer_name.to_string(),
                                confirmed_down: true,
                                down_state,
                                description,
                            });
                        }
                    }
                }

                // Peers absent from a complete successful inventory (including empty).
                let absent: Vec<String> = next_peers
                    .keys()
                    .filter(|name| !inventory.contains_key(name.as_str()))
                    .cloned()
                    .collect();
                for peer_name in absent {
                    if let Some(tracked) = next_peers.get_mut(&peer_name) {
                        tracked.down_since = None;
                        tracked.recovery_since = None;
                        let since = *tracked.retire_since.get_or_insert(*observed);
                        if observed.duration_since(since) >= hold {
                            retired_now.push((
                                peer_name,
                                tracked.confirmed_down,
                                RouterSessionClearance::Removed,
                            ));
                        } else if tracked.needs_persist_clear {
                            tracked.needs_persist_clear = false;
                            changes.upserts.push(RouterSessionPeer {
                                peer_address: peer_name,
                                confirmed_down: false,
                                down_state: None,
                                description: None,
                            });
                        }
                    }
                }

                for (peer_name, was_confirmed_down, reason) in retired_now {
                    next_peers.remove(&peer_name);
                    changes.deletes.push(peer_name.clone());
                    if was_confirmed_down {
                        next_cleared.insert(peer_name, reason);
                    }
                }

                let down = confirmed_down_peers(&next_peers);
                let now_confirmed_down = !down.is_empty();
                let hold_satisfied = had_confirmed_down && !now_confirmed_down;
                let signal = if now_confirmed_down {
                    ConditionSignal::Degraded
                } else if any_unknown_admin {
                    ConditionSignal::Unknown
                } else {
                    ConditionSignal::Healthy
                };
                let open_detail = format_router_sessions_down(pop, &down, str::to_owned);
                let (established_again, disabled, removed) = count_clearances(&next_cleared);
                let cleared_detail = if hold_satisfied {
                    format_router_sessions_cleared(pop, established_again, disabled, removed)
                } else {
                    None
                };
                RouterSessionEvaluation {
                    changes,
                    next_peers,
                    next_cleared,
                    next_sequence: *sequence,
                    next_observed_at: Some(*observed),
                    signal,
                    hold_satisfied,
                    read_complete: !any_unknown_admin,
                    open_detail,
                    cleared_detail,
                    news: RouterSessionNews {
                        down,
                        established_again,
                        disabled,
                        removed,
                        untracked_clearance: false,
                    },
                }
            }
        }
    }

    pub(super) fn apply(&mut self, eval: RouterSessionEvaluation, router_cause_remains: bool) {
        self.peers = eval.next_peers;
        self.cleared_in_episode = if router_cause_remains {
            eval.next_cleared
        } else {
            BTreeMap::new()
        };
        self.last_sequence = eval.next_sequence;
        self.last_observed_at = eval.next_observed_at;
    }
}

fn confirmed_down_peers(peers: &BTreeMap<String, TrackedPeer>) -> Vec<RouterSessionDownPeer> {
    peers
        .iter()
        .filter(|(_, peer)| peer.confirmed_down)
        .map(|(address, peer)| RouterSessionDownPeer {
            peer_address: address.clone(),
            down_state: peer.down_state.clone(),
            description: peer.description.clone(),
        })
        .collect()
}

fn count_clearances(cleared: &BTreeMap<String, RouterSessionClearance>) -> (usize, usize, usize) {
    let mut established_again = 0;
    let mut disabled = 0;
    let mut removed = 0;
    for outcome in cleared.values() {
        match outcome {
            RouterSessionClearance::Established => established_again += 1,
            RouterSessionClearance::Disabled => disabled += 1,
            RouterSessionClearance::Removed => removed += 1,
        }
    }
    (established_again, disabled, removed)
}
