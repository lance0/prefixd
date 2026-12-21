//! Export diagnostics are independent of the inventories used for repair.
use super::{EXPORT_OBSERVATION_BUDGET, ReconciliationLoop};
use crate::{
    bgp::{ExportObserver, ExportRead, MAX_EXPORT_KEYS, PeerStatus},
    domain::{
        BlackholeExportEvidence, ExportEvidenceStore, ExportObservation, ExportReadCause,
        FlowSpecNlri,
    },
    error::{PrefixdError, Result},
};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::Ordering::Relaxed,
};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

#[derive(Clone, Copy)]
enum Key {
    Path(IpNet),
    Rule(usize),
}

#[derive(Default)]
struct Snapshot {
    routes: HashMap<Uuid, (String, BlackholeExportEvidence)>,
    reasons: BTreeMap<&'static str, usize>,
    errors: usize,
}

struct Pass<'a> {
    epoch: u64,
    at: DateTime<Utc>,
    sessions: Option<&'a [PeerStatus]>,
    deadline: Instant,
    cutoff: Option<usize>,
}

impl Pass<'_> {
    /// The batch result is atomic. A missing key must not shift the rest of
    /// the answers to different mitigation IDs, or publish a partial walk.
    async fn observe(
        &mut self,
        start: usize,
        rows: impl ExactSizeIterator<Item = (Uuid, String)>,
        read: impl Future<Output = Result<Vec<ExportRead>>>,
        store: &ExportEvidenceStore,
        snapshot: &mut Snapshot,
        flowspec: bool,
    ) {
        let result = if self.cutoff.is_some() || Instant::now() >= self.deadline {
            None
        } else {
            timeout_at(self.deadline, read).await.ok()
        };
        let walk = match result {
            Some(Ok(values)) if values.len() == rows.len() => Ok(values),
            Some(Ok(_)) => Err(PrefixdError::Internal("incomplete export batch".into())),
            Some(Err(error)) => Err(error),
            None => {
                self.cutoff.get_or_insert(start);
                Err(PrefixdError::Internal(
                    "export observation budget for this pass exhausted".into(),
                ))
            }
        };
        // Borrow the same failure for each affected key without changing its cause.
        let walk = walk.map_err(Err);
        for (index, (id, prefix)) in rows.enumerate() {
            let read = match &walk {
                Ok(values) => &values[index],
                Err(failed) => failed,
            };
            let mut evidence = BlackholeExportEvidence::from_read(read, self.sessions, self.at);
            if let Some(error) = evidence.error.take() {
                snapshot.errors += 1;
                if let Some(previous) = store.get(id, Some(self.epoch)) {
                    if flowspec {
                        evidence = previous;
                        evidence.status = ExportObservation::Error;
                        evidence.counts = Default::default();
                    } else {
                        evidence.warning = previous.warning;
                    }
                }
                evidence.error = Some(error);
                evidence.set_read_cause(if self.cutoff.is_some() {
                    ExportReadCause::BudgetExhausted
                } else {
                    ExportReadCause::Failed
                });
            } else if let Some(warning) = &evidence.warning {
                *snapshot.reasons.entry(warning.reason).or_default() += 1;
            }
            snapshot.routes.insert(id, (prefix, evidence));
        }
    }
}

impl ReconciliationLoop {
    /// Batch each kind separately, scheduling whichever has the earliest
    /// unread UUID in the shared rotation. Never hold the fence over an RPC.
    pub(super) async fn observe_exports(
        &self,
        blackholes: Option<Vec<(Uuid, IpNet)>>,
        flowspec: Option<Vec<(Uuid, FlowSpecNlri)>>,
        sessions: Option<&Result<Vec<PeerStatus>>>,
        epoch: Option<u64>,
    ) {
        let (Some(state), Some(epoch)) = (&self.state, epoch) else {
            return;
        };
        if state.fence.epoch().ok() != Some(epoch) {
            return;
        }
        let paths = blackholes.zip(self.announcer.export_observer());
        let rules = flowspec.zip(self.announcer.flowspec_export_observer());
        let mut order = Vec::new();
        if let Some((rows, _)) = &paths {
            order.extend(rows.iter().map(|&(id, prefix)| (id, Key::Path(prefix))));
        }
        if let Some((rows, _)) = &rules {
            order.extend(
                rows.iter()
                    .enumerate()
                    .map(|(i, (id, _))| (*id, Key::Rule(i))),
            );
        }
        order.sort_unstable_by_key(|(id, _)| *id);
        let count = order.len();
        if count > 0 {
            order.rotate_left(self.export_cursor.load(Relaxed) % count);
        }
        let candidates = order.iter().copied().enumerate();
        let mut path_rows = candidates
            .clone()
            .filter_map(|(i, (id, key))| match key {
                Key::Path(prefix) => Some((i, id, prefix)),
                Key::Rule(_) => None,
            })
            .peekable();
        let mut rule_rows = candidates
            .filter_map(|(i, (id, key))| match key {
                Key::Rule(index) => Some((i, id, index)),
                Key::Path(_) => None,
            })
            .peekable();
        let mut pass = Pass {
            epoch,
            at: Utc::now(),
            sessions: sessions.and_then(|s| s.as_deref().ok()),
            deadline: Instant::now() + EXPORT_OBSERVATION_BUDGET,
            cutoff: None,
        };
        let mut path_snapshot = Snapshot::default();
        let mut rule_snapshot = Snapshot::default();
        let mut path_keys = Vec::new();
        let mut rule_keys = Vec::new();
        let mut ids = Vec::new();
        loop {
            let path = path_rows.peek().map_or(count, |row| row.0);
            let rule = rule_rows.peek().map_or(count, |row| row.0);
            if path == count && rule == count {
                break;
            }
            if path < rule {
                let (_, observer) = paths.as_ref().expect("path candidate");
                path_keys.clear();
                for (_, id, prefix) in path_rows.by_ref().take(batch_size(*observer)) {
                    ids.push((id, prefix.to_string()));
                    path_keys.push(prefix);
                }
                pass.observe(
                    path,
                    ids.drain(..),
                    observer.blackhole_export_batch(&path_keys),
                    &state.export_evidence,
                    &mut path_snapshot,
                    false,
                )
                .await;
            } else {
                let (rows, observer) = rules.as_ref().expect("FlowSpec candidate");
                rule_keys.clear();
                for (_, id, index) in rule_rows.by_ref().take(batch_size(*observer)) {
                    let nlri = &rows[index].1;
                    ids.push((id, nlri.dst_prefix.clone()));
                    rule_keys.push(nlri);
                }
                pass.observe(
                    rule,
                    ids.drain(..),
                    observer.flowspec_export_batch(&rule_keys),
                    &state.flowspec_export_evidence,
                    &mut rule_snapshot,
                    true,
                )
                .await;
            }
        }
        let published = state.fence.with_observation_epoch(|current| {
            if current != Some(epoch) {
                return false;
            }
            if paths.is_some() {
                state
                    .export_evidence
                    .replace(pass.at, epoch, path_snapshot.routes);
            }
            if rules.is_some() {
                state
                    .flowspec_export_evidence
                    .replace(pass.at, epoch, rule_snapshot.routes);
            }
            if count > 0 {
                self.export_cursor
                    .fetch_add(pass.cutoff.unwrap_or(count).max(1), Relaxed);
            }
            crate::observability::metrics::update_export_metrics(state, current);
            true
        });
        if published
            && (path_snapshot.errors + rule_snapshot.errors > 0
                || !path_snapshot.reasons.is_empty()
                || !rule_snapshot.reasons.is_empty())
        {
            tracing::warn!(
                rules = count,
                all_down = pass.sessions.map(|peers| !peers.iter().any(|p| p.state.is_established())),
                blackhole_reasons = ?path_snapshot.reasons,
                flowspec_reasons = ?rule_snapshot.reasons,
                blackhole_errors = path_snapshot.errors,
                flowspec_errors = rule_snapshot.errors,
                budget_exhausted = pass.cutoff.is_some(),
                "export observation summary"
            );
        }
    }
}

fn batch_size(observer: &dyn ExportObserver) -> usize {
    observer.export_batch_size().clamp(1, MAX_EXPORT_KEYS)
}
