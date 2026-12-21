//! Export diagnostics are independent of the inventories used for repair.
use super::{EXPORT_OBSERVATION_BUDGET, ReconciliationLoop};
use crate::{
    bgp::{EXPORT_PAGE_ROWS, ExportObserver, ExportRead, MAX_EXPORT_KEYS, PeerStatus},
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
    sync::{Mutex, PoisonError, atomic::Ordering::Relaxed},
    time::Duration,
};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

#[derive(Clone, Copy)]
struct WalkSample {
    keys: u64,
    rows: u64,
    elapsed_ns: u64,
}

/// Per-kind export walk size in process memory. A local affine estimate from
/// the last complete walk and the most recent one of a different size, kept
/// only when the smaller sample has at most three quarters the larger's rows.
#[derive(Default)]
pub(super) struct WalkCost {
    overhead_ns: u64,
    per_row_ns: u64,
    last: Option<WalkSample>,
    anchor: Option<WalkSample>,
    fitted: bool,
    distinct: bool,
}

fn spread(large: WalkSample, small: WalkSample) -> bool {
    large.rows > small.rows && small.rows.saturating_mul(4) <= large.rows.saturating_mul(3)
}

impl WalkCost {
    fn estimate_ns(&self, rows: u64) -> u64 {
        self.overhead_ns
            .saturating_add(rows.saturating_mul(self.per_row_ns))
    }

    fn fit(&mut self, sample: WalkSample, other: WalkSample) -> bool {
        let (large, small) = if sample.rows >= other.rows {
            (sample, other)
        } else {
            (other, sample)
        };
        if !spread(large, small) {
            return false;
        }
        let row_delta = large.rows - small.rows;
        let per_row = (large.elapsed_ns.saturating_sub(small.elapsed_ns) / row_delta).max(1);
        self.per_row_ns = per_row;
        self.overhead_ns = large
            .elapsed_ns
            .saturating_sub(large.rows.saturating_mul(per_row));
        self.fitted = true;
        true
    }

    fn observe_complete(&mut self, keys: usize, rows: usize, elapsed: std::time::Duration) {
        let sample = WalkSample {
            keys: keys.max(1) as u64,
            rows: rows.max(1) as u64,
            elapsed_ns: nanos(elapsed),
        };
        let previous = self.last;
        if previous.is_some_and(|last| last.rows != sample.rows) {
            self.distinct = true;
        }
        self.last = Some(sample);
        if let Some(previous) = previous {
            if self.fit(sample, previous) {
                self.anchor = Some(previous);
                return;
            }
            if let Some(anchor) = self.anchor
                && self.fit(sample, anchor)
            {
                return;
            }
            if previous.rows != sample.rows && self.anchor.is_none() {
                self.anchor = Some(previous);
            }
        }
        if !self.fitted {
            self.overhead_ns = 0;
            self.per_row_ns = per_row(elapsed, rows);
        }
    }

    fn observe_cutoff(&mut self, rows: usize, elapsed: std::time::Duration) {
        let rows = rows.max(1) as u64;
        let elapsed_ns = nanos(elapsed);
        if self.overhead_ns == 0 {
            // Keep the PR 697 zero-overhead per-row update and sequences.
            if self.estimate_ns(rows) >= elapsed_ns {
                return;
            }
            let per_row = (elapsed_ns / rows).max(1);
            self.per_row_ns = self.per_row_ns.max(per_row);
            return;
        }
        if self.estimate_ns(rows) > elapsed_ns {
            return;
        }
        // The estimate said this walk would fit, but it hit the deadline.
        // Double its elapsed per-row cost so the next walk is at least halved.
        let affordable = elapsed_ns.saturating_sub(self.overhead_ns);
        let per_row = (affordable / (rows / 2).max(1)).max(1);
        self.per_row_ns = self.per_row_ns.max(per_row);
    }

    fn next_keys(&self, roster: usize, limit: usize, remaining: std::time::Duration) -> usize {
        let rows = roster.max(1);
        if self.per_row_ns == 0 {
            return (EXPORT_PAGE_ROWS / rows).clamp(1, limit);
        }
        let target_ns = nanos(EXPORT_OBSERVATION_BUDGET / 4);
        // Fixed overhead counts against the remaining pass time; the variable
        // per-row part is capped at a quarter of the budget. With no measured
        // overhead this keeps the original quarter-budget target.
        let available = if self.overhead_ns == 0 {
            None
        } else {
            // ponytail: keep a margin so a walk is not sized to end exactly at
            // the deadline; 5% of the remaining pass time, at least 100 ms.
            let slack = (nanos(remaining) / 20).max(100_000_000);
            Some(
                nanos(remaining)
                    .saturating_sub(self.overhead_ns)
                    .saturating_sub(slack),
            )
        };
        let fit_rows = match available {
            None => target_ns / self.per_row_ns,
            Some(available) => available.min(target_ns) / self.per_row_ns,
        };
        let fit = usize::try_from(fit_rows).unwrap_or(usize::MAX);
        let mut keys = (fit.min(EXPORT_PAGE_ROWS) / rows).clamp(1, limit);
        if !self.distinct
            && let Some(last) = self.last
            && let Some(last_keys) = usize::try_from(last.keys).ok()
            && keys <= last_keys
        {
            // A repeated size (for example the one-key probe with the session
            // read failed) would never give the fit a second sample. When the
            // fit is already smaller than the last walk, that smaller walk is
            // the second sample. Otherwise allow bounded growth while the
            // remaining pass budget can absorb it.
            let page_keys = (EXPORT_PAGE_ROWS / rows).clamp(1, limit);
            let doubled = last_keys.saturating_mul(2).min(page_keys).min(limit);
            let growth_limit = if keys < last_keys {
                keys
            } else {
                let available =
                    available.unwrap_or_else(|| nanos(remaining).saturating_sub(self.overhead_ns));
                usize::try_from(available / self.per_row_ns / rows as u64)
                    .unwrap_or(usize::MAX)
                    .max(1)
            };
            keys = keys.max(doubled.min(growth_limit));
        }
        keys
    }
}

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
    committed: usize,
}

struct Pass<'a> {
    epoch: u64,
    at: DateTime<Utc>,
    sessions: Option<&'a [PeerStatus]>,
    deadline: Instant,
    cutoff: Option<usize>,
    /// The longest roster known this pass: the session count or a complete walk's.
    roster: Option<usize>,
    /// Observed walk costs for paths, then FlowSpec rules.
    costs: &'a [Mutex<WalkCost>; 2],
}

impl Pass<'_> {
    /// The batch result is atomic. A missing key must not shift the rest of
    /// the answers to different mitigation IDs, or publish a partial walk.
    /// Raises `roster` to the longest peer list a complete walk listed for a
    /// found key. A complete walk records its cost per row; a cut-off walk
    /// whose fixed overhead estimate expected it to fit raises that cost
    /// enough to at least halve the next walk.
    async fn observe(
        &mut self,
        start: usize,
        rows: impl ExactSizeIterator<Item = (Uuid, String)>,
        read: impl Future<Output = Result<Vec<ExportRead>>>,
        store: &ExportEvidenceStore,
        snapshot: &mut Snapshot,
        flowspec: bool,
    ) {
        let cost = &self.costs[usize::from(flowspec)];
        let keys = rows.len();
        let started = Instant::now();
        let attempted = self.cutoff.is_none() && started < self.deadline;
        let result = if attempted {
            timeout_at(self.deadline, read).await.ok()
        } else {
            None
        };
        let elapsed = started.elapsed();
        let walk = match result {
            Some(Ok(values)) if values.len() == keys => {
                let listed: usize = values.iter().map(rows_of).sum();
                cost.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .observe_complete(keys, listed, elapsed);
                Ok(values)
            }
            Some(Ok(_)) => Err(PrefixdError::Internal("incomplete export batch".into())),
            Some(Err(error)) => Err(error),
            None => {
                if attempted {
                    let listed = rows.len() * self.roster.unwrap_or(1).max(1);
                    cost.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .observe_cutoff(listed, elapsed);
                }
                self.cutoff.get_or_insert(start);
                Err(PrefixdError::Internal(
                    "export observation budget for this pass exhausted".into(),
                ))
            }
        };
        let listed = walk.as_ref().ok().and_then(|values| {
            values
                .iter()
                .filter_map(|read| Some(read.as_ref().ok()?.as_ref()?.len()))
                .max()
        });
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
            }
            // Count what health shows, including a warning kept across a failed read.
            if let Some(warning) = &evidence.warning {
                *snapshot.reasons.entry(warning.reason).or_default() += 1;
            }
            if evidence.counts.committed > 0 {
                snapshot.committed += 1;
            }
            snapshot.routes.insert(id, (prefix, evidence));
        }
        self.roster = self.roster.max(listed);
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
            roster: None,
            costs: &self.export_walk_costs,
        };
        pass.roster = pass.sessions.map(<[_]>::len);
        let mut path_snapshot = Snapshot::default();
        let mut rule_snapshot = Snapshot::default();
        let mut path_keys = Vec::new();
        let mut rule_keys = Vec::new();
        let mut ids = Vec::new();
        // Size each batch to one page: keys × rows per key ≤ EXPORT_PAGE_ROWS.
        // rustbgpd lists every configured peer for each found key, so a key
        // costs at most this pass's session count or the longest roster a
        // complete walk returned. Until one is known, a batch is one key.
        // A page bounds rows, not time, so once a kind's cost is known, a walk
        // also takes no more rows than fit its time target.
        let keys = |roster: Option<usize>,
                    observer: &dyn ExportObserver,
                    cost: &Mutex<WalkCost>,
                    remaining: Duration| {
            roster.map_or(1, |rows| {
                cost.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .next_keys(rows, batch_size(observer), remaining)
            })
        };
        let [path_cost, rule_cost] = &self.export_walk_costs;
        loop {
            let path = path_rows.peek().map_or(count, |row| row.0);
            let rule = rule_rows.peek().map_or(count, |row| row.0);
            if path == count && rule == count {
                break;
            }
            if path < rule {
                let (_, observer) = paths.as_ref().expect("path candidate");
                path_keys.clear();
                let remaining = pass.deadline.saturating_duration_since(Instant::now());
                for (_, id, prefix) in
                    path_rows
                        .by_ref()
                        .take(keys(pass.roster, *observer, path_cost, remaining))
                {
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
                let remaining = pass.deadline.saturating_duration_since(Instant::now());
                for (_, id, index) in
                    rule_rows
                        .by_ref()
                        .take(keys(pass.roster, *observer, rule_cost, remaining))
                {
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
                mitigations = count,
                committed = path_snapshot.committed + rule_snapshot.committed,
                all_down = pass.sessions.map(|peers| !peers.iter().any(|p| p.state.is_established())),
                blackhole_reasons = %reason_counts(&path_snapshot.reasons),
                flowspec_reasons = %reason_counts(&rule_snapshot.reasons),
                blackhole_errors = path_snapshot.errors,
                flowspec_errors = rule_snapshot.errors,
                budget_exhausted = pass.cutoff.is_some(),
                "export observation summary"
            );
        }
    }
}

/// Rows a key's read listed: one per peer, or one for an absent, rejected or empty key.
fn rows_of(read: &ExportRead) -> usize {
    match read {
        Ok(Some(peers)) => peers.len().max(1),
        _ => 1,
    }
}

fn nanos(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Nanoseconds per row, at least 1 so an observed cost is never unknown.
fn per_row(elapsed: std::time::Duration, rows: usize) -> u64 {
    (nanos(elapsed) / rows.max(1) as u64).max(1)
}

fn batch_size(observer: &dyn ExportObserver) -> usize {
    observer.export_batch_size().clamp(1, MAX_EXPORT_KEYS)
}

/// A JSON object of reason to count, keys sorted; `{}` when there are none.
fn reason_counts(reasons: &BTreeMap<&'static str, usize>) -> String {
    serde_json::to_string(reasons).unwrap_or_default()
}

#[cfg(test)]
mod walk_cost_tests {
    use super::*;

    #[test]
    fn close_sizes_with_jitter_do_not_trust_the_slope() {
        let mut cost = WalkCost::default();
        cost.observe_complete(49, 980, Duration::from_millis(3000));
        cost.observe_complete(50, 1000, Duration::from_millis(3200));
        assert_eq!(cost.next_keys(20, 1000, Duration::from_secs(10)), 39);
    }

    #[test]
    fn cutoff_of_a_walk_expected_to_fit_halves_the_next_walk() {
        let mut cost = WalkCost::default();
        cost.observe_complete(50, 1000, Duration::from_millis(5500));
        cost.observe_complete(25, 500, Duration::from_millis(4250));
        // 3 s overhead and 2.5 ms per row: 600 rows were predicted to take
        // exactly 4.5 s, then hit the deadline at 4.5 s.
        cost.observe_cutoff(600, Duration::from_millis(4500));
        assert_eq!(cost.per_row_ns, 5_000_000);
        assert_eq!(cost.next_keys(20, 1000, Duration::from_secs(10)), 25);
    }
}
