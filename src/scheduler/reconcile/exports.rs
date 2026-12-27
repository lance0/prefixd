//! Export diagnostics are independent of the inventories used for repair.
use super::{EXPORT_OBSERVATION_BUDGET, ReconciliationLoop};
use crate::{
    bgp::{EXPORT_PAGE_ROWS, ExportObserver, ExportRead, MAX_EXPORT_KEYS, PeerStatus},
    domain::{
        BlackholeExportEvidence, ExportEvidenceStore, ExportReadCause, FlowSpecNlri, ObservedRow,
    },
    error::{PrefixdError, Result},
};
use ipnet::IpNet;
use jiff::Timestamp;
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

#[derive(Clone, Copy)]
struct Fit {
    overhead_ns: u64,
    per_row_ns: u64,
}

impl Fit {
    fn estimate_ns(self, rows: u64) -> u64 {
        self.overhead_ns
            .saturating_add(rows.saturating_mul(self.per_row_ns))
    }
}

/// Per kind, keep measured cost independent of the two-sample estimate.
/// A contradiction discards the samples, not the cost of the walk just seen.
#[derive(Default)]
pub(super) struct WalkCost {
    raw_ns: u64,
    last: Option<WalkSample>,
    // Present once two different sizes have completed, even before enough spread.
    anchor: Option<WalkSample>,
    fit: Option<Fit>,
}

fn spread(large: WalkSample, small: WalkSample) -> bool {
    large.rows > small.rows && small.rows.saturating_mul(4) <= large.rows.saturating_mul(3)
}

impl WalkCost {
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
        self.fit = Some(Fit {
            per_row_ns: per_row,
            overhead_ns: large
                .elapsed_ns
                .saturating_sub(large.rows.saturating_mul(per_row)),
        });
        true
    }

    fn observe_complete(&mut self, keys: usize, rows: usize, elapsed: std::time::Duration) {
        let sample = WalkSample {
            keys: keys.max(1) as u64,
            rows: rows.max(1) as u64,
            elapsed_ns: nanos(elapsed),
        };
        self.raw_ns = per_row(elapsed, rows);
        // A much faster completion starts a new sample pair. Refitting it
        // against an old slow anchor can pin the next walk at one key.
        if self.fit.is_some_and(|fit| {
            u128::from(sample.elapsed_ns) * 4 < u128::from(fit.estimate_ns(sample.rows)) * 3
        }) {
            self.forget_fit();
        }
        if let Some(previous) = self.last.replace(sample) {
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
    }

    fn forget_fit(&mut self) {
        self.last = None;
        self.anchor = None;
        self.fit = None;
    }

    fn observe_cutoff(&mut self, rows: usize, elapsed: Duration, predicted_fit: bool) {
        let bound = per_row(elapsed, rows);
        if predicted_fit {
            // A prior forced tail can be much more expensive per row than
            // this walk: 2 s / 20 rows vs 10 s / 1,000. Discard that censored
            // history with the fit, keeping the last actual measurement.
            if let Some(last) = self.last {
                self.raw_ns = (last.elapsed_ns / last.rows).max(1);
            }
            self.forget_fit();
        }
        self.raw_ns = self.raw_ns.max(bound);
    }

    fn next_keys(
        &self,
        roster: usize,
        limit: usize,
        remaining: Duration,
        sessions_known: bool,
    ) -> usize {
        let rows = roster.max(1);
        let page = (EXPORT_PAGE_ROWS / rows).clamp(1, limit);
        if self.raw_ns == 0 {
            return page;
        }
        let target = nanos(EXPORT_OBSERVATION_BUDGET / 4);
        let keys_for = |budget: u64, cost: u64| {
            usize::try_from(budget / cost / rows as u64)
                .unwrap_or(usize::MAX)
                .clamp(1, page)
        };
        let measured = keys_for(target, self.raw_ns);
        // Keep a proven fast page intact, even late in a pass. Without a
        // session read the roster still starts with a one-key probe each pass.
        if sessions_known
            && measured == page
            && self.last.is_some_and(|last| last.keys == page as u64)
        {
            return page;
        }
        if let Some(fit) = self.fit.filter(|fit| fit.overhead_ns > 0) {
            // ponytail: allow 5% of the remaining time (at least 100 ms)
            // for latency variation rather than aim for a deadline tie.
            let slack = (nanos(remaining) / 20).max(100_000_000);
            let available = nanos(remaining)
                .saturating_sub(fit.overhead_ns)
                .saturating_sub(slack);
            return keys_for(available.min(target), fit.per_row_ns);
        }
        // A repeated sample cannot distinguish fixed cost from per-row cost.
        // Probe at most twice its size, only if the measured rate permits it.
        if self.anchor.is_none() && self.last.is_some_and(|last| last.keys == measured as u64) {
            return measured.max(
                measured
                    .saturating_mul(2)
                    .min(keys_for(nanos(remaining), self.raw_ns)),
            );
        }
        measured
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
    at: Timestamp,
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
    /// found key. A cutoff bounds measured cost from below. Only a missed
    /// multi-key prediction invalidates the fit, not a forced one-key tail.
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
        let estimated_rows = keys * self.roster.unwrap_or(1).max(1);
        let predicted_fit = attempted
            && keys > 1
            && cost
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .fit
                .is_some_and(|fit| {
                    fit.estimate_ns(estimated_rows as u64) <= nanos(self.deadline - started)
                });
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
                    cost.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .observe_cutoff(estimated_rows, elapsed, predicted_fit);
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
            evidence.note_exports(self.sessions, Timestamp::now(), std::time::Instant::now());
            if evidence.error.is_some() {
                snapshot.errors += 1;
                // The diagnostic log counts retained reasons as well as errors.
                // Publication below carries the observation forward, not the log.
                store.with_route(id, Some(self.epoch), |previous, _, _| {
                    if let Some(warning) = previous.and_then(|row| row.warning.as_ref()) {
                        *snapshot.reasons.entry(warning.reason).or_default() += 1;
                    }
                });
                evidence.set_read_cause(if self.cutoff.is_some() {
                    ExportReadCause::BudgetExhausted
                } else {
                    ExportReadCause::Failed
                });
            }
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

/// An active enforced blackhole whose export this pass reads.
#[derive(Clone)]
pub(super) struct ObservedBlackhole {
    pub id: Uuid,
    pub prefix: IpNet,
    pub row: Option<ObservedRow>,
}

#[cfg(test)]
impl From<(Uuid, IpNet)> for ObservedBlackhole {
    fn from((id, prefix): (Uuid, IpNet)) -> Self {
        let row = None;
        Self { id, prefix, row }
    }
}

impl ReconciliationLoop {
    /// Batch each kind separately, scheduling whichever has the earliest
    /// unread UUID in the shared rotation. Never hold the fence over an RPC.
    pub(super) async fn observe_exports(
        &self,
        blackholes: Option<Vec<ObservedBlackhole>>,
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
        let mut seen: HashMap<_, _> = (blackholes.iter().flatten())
            .filter_map(|row| Some((row.id, row.row.clone()?)))
            .collect();
        let paths = blackholes.zip(self.announcer.export_observer());
        let rules = flowspec.zip(self.announcer.flowspec_export_observer());
        let mut order = Vec::new();
        if let Some((rows, _)) = &paths {
            order.extend(rows.iter().map(|row| (row.id, Key::Path(row.prefix))));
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
            at: Timestamp::now(),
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
        let sessions_known = pass.sessions.is_some();
        let keys = |roster: Option<usize>,
                    observer: &dyn ExportObserver,
                    cost: &Mutex<WalkCost>,
                    remaining: Duration| {
            roster.map_or(1, |rows| {
                cost.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .next_keys(rows, batch_size(observer), remaining, sessions_known)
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
        for (id, (_, evidence)) in &mut path_snapshot.routes {
            evidence.row = seen.remove(id);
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
        // The first pair would fit zero overhead, where measured cost also
        // protects us. The second would infer a spurious 700 ms fixed cost.
        for first_ms in [3000, 3150] {
            let mut cost = WalkCost::default();
            cost.observe_complete(49, 980, Duration::from_millis(first_ms));
            cost.observe_complete(50, 1000, Duration::from_millis(3200));
            assert_eq!(cost.next_keys(20, 1000, Duration::from_secs(10), true), 39);
        }
    }

    #[test]
    fn late_miss_relearns_from_measured_cost_not_the_previous_fit() {
        let mut cost = WalkCost::default();
        cost.observe_complete(50, 1000, Duration::from_millis(3000));
        cost.observe_complete(25, 500, Duration::from_millis(2500));
        assert_eq!(
            cost.next_keys(20, 1000, Duration::from_millis(2400), true),
            14
        );
        cost.observe_cutoff(280, Duration::from_millis(2400), true);
        // A fresh pass has 10 s again. Its first walk need not halve the late one.
        assert_eq!(cost.next_keys(20, 1000, Duration::from_secs(10), true), 14);
    }
}
