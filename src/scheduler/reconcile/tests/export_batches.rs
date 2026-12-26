use super::*;
use crate::bgp::{
    EXPORT_PAGE_ROWS, ExportDisposition, ExportRead, MAX_EXPORT_KEYS, PeerExport, SessionState,
};
use crate::domain::{ExportObservation, FlowSpecNlri};
use std::collections::HashSet;
use std::sync::atomic::AtomicUsize;
use std::sync::{Mutex, atomic::AtomicBool};
use tokio::sync::Notify;

type PassSummary = (Vec<usize>, usize, usize);

#[derive(Default)]
struct CountingSpeaker {
    reads: Mutex<Vec<usize>>,
    up: AtomicBool,
    pause_second: bool,
    started: Notify,
    proceed: Notify,
    /// Configured peers listed for every found key; 0 means one.
    peers: usize,
    /// Fixed time per walk, independent of keys and rows.
    fixed: Mutex<Duration>,
    /// Time per EXPORT_PAGE_ROWS rows; a walk takes time in proportion to its rows.
    page: Mutex<Duration>,
    /// Extra time on every other walk to model speaker jitter.
    jitter: Mutex<Duration>,
    walks: AtomicUsize,
}

impl CountingSpeaker {
    fn reconciler(self: &Arc<Self>) -> ReconciliationLoop {
        blackhole_reconciler(
            Arc::new(MockRepository::new()),
            self.clone(),
            live_config(),
            false,
        )
    }

    fn row(&self) -> ExportRead {
        Ok(Some(
            (0..self.peers.max(1))
                .map(|peer| PeerExport {
                    peer_address: format!("192.0.2.{}", 10 + peer),
                    disposition: if self.up.load(SeqCst) {
                        ExportDisposition::Committed
                    } else {
                        ExportDisposition::NotEstablished
                    },
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                })
                .collect(),
        ))
    }

    /// Walk time is fixed request latency plus time in proportion to rows.
    async fn walk(&self, keys: usize) {
        let rows = (keys * self.peers.max(1)) as u32;
        let fixed = *self.fixed.lock().unwrap();
        let page = *self.page.lock().unwrap();
        let odd = self.walks.fetch_add(1, SeqCst) % 2 == 1;
        let jitter = if odd {
            *self.jitter.lock().unwrap()
        } else {
            Duration::ZERO
        };
        tokio::time::sleep(fixed + jitter + page * rows / EXPORT_PAGE_ROWS as u32).await;
    }
}

impl FlowSpecAnnouncer for CountingSpeaker {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
    fn export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl FlowSpecWriter for CountingSpeaker {
    async fn announce(&self, _: &FlowSpecRule, _: AddAuth<'_>) -> Result<()> {
        panic!("read only")
    }
    async fn withdraw(&self, _: &FlowSpecRule, _: &Turn) -> Result<()> {
        panic!("read only")
    }
}

#[async_trait::async_trait]
impl ExportObserver for CountingSpeaker {
    fn export_batch_size(&self) -> usize {
        MAX_EXPORT_KEYS
    }
    async fn blackhole_exports(&self, _: &ipnet::IpNet) -> ExportRead {
        panic!("single path read")
    }
    async fn flowspec_exports(&self, _: &FlowSpecNlri) -> ExportRead {
        self.reads.lock().unwrap().push(1);
        self.row()
    }
    async fn blackhole_export_batch(&self, keys: &[ipnet::IpNet]) -> Result<Vec<ExportRead>> {
        self.reads.lock().unwrap().push(keys.len());
        Ok(keys.iter().map(|_| self.row()).collect())
    }
    async fn flowspec_export_batch(&self, keys: &[&FlowSpecNlri]) -> Result<Vec<ExportRead>> {
        let second = {
            let mut reads = self.reads.lock().unwrap();
            reads.push(keys.len());
            reads.len() == 2
        };
        if second && self.pause_second {
            self.started.notify_one();
            self.proceed.notified().await;
        }
        self.walk(keys.len()).await;
        Ok(keys.iter().map(|_| self.row()).collect())
    }
}

fn rules() -> Vec<(uuid::Uuid, FlowSpecNlri)> {
    (1..=1050u16)
        .map(|port| {
            (
                uuid::Uuid::from_u128(port.into()),
                FlowSpecNlri {
                    dst_prefix: "203.0.113.10/32".into(),
                    protocol: Some(17),
                    dst_ports: vec![port],
                    ..Default::default()
                },
            )
        })
        .collect()
}

fn sessions(count: usize, state: SessionState) -> Result<Vec<PeerStatus>> {
    Ok((0..count)
        .map(|peer| PeerStatus {
            name: format!("192.0.2.{}", 10 + peer),
            address: format!("192.0.2.{}", 10 + peer),
            state,
            ..Default::default()
        })
        .collect())
}

fn idle() -> Result<Vec<PeerStatus>> {
    sessions(1, SessionState::Idle)
}

fn json_logs() -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
    let logs = CapturedLogs::default();
    let guard = capture(
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(logs.clone())
            .finish(),
    );
    (logs, guard)
}

/// The structured fields of each captured line, as `log_format: json` emits them.
fn fields(logs: &CapturedLogs) -> Vec<serde_json::Value> {
    logs.text()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["fields"].clone())
        .collect()
}

#[tokio::test]
async fn idle_pass_keeps_every_rule_with_two_reads_and_one_warning() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker::default());
    let reconciler = speaker.reconciler();
    let (logs, _capture) = json_logs();
    reconciler
        .observe_exports(None, Some(rules()), Some(&idle()), Some(0))
        .await;
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    let summary = store.summary(Some(0));
    assert_eq!(summary.unexported.len(), 1050);
    for (id, _) in rules() {
        let row = store.get(id, Some(0)).unwrap();
        assert_eq!(row.status, ExportObservation::Observed);
        assert_eq!(row.warning.unwrap().reason, "no_established_peer");
        assert_eq!(
            row.not_established_peers.unwrap()[0].state.as_deref(),
            Some("idle")
        );
    }
    assert_eq!(*speaker.reads.lock().unwrap(), [1000, 50]);
    assert_eq!(
        fields(&logs),
        [serde_json::json!({
            "message": "export observation summary",
            "mitigations": 1050,
            "committed": 0,
            "all_down": true,
            "blackhole_reasons": "{}",
            "flowspec_reasons": r#"{"no_established_peer":1050}"#,
            "blackhole_errors": 0,
            "flowspec_errors": 0,
            "budget_exhausted": false,
        })]
    );
}

#[tokio::test]
async fn clean_committed_pass_logs_no_summary() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker::default());
    speaker.up.store(true, SeqCst);
    let reconciler = speaker.reconciler();
    let (logs, _capture) = json_logs();
    reconciler
        .observe_exports(
            None,
            Some(rules()),
            Some(&sessions(1, SessionState::Established)),
            Some(0),
        )
        .await;
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    assert_eq!(store.summary(Some(0)).counts.committed, 1050);
    assert_eq!(logs.text(), "");
}

/// 1,000 rules × 20 configured peers: a 1,000-key walk is 20 pages, 30 s at
/// 1.5 s a page, so it can never finish inside the 10 s budget. Batches sized
/// to one page still refresh 300 rules a pass and cover every rule in four.
#[tokio::test(start_paused = true)]
async fn large_roster_batches_fit_one_page_and_refresh_every_pass() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker {
        peers: 20,
        page: Mutex::new(Duration::from_millis(1500)),
        ..Default::default()
    });
    let reconciler = speaker.reconciler();
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let roster = sessions(20, SessionState::Idle);
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    let mut refreshed = HashSet::new();
    for pass in 1..=4 {
        reconciler
            .observe_exports(None, Some(rules.clone()), Some(&roster), Some(0))
            .await;
        let observed: Vec<_> = rules
            .iter()
            .map(|(id, _)| (*id, store.get(*id, Some(0)).unwrap()))
            .filter(|(_, row)| row.status == ExportObservation::Observed)
            .collect();
        assert_eq!(observed.len(), 300, "pass {pass}");
        for (_, row) in &observed {
            // Complete walks only: every configured peer is listed.
            assert_eq!(row.not_established_peers.as_ref().unwrap().len(), 20);
        }
        refreshed.extend(observed.into_iter().map(|(id, _)| id));
        assert_eq!(reconciler.export_cursor.load(SeqCst), 300 * pass);
    }
    assert_eq!(refreshed.len(), 1000, "the rotation covers every rule");
    let reads = std::mem::take(&mut *speaker.reads.lock().unwrap());
    assert_eq!(reads.len(), 4 * 7, "six walks and one cutoff per pass");
    assert!(reads.iter().all(|&keys| keys == 50), "{reads:?}");

    // Without a session read the first walk probes one key, then sizes from
    // the roster that walk listed.
    reconciler
        .observe_exports(None, Some(rules.clone()), None, Some(0))
        .await;
    let reads = speaker.reads.lock().unwrap();
    assert_eq!(reads[..2], [1, 50], "{reads:?}");
}

#[tokio::test]
async fn failed_or_unsupported_sessions_cannot_establish_all_down() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker::default());
    let reconciler = speaker.reconciler();
    let (logs, _capture) = json_logs();
    for sessions in [
        None,
        Some(Err(PrefixdError::Internal("unavailable".into()))),
    ] {
        reconciler
            .observe_exports(
                Some(vec![
                    (uuid::Uuid::from_u128(1), "203.0.113.1/32".parse().unwrap()).into(),
                    (uuid::Uuid::from_u128(2), "2001:db8::1/128".parse().unwrap()).into(),
                ]),
                None,
                sessions.as_ref(),
                Some(0),
            )
            .await;
    }
    // An unknown roster probes one key before sizing the next walk.
    assert_eq!(*speaker.reads.lock().unwrap(), [1, 1, 1, 1]);
    let lines = fields(&logs);
    assert_eq!(lines.len(), 2);
    for line in lines {
        assert!(line.get("all_down").is_none(), "{line}");
    }
}

fn paused() -> Arc<CountingSpeaker> {
    Arc::new(CountingSpeaker {
        pause_second: true,
        ..Default::default()
    })
}

#[tokio::test(start_paused = true)]
async fn batch_at_deadline_is_unknown_and_gets_the_next_turn() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = paused();
    let reconciler = speaker.reconciler();
    let (logs, _capture) = json_logs();
    reconciler
        .observe_exports(None, Some(rules()), Some(&idle()), Some(0))
        .await;
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    let summary = store.summary(Some(0));
    assert_eq!((summary.unexported.len(), summary.errors), (1000, 50));
    assert_eq!(
        fields(&logs),
        [serde_json::json!({
            "message": "export observation summary",
            "mitigations": 1050,
            "committed": 0,
            "all_down": true,
            "blackhole_reasons": "{}",
            "flowspec_reasons": r#"{"no_established_peer":1000}"#,
            "blackhole_errors": 0,
            "flowspec_errors": 50,
            "budget_exhausted": true,
        })]
    );
    let last = uuid::Uuid::from_u128(1050);
    assert!(store.get(last, Some(0)).unwrap().budget_exhausted());
    assert_eq!(reconciler.export_cursor.load(SeqCst), 1000);
    reconciler
        .observe_exports(None, Some(rules()), None, Some(0))
        .await;
    assert_eq!(
        store.get(last, Some(0)).unwrap().status,
        ExportObservation::Observed
    );
}

#[tokio::test(start_paused = true)]
async fn epoch_change_between_batches_discards_both() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = paused();
    let reconciler = speaker.reconciler();
    let state = reconciler.state.as_ref().unwrap();
    let (logs, _capture) = json_logs();
    tokio::join!(
        reconciler.observe_exports(None, Some(rules()), None, Some(0)),
        async {
            speaker.started.notified().await;
            state.fence.set(false);
            state.fence.set(true);
            speaker.proceed.notify_one();
        }
    );
    assert_eq!(
        state.flowspec_export_evidence.summary(Some(1)).blackholes,
        0
    );
    assert_eq!(reconciler.export_cursor.load(SeqCst), 0);
    assert!(
        !logs.text().contains("export observation summary"),
        "an unpublished pass logs no summary"
    );
}

#[tokio::test(start_paused = true)]
async fn new_session_mid_pass_uses_the_export_roster() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = paused();
    let reconciler = speaker.reconciler();
    let sessions = idle();
    tokio::join!(
        reconciler.observe_exports(None, Some(rules()), Some(&sessions), Some(0)),
        async {
            speaker.started.notified().await;
            speaker.up.store(true, SeqCst);
            speaker.proceed.notify_one();
        }
    );
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    let summary = store.summary(Some(0));
    assert_eq!(
        (summary.unexported.len(), summary.counts.committed),
        (1000, 50)
    );
    let last = store.get(uuid::Uuid::from_u128(1050), Some(0)).unwrap();
    assert_eq!(last.counts.committed, 1);
    assert_eq!(last.not_established_peers, Some(vec![]));
}

/// A failed or cut-off read keeps the previous warning in evidence, so the
/// summary counts it too and matches what health shows.
#[tokio::test(start_paused = true)]
async fn summary_counts_warnings_kept_across_a_cutoff() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = paused();
    let reconciler = speaker.reconciler();
    // Pass 1 reads after the pause point, so it observes every rule.
    speaker.reads.lock().unwrap().extend([0, 0]);
    reconciler
        .observe_exports(None, Some(rules()), Some(&idle()), Some(0))
        .await;
    // Pass 2's paused second walk cuts off 50 rules that already carry an
    // observed warning.
    speaker.reads.lock().unwrap().clear();
    let (logs, _capture) = json_logs();
    reconciler
        .observe_exports(None, Some(rules()), Some(&idle()), Some(0))
        .await;
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    let summary = store.summary(Some(0));
    assert_eq!((summary.unexported.len(), summary.errors), (1050, 50));
    assert_eq!(
        fields(&logs),
        [serde_json::json!({
            "message": "export observation summary",
            "mitigations": 1050,
            "committed": 0,
            "all_down": true,
            "blackhole_reasons": "{}",
            "flowspec_reasons": r#"{"no_established_peer":1050}"#,
            "blackhole_errors": 0,
            "flowspec_errors": 50,
            "budget_exhausted": true,
        })]
    );
}

fn slow_walks(page: Duration) -> Arc<CountingSpeaker> {
    Arc::new(CountingSpeaker {
        peers: 20,
        page: Mutex::new(page),
        ..Default::default()
    })
}

/// Rules this pass refreshed; the rest are cut off or keep an earlier read.
fn observed(
    reconciler: &ReconciliationLoop,
    rules: &[(uuid::Uuid, FlowSpecNlri)],
) -> HashSet<uuid::Uuid> {
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    rules
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| {
            let row = store.get(*id, Some(0)).unwrap();
            if row.status == ExportObservation::Observed {
                // Complete walks only: every configured peer is listed.
                assert_eq!(row.not_established_peers.unwrap().len(), 20);
                true
            } else {
                false
            }
        })
        .collect()
}

/// Runs one pass and returns its walk sizes, refreshed rules and cursor.
async fn pass(
    speaker: &CountingSpeaker,
    reconciler: &ReconciliationLoop,
    rules: &[(uuid::Uuid, FlowSpecNlri)],
    sessions: Option<&Result<Vec<PeerStatus>>>,
) -> (Vec<usize>, usize, usize) {
    let start = reconciler.export_cursor.load(SeqCst);
    reconciler
        .observe_exports(None, Some(rules.to_vec()), sessions, Some(0))
        .await;
    let refreshed = observed(reconciler, rules);
    let cursor = reconciler.export_cursor.load(SeqCst);
    assert_eq!(cursor - start, refreshed.len().max(1));
    for offset in 0..refreshed.len() {
        assert!(refreshed.contains(&rules[(start + offset) % rules.len()].0));
    }
    (
        std::mem::take(&mut *speaker.reads.lock().unwrap()),
        refreshed.len(),
        cursor,
    )
}

/// A page bounds rows, not time. At 12 s per 1,000 rows, the one-page walk of
/// 50 keys × 20 peers never fits the 10 s budget. Its cutoff shows at least
/// 10 ms a row, so the next walk takes the 12 keys that fit 2.5 s; that walk
/// measures 12 ms a row, and every later walk is 10 keys, pass after pass.
#[tokio::test(start_paused = true)]
async fn walks_size_from_observed_cost_and_stay_steady() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = slow_walks(Duration::from_secs(12));
    let reconciler = speaker.reconciler();
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let roster = sessions(20, SessionState::Idle);
    let mut passes = Vec::new();
    for _ in 0..6 {
        passes.push(pass(&speaker, &reconciler, &rules, Some(&roster)).await);
    }
    // An empty pass still moves the cursor one key; each later pass moves it
    // exactly the keys it refreshed. Steady cost keeps a steady walk size.
    assert_eq!(
        passes,
        [
            (vec![50], 0, 1),
            (vec![12, 10, 10, 10], 32, 33),
            (vec![10; 5], 40, 73),
            (vec![10; 5], 40, 113),
            (vec![10; 5], 40, 153),
            (vec![10; 5], 40, 193),
        ]
    );
}

/// The reviewer's scenario: 1,000 rules and 20 peers. A stall shrinks walks
/// to one key, which still cannot fit, so nothing refreshes and every row
/// keeps the budget-exhausted cause. The first healthy one-key walk measures
/// the recovered cost, and the same pass climbs back to one-page walks.
#[tokio::test(start_paused = true)]
async fn walks_recover_from_a_stall_without_a_pass_free_of_cutoffs() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    // 1 key × 20 peers = 20 rows = 20 s.
    let speaker = slow_walks(Duration::from_secs(1000));
    let reconciler = speaker.reconciler();
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let roster = sessions(20, SessionState::Idle);
    let mut stall = Vec::new();
    for _ in 0..5 {
        stall.push(pass(&speaker, &reconciler, &rules, Some(&roster)).await);
    }
    assert_eq!(
        stall,
        [
            (vec![50], 0, 1),
            (vec![12], 0, 2),
            (vec![3], 0, 3),
            (vec![1], 0, 4),
            (vec![1], 0, 5),
        ]
    );
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    assert!(
        rules
            .iter()
            .all(|(id, _)| store.get(*id, Some(0)).unwrap().budget_exhausted())
    );

    // Healthy again at 1.5 s a page, with more keys than one budget reads:
    // every pass still ends in a cutoff.
    *speaker.page.lock().unwrap() = Duration::from_millis(1500);
    let mut walks = 0;
    for healthy in 0..20 {
        let (reads, refreshed, cursor) = pass(&speaker, &reconciler, &rules, Some(&roster)).await;
        walks += reads.len();
        if healthy == 0 {
            assert_eq!(
                (reads, refreshed, cursor),
                (vec![1, 50, 50, 50, 50, 50, 50, 50], 301, 306)
            );
        } else {
            assert_eq!((reads, refreshed), (vec![50; 7], 300), "pass {healthy}");
        }
    }
    assert_eq!(walks, 8 + 19 * 7);
}

/// 20 peers and 1,000 rules over a fixed-latency overhead sweep. The first
/// three cases use 1 ms per row; the rest use negligible row cost. Straddle
/// five seconds so the second walk never needs to win a deadline tie.
#[tokio::test(start_paused = true)]
async fn fixed_overhead_sweep_keeps_continuous_sizing_and_coverage() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let roster = sessions(20, SessionState::Idle);
    let cases: [(&str, u64, u64, Vec<PassSummary>); 8] = [
        (
            "2.0 s + 1 ms/row",
            2000,
            1000,
            vec![
                (vec![50, 41, 36, 1], 127, 127),
                (vec![50, 50, 50, 1], 150, 277),
                (vec![50, 50, 50, 1], 150, 427),
                (vec![50, 50, 50, 1], 150, 577),
                (vec![50, 50, 50, 1], 150, 727),
            ],
        ),
        (
            "2.45 s + 1 ms/row",
            2450,
            1000,
            vec![
                (vec![50, 36, 38, 1], 124, 124),
                (vec![50, 50, 24, 1], 124, 248),
                (vec![50, 50, 24, 1], 124, 372),
                (vec![50, 50, 24, 1], 124, 496),
                (vec![50, 50, 24, 1], 124, 620),
            ],
        ),
        (
            "2.5 s + 1 ms/row",
            2500,
            1000,
            vec![
                (vec![50, 35, 31, 1], 116, 116),
                (vec![50, 50, 17, 1], 117, 233),
                (vec![50, 50, 17, 1], 117, 350),
                (vec![50, 50, 17, 1], 117, 467),
                (vec![50, 50, 17, 1], 117, 584),
            ],
        ),
        (
            "3.0 s + negligible rows",
            3000,
            0,
            vec![
                (vec![50, 41, 34, 1], 125, 125),
                (vec![50, 50, 50, 1], 150, 275),
                (vec![50, 50, 50, 1], 150, 425),
                (vec![50, 50, 50, 1], 150, 575),
                (vec![50, 50, 50, 1], 150, 725),
            ],
        ),
        (
            "3.1 s + negligible rows",
            3100,
            0,
            vec![
                (vec![50, 40, 32, 1], 122, 122),
                (vec![50, 50, 50, 1], 150, 272),
                (vec![50, 50, 50, 1], 150, 422),
                (vec![50, 50, 50, 1], 150, 572),
                (vec![50, 50, 50, 1], 150, 722),
            ],
        ),
        (
            "4.9 s + negligible rows",
            4900,
            0,
            vec![
                (vec![50, 25, 1], 75, 75),
                (vec![50, 1, 1], 51, 126),
                (vec![50, 1, 1], 51, 177),
                (vec![50, 1, 1], 51, 228),
                (vec![50, 1, 1], 51, 279),
            ],
        ),
        (
            "5.1 s + negligible rows",
            5100,
            0,
            vec![
                (vec![50, 24], 50, 50),
                (vec![12, 1], 12, 62),
                (vec![50, 1], 50, 112),
                (vec![50, 1], 50, 162),
                (vec![50, 1], 50, 212),
            ],
        ),
        (
            "8 s + negligible rows",
            8000,
            0,
            vec![
                (vec![50, 15], 50, 50),
                (vec![15, 1], 15, 65),
                (vec![50, 1], 50, 115),
                (vec![50, 1], 50, 165),
                (vec![50, 1], 50, 215),
            ],
        ),
    ];
    for (name, overhead_ms, page_ms, expected) in cases {
        let speaker = Arc::new(CountingSpeaker {
            peers: 20,
            fixed: Mutex::new(Duration::from_millis(overhead_ms)),
            page: Mutex::new(Duration::from_millis(page_ms)),
            ..Default::default()
        });
        let reconciler = speaker.reconciler();
        let mut passes = Vec::new();
        for _ in 0..expected.len() {
            passes.push(pass(&speaker, &reconciler, &rules, Some(&roster)).await);
        }
        assert_eq!(passes, expected, "{name}");
        assert!(
            expected
                .last()
                .is_some_and(|(_, refreshed, _)| *refreshed >= 50),
            "{name}: steady pass collapsed"
        );
    }
}

/// 3 s fixed latency plus 2.5 s per 1,000 rows. The first pass learns the
/// model from the 50-key page walk and a 22-key walk (72 refreshed), then
/// sizes against the remaining pass time with the deadline margin. Steady
/// passes refresh 75 rules (`50 + 25`) instead of the old step rule's 57.
#[tokio::test(start_paused = true)]
async fn mixed_fixed_latency_and_per_row_cost_sizes_from_remaining_budget() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker {
        peers: 20,
        fixed: Mutex::new(Duration::from_millis(3000)),
        page: Mutex::new(Duration::from_millis(2500)),
        ..Default::default()
    });
    let reconciler = speaker.reconciler();
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let roster = sessions(20, SessionState::Idle);
    let mut passes = Vec::new();
    for _ in 0..5 {
        passes.push(pass(&speaker, &reconciler, &rules, Some(&roster)).await);
    }
    assert_eq!(
        passes,
        [
            (vec![50, 22, 1], 72, 72),
            (vec![50, 25, 1], 75, 147),
            (vec![50, 25, 1], 75, 222),
            (vec![50, 25, 1], 75, 297),
            (vec![50, 25, 1], 75, 372),
        ]
    );
}

/// With the session read failed at 3 s fixed latency, the roster-less probe
/// is one key. The growth probe doubles it to two keys, gets a second distinct
/// sample, and then fills the pass with 50-key walks; without the growth
/// probe every pass stays at `[1, 1, 1, 1]` and refreshes 3 rules.
#[tokio::test(start_paused = true)]
async fn failed_session_read_at_fixed_latency_grows_past_one_key() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker {
        peers: 20,
        fixed: Mutex::new(Duration::from_millis(3000)),
        ..Default::default()
    });
    let reconciler = speaker.reconciler();
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let failed = Err(PrefixdError::Internal("unavailable".into()));
    let mut passes = Vec::new();
    for _ in 0..4 {
        passes.push(pass(&speaker, &reconciler, &rules, Some(&failed)).await);
    }
    assert_eq!(
        passes,
        [
            (vec![1, 2, 50, 1], 53, 53),
            (vec![1, 50, 50, 1], 101, 154),
            (vec![1, 50, 50, 1], 101, 255),
            (vec![1, 50, 50, 1], 101, 356),
        ]
    );
}

/// With the session read failed, each pass probes one key for the roster.
/// The probe also measures the cost, so the sized walks after it fit.
#[tokio::test(start_paused = true)]
async fn failed_session_read_sizes_walks_from_the_probe() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = slow_walks(Duration::from_secs(12));
    let reconciler = speaker.reconciler();
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let failed = Err(PrefixdError::Internal("unavailable".into()));
    let mut passes = Vec::new();
    for _ in 0..3 {
        passes.push(pass(&speaker, &reconciler, &rules, Some(&failed)).await);
    }
    assert_eq!(
        passes,
        [
            (vec![1, 10, 10, 10, 10, 10], 41, 41),
            (vec![1, 10, 10, 10, 10, 10], 41, 82),
            (vec![1, 10, 10, 10, 10, 10], 41, 123),
        ]
    );
}

/// Speaker jitter on every other walk must not change refreshed coverage or
/// depend on a walk ending exactly at the deadline.
#[tokio::test(start_paused = true)]
async fn jitter_on_alternate_walks_keeps_mixed_and_five_second_cases_covered() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let roster = sessions(20, SessionState::Idle);
    let cases: [(&str, u64, u64, Vec<PassSummary>); 2] = [
        (
            "mixed + 10 ms jitter",
            3000,
            2500,
            vec![
                (vec![50, 22, 1], 72, 72),
                (vec![50, 25, 1], 75, 147),
                (vec![49, 26, 1], 75, 222),
                (vec![50, 25, 1], 75, 297),
                (vec![49, 26, 1], 75, 372),
            ],
        ),
        (
            "5 s + 10 ms jitter",
            5000,
            0,
            vec![
                (vec![50, 25], 50, 50),
                (vec![12, 1], 12, 62),
                (vec![50, 1], 50, 112),
                (vec![50, 1], 50, 162),
                (vec![50, 1], 50, 212),
            ],
        ),
    ];
    for (name, fixed_ms, page_ms, expected) in cases {
        let speaker = Arc::new(CountingSpeaker {
            peers: 20,
            fixed: Mutex::new(Duration::from_millis(fixed_ms)),
            page: Mutex::new(Duration::from_millis(page_ms)),
            jitter: Mutex::new(Duration::from_millis(10)),
            ..Default::default()
        });
        let reconciler = speaker.reconciler();
        let mut passes = Vec::new();
        for _ in 0..expected.len() {
            passes.push(pass(&speaker, &reconciler, &rules, Some(&roster)).await);
        }
        assert_eq!(passes, expected, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn cost_increase_discards_the_contradicted_page() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = slow_walks(Duration::ZERO);
    *speaker.fixed.lock().unwrap() = Duration::from_secs(8);
    let reconciler = speaker.reconciler();
    let rules = &rules()[..1000];
    let roster = sessions(20, SessionState::Idle);
    for _ in 0..4 {
        pass(&speaker, &reconciler, rules, Some(&roster)).await;
    }
    *speaker.page.lock().unwrap() = Duration::from_secs(3);
    for (expected, count) in [(vec![50], 0), (vec![12, 3], 12), (vec![3, 1], 3)] {
        let (reads, refreshed, _) = pass(&speaker, &reconciler, rules, Some(&roster)).await;
        assert_eq!((reads, refreshed), (expected, count));
    }
    for _ in 0..6 {
        let (reads, refreshed, _) = pass(&speaker, &reconciler, rules, Some(&roster)).await;
        assert_eq!((reads, refreshed), (vec![25, 1], 25));
    }
}

#[tokio::test(start_paused = true)]
async fn faster_speaker_recovers_page_walks_without_the_old_slow_anchor() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let rules = &rules()[..1000];
    let roster = sessions(20, SessionState::Idle);
    for page_ms in [1500, 1480] {
        let speaker = slow_walks(Duration::from_secs(150));
        let reconciler = speaker.reconciler();
        for _ in 0..6 {
            pass(&speaker, &reconciler, rules, Some(&roster)).await;
        }
        *speaker.fixed.lock().unwrap() = Duration::from_millis(500);
        *speaker.page.lock().unwrap() = Duration::from_millis(page_ms);
        let (first, _, _) = pass(&speaker, &reconciler, rules, Some(&roster)).await;
        assert_eq!(&first[..3], &[1, 4, 50]);
        for _ in 0..3 {
            let (reads, refreshed, _) = pass(&speaker, &reconciler, rules, Some(&roster)).await;
            // At exactly 2 s/page only the request sizes are guaranteed.
            assert_eq!(&reads[..5], &[50; 5]);
            if page_ms == 1480 {
                assert_eq!(refreshed, 250);
            }
        }
    }
}

/// The new one-key cost still buys only one key at the quarter target.
/// Forgetting the slow pair must allow another growth probe.
#[tokio::test(start_paused = true)]
async fn faster_speaker_reopens_growth_when_measured_size_would_repeat() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = slow_walks(Duration::from_secs(150));
    let reconciler = speaker.reconciler();
    let rules = &rules()[..1000];
    let roster = sessions(20, SessionState::Idle);
    for _ in 0..6 {
        pass(&speaker, &reconciler, rules, Some(&roster)).await;
    }
    *speaker.fixed.lock().unwrap() = Duration::from_millis(1500);
    *speaker.page.lock().unwrap() = Duration::ZERO;
    let (reads, refreshed, _) = pass(&speaker, &reconciler, rules, Some(&roster)).await;
    // The last full page hits the cutoff after four complete pages.
    assert_eq!((reads, refreshed), (vec![1, 2, 50, 50, 50, 50, 50], 203));
}

#[tokio::test(start_paused = true)]
async fn drift_past_slack_does_not_repeat_the_doomed_tail() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = slow_walks(Duration::ZERO);
    *speaker.fixed.lock().unwrap() = Duration::from_secs(3);
    let reconciler = speaker.reconciler();
    let rules = &rules()[..1000];
    let roster = sessions(20, SessionState::Idle);
    for _ in 0..4 {
        pass(&speaker, &reconciler, rules, Some(&roster)).await;
    }
    *speaker.fixed.lock().unwrap() = Duration::from_millis(3500);
    let (first, count, _) = pass(&speaker, &reconciler, rules, Some(&roster)).await;
    assert_eq!((first, count), (vec![50, 50, 29], 100));
    for _ in 0..5 {
        let (reads, _, _) = pass(&speaker, &reconciler, rules, Some(&roster)).await;
        assert!(!reads.contains(&29), "{reads:?}");
    }
}

/// A speaker that gets 1 ms or 10 ms slower after the fit must keep
/// refreshing instead of cutting off the same doomed walk forever.
#[tokio::test(start_paused = true)]
async fn fixed_latency_drift_keeps_refreshing_without_a_livelock() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let rules: Vec<_> = rules().into_iter().take(1000).collect();
    let roster = sessions(20, SessionState::Idle);
    let close_before = vec![
        (vec![50], 0, 1),
        (vec![12, 3], 12, 13),
        (vec![3, 1], 3, 16),
        (vec![1, 1], 1, 17),
    ];
    let close_after = vec![
        (vec![1, 1], 1, 18),
        (vec![1, 1], 1, 19),
        (vec![1, 1], 1, 20),
        (vec![1, 1], 1, 21),
        (vec![1, 1], 1, 22),
        (vec![1, 1], 1, 23),
    ];
    let mixed_before = vec![
        (vec![50], 0, 1),
        (vec![12, 3], 12, 13),
        (vec![3, 1], 3, 16),
        (vec![30, 1], 30, 46),
    ];
    let mixed_after = vec![
        (vec![30, 1], 30, 76),
        (vec![29, 1], 29, 105),
        (vec![29, 1], 29, 134),
        (vec![29, 1], 29, 163),
        (vec![29, 1], 29, 192),
        (vec![29, 1], 29, 221),
    ];
    type DriftCase = (u64, u64, u64, Vec<PassSummary>, Vec<PassSummary>);
    let cases: [DriftCase; 4] = [
        (9500, 1000, 1, close_before.clone(), close_after.clone()),
        (9500, 1000, 10, close_before, close_after),
        (8000, 2500, 1, mixed_before.clone(), mixed_after.clone()),
        (8000, 2500, 10, mixed_before, mixed_after),
    ];
    for (fixed_ms, page_ms, drift_ms, before, after) in cases {
        let speaker = Arc::new(CountingSpeaker {
            peers: 20,
            fixed: Mutex::new(Duration::from_millis(fixed_ms)),
            page: Mutex::new(Duration::from_millis(page_ms)),
            ..Default::default()
        });
        let reconciler = speaker.reconciler();
        let mut initial = Vec::new();
        for _ in 0..before.len() {
            initial.push(pass(&speaker, &reconciler, &rules, Some(&roster)).await);
        }
        assert_eq!(initial, before, "{fixed_ms} ms baseline");
        *speaker.fixed.lock().unwrap() = Duration::from_millis(fixed_ms + drift_ms);
        let mut drifted = Vec::new();
        for _ in 0..after.len() {
            drifted.push(pass(&speaker, &reconciler, &rules, Some(&roster)).await);
        }
        assert_eq!(drifted, after, "{fixed_ms} ms + {drift_ms} ms drift");
        assert!(
            drifted.iter().all(|(_, refreshed, _)| *refreshed > 0),
            "{fixed_ms} ms + {drift_ms} ms drift stopped refreshing"
        );
    }
}
