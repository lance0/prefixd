use super::*;
use crate::bgp::{
    EXPORT_PAGE_ROWS, ExportDisposition, ExportRead, MAX_EXPORT_KEYS, PeerExport, SessionState,
};
use crate::domain::{ExportObservation, FlowSpecNlri};
use std::collections::HashSet;
use std::sync::{Mutex, atomic::AtomicBool};
use tokio::sync::Notify;

#[derive(Default)]
struct CountingSpeaker {
    reads: Mutex<Vec<usize>>,
    up: AtomicBool,
    pause_second: bool,
    started: Notify,
    proceed: Notify,
    /// Configured peers listed for every found key; 0 means one.
    peers: usize,
    /// Time per page of EXPORT_PAGE_ROWS rows, as rustbgpd pages a walk.
    page: Duration,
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

    /// Walk time: one page per EXPORT_PAGE_ROWS rows, every key found.
    async fn walk(&self, keys: usize) {
        let pages = (keys * self.peers.max(1)).div_ceil(EXPORT_PAGE_ROWS);
        tokio::time::sleep(self.page * pages as u32).await;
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
        page: Duration::from_millis(1500),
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
                    (uuid::Uuid::from_u128(1), "203.0.113.1/32".parse().unwrap()),
                    (uuid::Uuid::from_u128(2), "2001:db8::1/128".parse().unwrap()),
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
