use super::*;
use crate::bgp::{ExportDisposition, ExportRead, MAX_EXPORT_KEYS, PeerExport, SessionState};
use crate::domain::{ExportObservation, FlowSpecNlri};
use std::sync::{Mutex, atomic::AtomicBool};
use tokio::sync::Notify;

#[derive(Default)]
struct CountingSpeaker {
    reads: Mutex<Vec<usize>>,
    up: AtomicBool,
    pause_second: bool,
    started: Notify,
    proceed: Notify,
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
        Ok(Some(vec![PeerExport {
            peer_address: "192.0.2.10".into(),
            disposition: if self.up.load(SeqCst) {
                ExportDisposition::Committed
            } else {
                ExportDisposition::NotEstablished
            },
            reason: String::new(),
            explain_code: String::new(),
            detail: String::new(),
            advertised_path_id: 0,
        }]))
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

fn idle() -> Result<Vec<PeerStatus>> {
    Ok(vec![PeerStatus {
        name: "192.0.2.10".into(),
        address: "192.0.2.10".into(),
        state: SessionState::Idle,
        ..Default::default()
    }])
}

#[tokio::test]
async fn idle_pass_keeps_every_rule_with_two_reads_and_one_warning() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker::default());
    let reconciler = speaker.reconciler();
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(logs.clone())
            .finish(),
    );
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
    let text = logs.text();
    assert_eq!(
        (speaker.reads.lock().unwrap().len(), text.lines().count()),
        (2, 1)
    );
    assert_eq!(*speaker.reads.lock().unwrap(), [1000, 50]);
    assert!(
        text.contains("1050")
            && text.contains("no_established_peer")
            && text.contains("all_down=true"),
        "{text}"
    );
}

#[tokio::test]
async fn failed_or_unsupported_sessions_cannot_establish_all_down() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = Arc::new(CountingSpeaker::default());
    let reconciler = speaker.reconciler();
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(logs.clone())
            .finish(),
    );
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
    assert_eq!(*speaker.reads.lock().unwrap(), [2, 2]);
    let text = logs.text();
    assert_eq!(text.lines().count(), 2);
    assert!(!text.contains("all_down=true"), "{text}");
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
    reconciler
        .observe_exports(None, Some(rules()), None, Some(0))
        .await;
    let store = &reconciler.state.as_ref().unwrap().flowspec_export_evidence;
    let summary = store.summary(Some(0));
    assert_eq!((summary.unexported.len(), summary.errors), (1000, 50));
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
