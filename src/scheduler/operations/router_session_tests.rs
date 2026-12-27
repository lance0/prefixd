//! Router session down operations incidents (ADR 047) on controlled time.
//! Covers arming, hold timers, multi-router detail updates without extra
//! alerts, blind reads, disabled/removed retirement, restart/takeover on
//! PostgreSQL, fence enforcement, unchanged-pass zero writes, and both
//! rustbgpd and GoBGP `PeerObserver::session_status` results.
use super::incident_evaluator_tests::{alerting, notified_since, webhook};
use super::*;
use crate::alerting::AlertEventType;
use crate::bgp::{PeerAdminState, PeerStatus, SessionState};
use crate::config::{AuthMode, BgpMode, Inventory, OperationMode, Playbooks, Settings};
use crate::db::{MockRepository, RepositoryTrait};
use crate::domain::SpeakerTarget;
use std::sync::atomic::Ordering::SeqCst;

const SEC: Duration = Duration::from_secs(1);

fn peer(
    address: &str,
    state: SessionState,
    admin_state: PeerAdminState,
    description: Option<&str>,
) -> PeerStatus {
    PeerStatus {
        name: address.to_string(),
        address: address.to_string(),
        state,
        description: description.map(str::to_string),
        admin_state,
        session_age_seconds: None,
    }
}

fn established(address: &str) -> PeerStatus {
    peer(
        address,
        SessionState::Established,
        PeerAdminState::Enabled,
        None,
    )
}

fn down(address: &str, state: SessionState, description: Option<&str>) -> PeerStatus {
    peer(address, state, PeerAdminState::Enabled, description)
}

async fn bound_controller(
    repo: Arc<dyn RepositoryTrait>,
    pop: &str,
    mode: OperationMode,
    reconcile_seconds: u32,
) -> (Arc<AppState>, Uuid) {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
    settings.pop = pop.into();
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.mode = mode;
    settings.http.auth.mode = AuthMode::None;
    settings.timers.reconciliation_interval_seconds = reconcile_seconds;
    settings.alerting = alerting(vec![webhook("http://127.0.0.1:9/ops".into(), true)]);
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    let binding = repo
        .register_speaker_target(pop, &target, false)
        .await
        .unwrap();
    let target_id = binding.target_id();
    let state = AppState::new(
        settings,
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        repo,
        Arc::new(crate::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap();
    (state, target_id)
}

struct SessionRig {
    state: Arc<AppState>,
    turn: Turn,
    evaluator: IncidentEvaluator,
    stop: watch::Receiver<bool>,
    _stop: watch::Sender<bool>,
}

impl SessionRig {
    fn new(state: Arc<AppState>) -> Self {
        let (sender, stop) = watch::channel(false);
        Self {
            turn: state.fence.begin_turn().unwrap(),
            state,
            evaluator: IncidentEvaluator::default(),
            stop,
            _stop: sender,
        }
    }

    fn publish_healthy_non_peer(&self) {
        reconciliation(&self.state, &self.turn, true);
        publish(&self.state, &self.turn, |snapshot, now| {
            snapshot.sample_success = Some(true);
            snapshot.backlog = Some(BacklogSample {
                timestamp: now,
                pending: 0,
                oldest_seconds: Some(0.0),
            });
        });
    }

    fn observe_peers(&self, result: Option<crate::error::Result<Vec<PeerStatus>>>) {
        self.publish_healthy_non_peer();
        speaker(&self.state, &self.turn, result.as_ref());
    }

    async fn step(&mut self) -> crate::error::Result<bool> {
        self.evaluator
            .step(&self.state, &self.turn, &self.stop)
            .await
    }

    async fn sample_and_step(
        &mut self,
        result: Option<crate::error::Result<Vec<PeerStatus>>>,
    ) -> crate::error::Result<bool> {
        self.observe_peers(result);
        self.step().await
    }

    async fn next_alert(&self, index: usize) -> crate::alerting::Alert {
        let service = Arc::clone(&*self.state.alerting.read().await);
        notified_since(&service, index, 1)
            .await
            .into_iter()
            .next()
            .unwrap()
    }
}

async fn open_controller(repo: &dyn RepositoryTrait, pop: &str) -> Option<OperationsIncident> {
    repo.open_operations_incidents(pop)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.kind == OperationsIncidentKind::Controller)
}

async fn persisted_peers(
    repo: &dyn RepositoryTrait,
    pop: &str,
    target_id: Uuid,
) -> Vec<crate::domain::RouterSessionPeer> {
    repo.operations_state(pop, Some(target_id))
        .await
        .unwrap()
        .1
        .unwrap()
}

async fn pass(duration: Duration) {
    tokio::time::advance(duration).await;
}

/// Advance the monotonic clock in a test that runs in real time for PostgreSQL I/O.
#[cfg(feature = "test-utils")]
async fn pass_live(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

/// Rule 1: an armed peer down across fresh samples spanning the hold opens
/// `router_session_down` even with zero active rules; a never-up peer never
/// pages; five-second evaluator ticks over one snapshot never advance the hold;
/// a brief flap resets onset; pausing automation is not a mute.
#[tokio::test(start_paused = true)]
async fn armed_peer_opens_after_hold_while_never_up_and_single_snapshot_do_not() {
    let repo = Arc::new(MockRepository::new());
    let (state, target_id) =
        bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;

    // Pause automation: pausing is not a mute for router session alerts.
    repo.set_automation("east", true, "ops", Some("maintenance"), None, None)
        .await
        .unwrap();

    let mut rig = SessionRig::new(state.clone());
    // Sample 1 at t=0: 192.0.2.1 is Established (armed), 192.0.2.2 is Active (never up).
    assert!(
        rig.sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            down("192.0.2.2", SessionState::Active, Some("example-unused")),
        ])))
        .await
        .unwrap()
    );
    let persisted = persisted_peers(&*repo, "east", target_id).await;
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].peer_address, "192.0.2.1");
    assert!(!persisted[0].confirmed_down);

    // Sample 2 at t=30s: armed peer goes down; never-up peer still down.
    pass(30 * SEC).await;
    let res = rig
        .sample_and_step(Some(Ok(vec![
            down("192.0.2.1", SessionState::Active, Some("edge-1")),
            down("192.0.2.2", SessionState::Active, Some("example-unused")),
        ])))
        .await;
    assert!(res.is_ok());
    assert!(
        rig.evaluator.holding(),
        "an armed peer inside its down hold must keep health unconfirmed"
    );
    rig.evaluator.publish_step(&state, &rig.turn, &res);
    assert!(
        state
            .observations
            .current(Some(rig.turn.epoch()))
            .incidents_evaluated_at
            .is_none()
    );
    assert!(open_controller(&*repo, "east").await.is_none());

    // Negative control: 5-second evaluator ticks over the same snapshot for 70 s
    // must NOT confirm the outage (holds advance only on fresh sample times).
    for _ in 0..14 {
        pass(5 * SEC).await;
        rig.publish_healthy_non_peer();
        rig.step().await.unwrap();
    }
    assert!(
        open_controller(&*repo, "east").await.is_none(),
        "evaluator ticks over one snapshot must not confirm an outage"
    );

    // Negative control: brief flap resets onset. Fresh up at t=105s, then down at t=110s.
    pass(5 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        down("192.0.2.2", SessionState::Active, Some("example-unused")),
    ])))
    .await
    .unwrap();
    pass(5 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-1")),
        down("192.0.2.2", SessionState::Active, Some("example-unused")),
    ])))
    .await
    .unwrap();
    // 59 s later: still inside 60 s hold.
    pass(59 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-1")),
        down("192.0.2.2", SessionState::Active, Some("example-unused")),
    ])))
    .await
    .unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());

    // 1 s later (60 s total span across fresh samples): confirms and opens!
    pass(SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-1")),
        down("192.0.2.2", SessionState::Active, Some("example-unused")),
    ])))
    .await
    .unwrap();

    let incident = open_controller(&*repo, "east").await.unwrap();
    assert_eq!(incident.causes, vec![CAUSE_ROUTER_SESSION_DOWN]);
    assert_eq!(
        incident.detail.as_deref(),
        Some("Router sessions at east: 1 down (192.0.2.1 (edge-1))")
    );
    // Never-up peer 192.0.2.2 is excluded from both persisted peers and alert.
    assert!(!incident.detail.as_deref().unwrap().contains("192.0.2.2"));
    let alert = rig.next_alert(0).await;
    assert_eq!(alert.event_type, AlertEventType::OperationsDegraded);
    assert_eq!(alert.causes, vec![CAUSE_ROUTER_SESSION_DOWN]);
    assert_eq!(alert.causes_text, vec!["router session down"]);
    assert!(
        alert
            .message
            .contains("Router sessions at east: 1 down (192.0.2.1 (edge-1))"),
        "{}",
        alert.message
    );
}

/// Rule 1 negative control: dry-run mode never writes peers or opens incidents.
#[tokio::test(start_paused = true)]
async fn dry_run_mode_writes_no_router_peers_and_opens_no_incident() {
    let repo = Arc::new(MockRepository::new());
    let (state, target_id) =
        bound_controller(repo.clone(), "east", OperationMode::DryRun, 30).await;
    let mut rig = SessionRig::new(state);
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down("192.0.2.1", SessionState::Idle, None)])))
        .await
        .unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down("192.0.2.1", SessionState::Idle, None)])))
        .await
        .unwrap();
    assert_eq!(repo.operations_write_count.load(SeqCst), 0);
    assert!(persisted_peers(&*repo, "east", target_id).await.is_empty());
    assert!(open_controller(&*repo, "east").await.is_none());
}

/// Rule 2 & Rule 7: multiple routers share one incident and one alert when it
/// opens; more routers going down update `detail` without sending a new alert;
/// unchanged passes perform zero database writes; clearing `router_session_down`
/// while another controller cause remains sends `operations.degraded` instead of
/// `operations.recovered`.
#[tokio::test(start_paused = true)]
async fn several_routers_update_detail_without_extra_alert_and_unchanged_pass_writes_nothing() {
    let repo = Arc::new(MockRepository::new());
    let (state, _) = bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut ws = state.ws_broadcast.subscribe();
    let mut rig = SessionRig::new(state.clone());

    // Arm two peers.
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.2"),
        established("192.0.2.1"),
    ])))
    .await
    .unwrap();

    // Unchanged healthy pass: ZERO database writes!
    let writes_after_arm = repo.operations_write_count.load(SeqCst);
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.2"),
        established("192.0.2.1"),
    ])))
    .await
    .unwrap();
    assert_eq!(
        repo.operations_write_count.load(SeqCst),
        writes_after_arm,
        "unchanged healthy pass must not write to the database"
    );

    // Peer 1 goes down for 60 s -> opens incident with 1 alert.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-a")),
        established("192.0.2.2"),
    ])))
    .await
    .unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-a")),
        established("192.0.2.2"),
    ])))
    .await
    .unwrap();
    let opened = open_controller(&*repo, "east").await.unwrap();
    let first_alert = rig.next_alert(0).await;
    assert_eq!(first_alert.event_type, AlertEventType::OperationsDegraded);
    assert_eq!(rig.evaluator.queued, 1);

    // Unchanged down pass: ZERO database writes!
    let writes_after_open = repo.operations_write_count.load(SeqCst);
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-a")),
        established("192.0.2.2"),
    ])))
    .await
    .unwrap();
    assert_eq!(
        repo.operations_write_count.load(SeqCst),
        writes_after_open,
        "unchanged down pass must not write to the database"
    );

    // Drain first WS frame.
    let _ = ws.try_recv().unwrap();

    // Negative control for write-on-change: Peer 2 goes down for 60 s ->
    // writes peer + updated detail, broadcasts WS, sends NO second alert!
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-a")),
        down("192.0.2.2", SessionState::Connect, None),
    ])))
    .await
    .unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, Some("edge-a")),
        down("192.0.2.2", SessionState::Connect, None),
    ])))
    .await
    .unwrap();

    let updated = open_controller(&*repo, "east").await.unwrap();
    assert_eq!(updated.incident_id, opened.incident_id);
    assert_eq!(
        updated.detail.as_deref(),
        Some("Router sessions at east: 2 down (192.0.2.1 (edge-a), 192.0.2.2)")
    );
    assert!(
        repo.operations_write_count.load(SeqCst) > writes_after_open,
        "a membership change must write"
    );
    assert_eq!(
        rig.evaluator.queued, 1,
        "a second down router must update detail without sending a new alert"
    );
    let ws_frame = ws.try_recv().unwrap();
    assert!(matches!(
        ws_frame,
        crate::ws::WsMessage::OperationsIncident { ref incident }
            if incident.detail.as_deref()
                == Some("Router sessions at east: 2 down (192.0.2.1 (edge-a), 192.0.2.2)")
    ));

    // Co-existing controller cause (`withdrawal_pending`): when router_session_down
    // clears while withdrawal_pending remains, send `operations.degraded` (not recovered).
    pass(30 * SEC).await;
    rig.observe_peers(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
    ])));
    publish(&state, &rig.turn, |snapshot, now| {
        snapshot.backlog = Some(BacklogSample {
            timestamp: now,
            pending: 1,
            oldest_seconds: Some(150.0),
        });
    });
    rig.step().await.unwrap();
    pass(30 * SEC).await;
    rig.observe_peers(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
    ])));
    publish(&state, &rig.turn, |snapshot, now| {
        snapshot.backlog = Some(BacklogSample {
            timestamp: now,
            pending: 1,
            oldest_seconds: Some(180.0),
        });
    });
    rig.step().await.unwrap();
    // withdrawal_pending joined -> alert #2 (degraded with both causes).
    let joined_alert = rig.next_alert(1).await;
    assert_eq!(joined_alert.event_type, AlertEventType::OperationsDegraded);
    assert_eq!(
        joined_alert.causes,
        vec![CAUSE_ROUTER_SESSION_DOWN, CAUSE_WITHDRAWAL_PENDING]
    );

    // 30 s later (60 s total recovery for both peers): router_session_down clears,
    // withdrawal_pending remains -> alert #3 is `operations.degraded` with clearance summary.
    pass(30 * SEC).await;
    rig.observe_peers(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
    ])));
    publish(&state, &rig.turn, |snapshot, now| {
        snapshot.backlog = Some(BacklogSample {
            timestamp: now,
            pending: 1,
            oldest_seconds: Some(210.0),
        });
    });
    rig.step().await.unwrap();
    let cleared_cause_alert = rig.next_alert(2).await;
    assert_eq!(
        cleared_cause_alert.event_type,
        AlertEventType::OperationsDegraded
    );
    assert_eq!(cleared_cause_alert.causes, vec![CAUSE_WITHDRAWAL_PENDING]);
    assert!(
        cleared_cause_alert
            .message
            .contains("Router sessions at east: 2 established again."),
        "{}",
        cleared_cause_alert.message
    );
    let still_open = open_controller(&*repo, "east").await.unwrap();
    assert_eq!(still_open.incident_id, opened.incident_id);
    assert_eq!(still_open.causes, vec![CAUSE_WITHDRAWAL_PENDING]);
    assert!(still_open.detail.is_none());
}

/// Rule 3: failed, stale, unsupported reads and `AdminStateUnknown` neither
/// open nor clear an incident and reset unconfirmed holds while retaining
/// armed membership and any open incident.
#[tokio::test(start_paused = true)]
async fn failed_stale_unsupported_and_unknown_admin_neither_open_nor_clear() {
    let repo = Arc::new(MockRepository::new());
    let (state, target_id) =
        bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut rig = SessionRig::new(state);

    // Arm peer 192.0.2.1.
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();

    // AdminStateUnknown must not arm a never-up peer or start down onset on an armed peer.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        peer(
            "192.0.2.1",
            SessionState::Idle,
            PeerAdminState::AdminStateUnknown,
            None,
        ),
        peer(
            "192.0.2.9",
            SessionState::Established,
            PeerAdminState::AdminStateUnknown,
            None,
        ),
    ])))
    .await
    .unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        peer(
            "192.0.2.1",
            SessionState::Idle,
            PeerAdminState::AdminStateUnknown,
            None,
        ),
        peer(
            "192.0.2.9",
            SessionState::Established,
            PeerAdminState::AdminStateUnknown,
            None,
        ),
    ])))
    .await
    .unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());
    assert_eq!(
        persisted_peers(&*repo, "east", target_id).await.len(),
        1,
        "AdminStateUnknown must not arm a peer"
    );

    // Failed read resets unconfirmed down onset.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down(
        "192.0.2.1",
        SessionState::Active,
        None,
    )])))
    .await
    .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Err(PrefixdError::Internal("speaker timeout".into()))))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down(
        "192.0.2.1",
        SessionState::Active,
        None,
    )])))
    .await
    .unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_none(),
        "failed read must reset down onset"
    );

    // Negative control: 60 s unbroken from the new onset opens the incident.
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down(
        "192.0.2.1",
        SessionState::Active,
        None,
    )])))
    .await
    .unwrap();
    let opened = open_controller(&*repo, "east").await.unwrap();
    assert_eq!(opened.causes, vec![CAUSE_ROUTER_SESSION_DOWN]);

    // Recovery interrupted by Failed read -> stays open.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Err(PrefixdError::Internal("read failed".into()))))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_some(),
        "failed read must reset recovery hold"
    );

    // Unsupported read keeps open incident open and resets recovery hold.
    pass(30 * SEC).await;
    rig.sample_and_step(None).await.unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_some(),
        "unsupported read must keep open incident open"
    );

    // Stale gap (> freshness = 120 s) resets recovery hold even between two Up reads.
    pass(125 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_some(),
        "stale gap must not bridge recovery hold"
    );

    // AdminStateUnknown resets recovery hold and keeps incident open.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![peer(
        "192.0.2.1",
        SessionState::Established,
        PeerAdminState::AdminStateUnknown,
        None,
    )])))
    .await
    .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    assert!(open_controller(&*repo, "east").await.is_some());

    // Negative control: unbroken 60 s of fresh Established samples clears it.
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());
}

/// A fresh sample during a failed database read restarts every hold it
/// contradicts, in both the outage and recovery directions.
#[tokio::test(start_paused = true)]
async fn failed_database_read_fresh_samples_restart_contradicted_holds() {
    let repo = Arc::new(MockRepository::new());
    let (state, _target_id) =
        bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut rig = SessionRig::new(state);
    let up_peers = || vec![established("192.0.2.1")];
    let down_peers = || vec![down("192.0.2.1", SessionState::Active, Some("edge-1"))];

    // Outage direction: down at t=30, Established during a failed read at t=60.
    rig.sample_and_step(Some(Ok(up_peers()))).await.unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(down_peers()))).await.unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());
    pass(30 * SEC).await;
    repo.fail_operations_reads.store(true, SeqCst);
    assert!(rig.sample_and_step(Some(Ok(up_peers()))).await.is_err());
    repo.fail_operations_reads.store(false, SeqCst);
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(down_peers()))).await.unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_none(),
        "fresh Established during a failed read must restart the down hold"
    );
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(down_peers()))).await.unwrap();
    assert_eq!(
        open_controller(&*repo, "east").await.unwrap().causes,
        vec![CAUSE_ROUTER_SESSION_DOWN]
    );

    // Recovery direction: Established at t=180, down during a failed read at t=210.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(up_peers()))).await.unwrap();
    assert!(open_controller(&*repo, "east").await.is_some());
    pass(30 * SEC).await;
    repo.fail_operations_reads.store(true, SeqCst);
    assert!(rig.sample_and_step(Some(Ok(down_peers()))).await.is_err());
    repo.fail_operations_reads.store(false, SeqCst);
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(up_peers()))).await.unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_some(),
        "fresh down during a failed read must restart the recovery hold"
    );
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(up_peers()))).await.unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());
}

/// Rule 4: disabled or removed neighbors retire after the hold, forget their
/// armed state (so re-adding while down does not alert), and resolution text
/// says disabled/removed and never "connected again" or "established again"
/// for retired peers.
#[tokio::test(start_paused = true)]
async fn disabled_and_removed_neighbors_retire_forget_armed_state_and_wording_is_accurate() {
    let repo = Arc::new(MockRepository::new());
    let (state, target_id) =
        bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut rig = SessionRig::new(state);

    // Arm 4 peers, then bring all 4 down for 60 s.
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
        established("192.0.2.3"),
        established("192.0.2.4"),
    ])))
    .await
    .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Idle, None),
        down("192.0.2.2", SessionState::Connect, None),
        down("192.0.2.3", SessionState::Active, None),
        down("192.0.2.4", SessionState::Active, None),
    ])))
    .await
    .unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Idle, None),
        down("192.0.2.2", SessionState::Connect, None),
        down("192.0.2.3", SessionState::Active, None),
        down("192.0.2.4", SessionState::Active, None),
    ])))
    .await
    .unwrap();
    let _open = rig.next_alert(0).await;

    // 192.0.2.1 & 192.0.2.2 establish again; 192.0.2.3 is disabled; 192.0.2.4 is removed.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
        peer(
            "192.0.2.3",
            SessionState::Idle,
            PeerAdminState::OperatorDisabled,
            None,
        ),
    ])))
    .await
    .unwrap();
    // 59 s -> still open.
    pass(59 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
        peer(
            "192.0.2.3",
            SessionState::Idle,
            PeerAdminState::OperatorDisabled,
            None,
        ),
    ])))
    .await
    .unwrap();
    assert!(open_controller(&*repo, "east").await.is_some());

    // 60 s -> resolves with exact mixed summary!
    pass(SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
        peer(
            "192.0.2.3",
            SessionState::Idle,
            PeerAdminState::OperatorDisabled,
            None,
        ),
    ])))
    .await
    .unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());
    let recovered = rig.next_alert(1).await;
    assert_eq!(recovered.event_type, AlertEventType::OperationsRecovered);
    assert!(
        recovered
            .message
            .contains("Router sessions at east: 2 established again; 1 disabled, 1 removed."),
        "{}",
        recovered.message
    );

    // Retired peers 192.0.2.3 and 192.0.2.4 forgot armed state: re-enabling/re-adding
    // them in Active state must NOT open an incident!
    let remaining_peers: Vec<_> = persisted_peers(&*repo, "east", target_id)
        .await
        .into_iter()
        .map(|row| row.peer_address)
        .collect();
    assert_eq!(remaining_peers, vec!["192.0.2.1", "192.0.2.2"]);
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
        down("192.0.2.3", SessionState::Active, None),
        down("192.0.2.4", SessionState::Active, None),
    ])))
    .await
    .unwrap();
    pass(90 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
        down("192.0.2.3", SessionState::Active, None),
        down("192.0.2.4", SessionState::Active, None),
    ])))
    .await
    .unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_none(),
        "re-added peer must establish again before alerting"
    );

    // Pure-removed test via empty complete inventory `vec![]`: text must say
    // "removed" and NEVER "established again" or "connected again" or "healthy".
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, None),
        established("192.0.2.2"),
    ])))
    .await
    .unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![
        down("192.0.2.1", SessionState::Active, None),
        established("192.0.2.2"),
    ])))
    .await
    .unwrap();
    let _open2 = rig.next_alert(2).await;
    // Empty inventory retires both armed peers after hold.
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(Vec::new()))).await.unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(Vec::new()))).await.unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());
    let retired_alert = rig.next_alert(3).await;
    assert_eq!(
        retired_alert.event_type,
        AlertEventType::OperationsRecovered
    );
    assert!(
        retired_alert
            .message
            .contains("Router sessions at east: 1 removed."),
        "{}",
        retired_alert.message
    );
    let lower = retired_alert.message.to_lowercase();
    assert!(
        !lower.contains("established again"),
        "{}",
        retired_alert.message
    );
    assert!(
        !lower.contains("connected again"),
        "{}",
        retired_alert.message
    );
    assert!(!lower.contains("healthy"), "{}", retired_alert.message);
    assert!(persisted_peers(&*repo, "east", target_id).await.is_empty());
}

/// Rule 6: rustbgpd (max-prefix latch, crash latch, interface-only peer,
/// operator/config disable) and GoBGP (`pfx_ct`, admin disable) tested through
/// the same `PeerObserver::session_status` -> `operations::speaker` path.
#[tokio::test(start_paused = true)]
async fn rustbgpd_and_gobgp_latches_and_disables_behave_consistently() {
    let repo = Arc::new(MockRepository::new());
    let (state, target_id) =
        bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut rig = SessionRig::new(state);

    // Arm rustbgpd peers (including an interface-only peer) and GoBGP peers.
    rig.sample_and_step(Some(Ok(vec![
        established("192.0.2.1"),
        established("192.0.2.2"),
        established("192.0.2.3"),
        PeerStatus {
            name: "interface:swp1".into(),
            address: "fe80::1%swp1".into(),
            state: SessionState::Established,
            description: Some("leaf-1".into()),
            admin_state: PeerAdminState::Enabled,
            session_age_seconds: Some(120.0),
        },
        established("192.0.2.4"),
        established("192.0.2.5"),
    ])))
    .await
    .unwrap();

    // Trigger backend-specific latches (all count as down) plus admin disables (retire, not down).
    let sample = || {
        Some(Ok(vec![
            // rustbgpd max-prefix latch (even if FSM were Established)
            peer(
                "192.0.2.1",
                SessionState::Established,
                PeerAdminState::MaxPrefixLatched,
                Some("r-maxpfx"),
            ),
            // rustbgpd session crash latch
            peer(
                "192.0.2.2",
                SessionState::Idle,
                PeerAdminState::SessionCrashLatched,
                None,
            ),
            // GoBGP pfx_ct
            peer(
                "192.0.2.3",
                SessionState::Idle,
                PeerAdminState::PrefixCountLimit,
                Some("gobgp-pfx"),
            ),
            // rustbgpd interface-only link down (address changes to interface:swp1, name stays stable)
            PeerStatus {
                name: "interface:swp1".into(),
                address: "interface:swp1".into(),
                state: SessionState::Idle,
                description: Some("leaf-1".into()),
                admin_state: PeerAdminState::Enabled,
                session_age_seconds: Some(0.0),
            },
            // rustbgpd config admin down (negative control: must retire, NOT count as down)
            peer(
                "192.0.2.4",
                SessionState::Idle,
                PeerAdminState::ConfigAdminDown,
                None,
            ),
            // GoBGP admin disabled (negative control: must retire, NOT count as down)
            peer(
                "192.0.2.5",
                SessionState::Idle,
                PeerAdminState::AdminDisabled,
                None,
            ),
        ]))
    };

    pass(30 * SEC).await;
    rig.sample_and_step(sample()).await.unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(sample()).await.unwrap();

    let incident = open_controller(&*repo, "east").await.unwrap();
    assert_eq!(incident.causes, vec![CAUSE_ROUTER_SESSION_DOWN]);
    let detail = incident.detail.as_deref().unwrap();
    assert_eq!(
        detail,
        "Router sessions at east: 4 down (192.0.2.1 (r-maxpfx): max_prefix_latched, \
         192.0.2.2: session_crash_latched, 192.0.2.3 (gobgp-pfx): pfx_ct, \
         interface:swp1 (leaf-1))"
    );
    assert!(!detail.contains("192.0.2.4"));
    assert!(!detail.contains("192.0.2.5"));
    let persisted: Vec<_> = persisted_peers(&*repo, "east", target_id)
        .await
        .into_iter()
        .map(|row| row.peer_address)
        .collect();
    assert_eq!(
        persisted,
        vec!["192.0.2.1", "192.0.2.2", "192.0.2.3", "interface:swp1"]
    );
}

/// Rule 5 (lost ack): after an uncertain write (COMMIT landed, ack lost), the
/// evaluator rereads both incident and peers before notifying and sends no
/// duplicate alert.
#[tokio::test(start_paused = true)]
async fn lost_commit_ack_rereads_both_incident_and_peers_without_duplicate_alert() {
    let repo = Arc::new(MockRepository::new());
    let (state, _) = bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut rig = SessionRig::new(state);

    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down(
        "192.0.2.1",
        SessionState::Active,
        None,
    )])))
    .await
    .unwrap();
    pass(60 * SEC).await;
    repo.lose_operations_upsert_ack.store(true, SeqCst);
    assert!(
        rig.sample_and_step(Some(Ok(vec![down(
            "192.0.2.1",
            SessionState::Active,
            None,
        )])))
        .await
        .is_err()
    );
    // Commit landed in storage, no alert sent on uncertain error.
    assert!(open_controller(&*repo, "east").await.is_some());
    assert_eq!(rig.evaluator.queued, 0);

    // Next step rereads both incident and peers -> zero writes, no duplicate alert.
    let writes = repo.operations_write_count.load(SeqCst);
    pass(5 * SEC).await;
    rig.step().await.unwrap();
    assert_eq!(repo.operations_write_count.load(SeqCst), writes);
    assert_eq!(rig.evaluator.queued, 0);
}

/// Confirmed down peer moving through ordinary BGP FSM states (`active`,
/// `connect`, `idle`, `opensent`) over fresh reads must perform zero database
/// writes, send zero WebSocket frames, and keep `updated_at` unchanged.
/// Transitioning into a latch updates `detail` once (and no second alert).
#[tokio::test(start_paused = true)]
async fn confirmed_peer_bgp_state_churn_causes_no_writes_or_frames_while_latch_updates_once() {
    let repo = Arc::new(MockRepository::new());
    let (state, target_id) =
        bound_controller(repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut ws = state.ws_broadcast.subscribe();
    let mut rig = SessionRig::new(state);

    // Arm 192.0.2.1 and confirm it down in Active state.
    rig.sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down(
        "192.0.2.1",
        SessionState::Active,
        Some("edge-1"),
    )])))
    .await
    .unwrap();
    pass(60 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![down(
        "192.0.2.1",
        SessionState::Active,
        Some("edge-1"),
    )])))
    .await
    .unwrap();

    let opened = open_controller(&*repo, "east").await.unwrap();
    assert_eq!(
        opened.detail.as_deref(),
        Some("Router sessions at east: 1 down (192.0.2.1 (edge-1))")
    );
    let persisted = persisted_peers(&*repo, "east", target_id).await;
    assert_eq!(persisted.len(), 1);
    assert!(persisted[0].confirmed_down);
    assert_eq!(persisted[0].down_state, None);
    let _open_frame = ws.try_recv().unwrap();
    assert_eq!(rig.evaluator.queued, 1);

    let writes_after_open = repo.operations_write_count.load(SeqCst);
    let updated_at_after_open = opened.updated_at;

    // Cycle through active, connect, idle, opensent over several fresh reads:
    // zero writes, zero WebSocket frames, same updated_at.
    for fsm_state in [
        SessionState::Active,
        SessionState::Connect,
        SessionState::Idle,
        SessionState::OpenSent,
        SessionState::Connect,
        SessionState::Idle,
    ] {
        pass(30 * SEC).await;
        rig.sample_and_step(Some(Ok(vec![down("192.0.2.1", fsm_state, Some("edge-1"))])))
            .await
            .unwrap();
        assert_eq!(
            repo.operations_write_count.load(SeqCst),
            writes_after_open,
            "BGP state {fsm_state:?} must not trigger a database write"
        );
        assert!(
            matches!(
                ws.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "BGP state {fsm_state:?} must not emit a WebSocket frame"
        );
        let current = open_controller(&*repo, "east").await.unwrap();
        assert_eq!(
            current.updated_at, updated_at_after_open,
            "BGP state {fsm_state:?} must not change updated_at"
        );
        assert_eq!(rig.evaluator.queued, 1);
    }

    // A change to a latch updates detail once (one write, one WS frame, no extra alert).
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![peer(
        "192.0.2.1",
        SessionState::Idle,
        PeerAdminState::MaxPrefixLatched,
        Some("edge-1"),
    )])))
    .await
    .unwrap();
    assert_eq!(
        repo.operations_write_count.load(SeqCst),
        writes_after_open + 1,
        "transition to latch must write once"
    );
    let latched = open_controller(&*repo, "east").await.unwrap();
    assert_eq!(
        latched.detail.as_deref(),
        Some("Router sessions at east: 1 down (192.0.2.1 (edge-1): max_prefix_latched)")
    );
    let persisted_latched = persisted_peers(&*repo, "east", target_id).await;
    assert_eq!(
        persisted_latched[0].down_state.as_deref(),
        Some("max_prefix_latched")
    );
    assert_eq!(rig.evaluator.queued, 1);
    let latch_frame = ws.try_recv().unwrap();
    assert!(matches!(
        latch_frame,
        crate::ws::WsMessage::OperationsIncident { ref incident }
            if incident.detail.as_deref()
                == Some("Router sessions at east: 1 down (192.0.2.1 (edge-1): max_prefix_latched)")
    ));

    // Staying in the same latch across fresh reads writes nothing and emits no frame.
    let writes_after_latch = repo.operations_write_count.load(SeqCst);
    let updated_at_after_latch = latched.updated_at;
    pass(30 * SEC).await;
    rig.sample_and_step(Some(Ok(vec![peer(
        "192.0.2.1",
        SessionState::Active,
        PeerAdminState::MaxPrefixLatched,
        Some("edge-1"),
    )])))
    .await
    .unwrap();
    assert_eq!(repo.operations_write_count.load(SeqCst), writes_after_latch);
    assert!(matches!(
        ws.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert_eq!(
        open_controller(&*repo, "east").await.unwrap().updated_at,
        updated_at_after_latch
    );
}

/// Rule 5 & Rule 7 on real PostgreSQL: controller restart / takeover preserves
/// armed peers and open incident, restarts holds from new samples, rejects
/// standby and stale fence writes, and unchanged passes perform zero writes.
#[cfg(feature = "test-utils")]
#[tokio::test]
async fn postgres_restart_takeover_fence_and_unchanged_pass_zero_writes() {
    let (_container, pool) = crate::db::turn_tests::postgres().await;
    let pg_repo = Arc::new(crate::db::Repository::new(pool.clone()));

    let (state_a, target_id) =
        bound_controller(pg_repo.clone(), "east", OperationMode::Enforced, 30).await;

    // Negative control: a standby controller cannot begin a turn, write, or alert.
    let (standby_state, _) =
        bound_controller(pg_repo.clone(), "east", OperationMode::Enforced, 30).await;
    standby_state.fence.set(false);
    assert!(matches!(
        standby_state.fence.begin_turn(),
        Err(PrefixdError::Standby)
    ));

    let mut rig_a = SessionRig::new(state_a.clone());

    // Controller A arms 192.0.2.1 and 192.0.2.2, then 192.0.2.1 confirms down.
    rig_a
        .sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            established("192.0.2.2"),
        ])))
        .await
        .unwrap();
    pass_live(30 * SEC).await;
    rig_a
        .sample_and_step(Some(Ok(vec![
            down("192.0.2.1", SessionState::Active, Some("r1")),
            established("192.0.2.2"),
        ])))
        .await
        .unwrap();
    pass_live(60 * SEC).await;
    rig_a
        .sample_and_step(Some(Ok(vec![
            down("192.0.2.1", SessionState::Active, Some("r1")),
            established("192.0.2.2"),
        ])))
        .await
        .unwrap();
    let opened = open_controller(&*pg_repo, "east").await.unwrap();
    assert_eq!(opened.causes, vec![CAUSE_ROUTER_SESSION_DOWN]);
    let _first = rig_a.next_alert(0).await;

    // Verify unchanged pass AND BGP FSM state churn (active -> connect -> idle
    // -> opensent) write NOTHING to PostgreSQL (updated_at unchanged on both
    // operations_incidents and router_session_peers, zero WebSocket frames).
    let mut ws_a = state_a.ws_broadcast.subscribe();
    let before_timestamps: (jiff_sqlx::Timestamp, Vec<jiff_sqlx::Timestamp>) = (
        sqlx::query_scalar("SELECT updated_at FROM operations_incidents WHERE incident_id = $1")
            .bind(opened.incident_id)
            .fetch_one(&pool)
            .await
            .unwrap(),
        sqlx::query_scalar(
            "SELECT updated_at FROM router_session_peers WHERE pop = 'east' ORDER BY peer_address",
        )
        .fetch_all(&pool)
        .await
        .unwrap(),
    );
    for fsm_state in [
        SessionState::Active,
        SessionState::Connect,
        SessionState::Idle,
        SessionState::OpenSent,
    ] {
        pass_live(30 * SEC).await;
        rig_a
            .sample_and_step(Some(Ok(vec![
                down("192.0.2.1", fsm_state, Some("r1")),
                established("192.0.2.2"),
            ])))
            .await
            .unwrap();
        assert!(
            matches!(
                ws_a.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "BGP state {fsm_state:?} must not emit a WebSocket frame"
        );
    }
    let after_timestamps: (jiff_sqlx::Timestamp, Vec<jiff_sqlx::Timestamp>) = (
        sqlx::query_scalar("SELECT updated_at FROM operations_incidents WHERE incident_id = $1")
            .bind(opened.incident_id)
            .fetch_one(&pool)
            .await
            .unwrap(),
        sqlx::query_scalar(
            "SELECT updated_at FROM router_session_peers WHERE pop = 'east' ORDER BY peer_address",
        )
        .fetch_all(&pool)
        .await
        .unwrap(),
    );
    assert_eq!(
        after_timestamps, before_timestamps,
        "BGP state churn must not write to PostgreSQL"
    );

    // Start recovery on Controller A (30 s up), then Controller A loses its fence.
    pass_live(30 * SEC).await;
    rig_a
        .sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            established("192.0.2.2"),
        ])))
        .await
        .unwrap();
    state_a.fence.set(false);
    // Stale controller cannot commit anymore.
    let stale_commit = ControllerOperationsCommit {
        peer_changes: Some(&crate::domain::RouterSessionPeerChanges {
            target_id,
            upserts: vec![RouterSessionPeer {
                peer_address: "192.0.2.99".into(),
                confirmed_down: false,
                down_state: None,
                description: None,
            }],
            deletes: Vec::new(),
        }),
        incident: ControllerIncidentWrite::None,
    };
    assert!(matches!(
        pg_repo
            .commit_controller_operations("east", &stale_commit, Some(rig_a.turn.held()), None)
            .await,
        Err(PrefixdError::FenceLost)
    ));

    // Controller B takes over with a fresh evaluator: adopts open incident AND both
    // armed peers from PostgreSQL without alerting; starts holds fresh!
    let (state_b, _) = bound_controller(pg_repo.clone(), "east", OperationMode::Enforced, 30).await;
    let mut rig_b = SessionRig::new(state_b);

    // Sample 1 after takeover: 192.0.2.1 is Up (starts fresh 60 s recovery),
    // 192.0.2.2 (armed before restart!) is Down (starts fresh 60 s down hold).
    rig_b
        .sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            down("192.0.2.2", SessionState::Connect, Some("r2")),
        ])))
        .await
        .unwrap();
    assert_eq!(
        rig_b.evaluator.queued, 0,
        "takeover adoption must not alert"
    );

    // 30 s later: even though Controller A already saw 30 s up, Controller B
    // must require a full 60 s after takeover!
    pass_live(30 * SEC).await;
    rig_b
        .sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            down("192.0.2.2", SessionState::Connect, Some("r2")),
        ])))
        .await
        .unwrap();
    assert!(
        open_controller(&*pg_repo, "east").await.is_some(),
        "takeover must restart recovery holds from new samples"
    );

    // 30 s later (60 s on Controller B): 192.0.2.1 clears AND 192.0.2.2 confirms down!
    // Same incident ID, detail updates to 192.0.2.2, zero new alerts!
    pass_live(30 * SEC).await;
    rig_b
        .sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            down("192.0.2.2", SessionState::Connect, Some("r2")),
        ])))
        .await
        .unwrap();
    let adopted = open_controller(&*pg_repo, "east").await.unwrap();
    assert_eq!(adopted.incident_id, opened.incident_id);
    assert_eq!(
        adopted.detail.as_deref(),
        Some("Router sessions at east: 1 down (192.0.2.2 (r2))")
    );
    assert_eq!(rig_b.evaluator.queued, 0);

    // Now 192.0.2.2 recovers for 60 s -> resolves the incident and sends recovery alert!
    pass_live(30 * SEC).await;
    rig_b
        .sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            established("192.0.2.2"),
        ])))
        .await
        .unwrap();
    pass_live(60 * SEC).await;
    rig_b
        .sample_and_step(Some(Ok(vec![
            established("192.0.2.1"),
            established("192.0.2.2"),
        ])))
        .await
        .unwrap();
    assert!(open_controller(&*pg_repo, "east").await.is_none());
    let recovered = rig_b.next_alert(0).await;
    assert_eq!(recovered.event_type, AlertEventType::OperationsRecovered);
    assert!(
        recovered
            .message
            .contains("Router sessions at east: 2 established again."),
        "{}",
        recovered.message
    );
}

/// Drained move to another speaker target with an open `router_session_down`
/// incident clears the cause on the new target without saying a session is
/// established again; moving back to the old target (whose row still says
/// `confirmed_down = true` while no incident is open) must not alert when the
/// router is Established and must correct the row, and when the router is down
/// must wait the full hold (including across a 60-second reread) and send
/// exactly one alert.
#[tokio::test(start_paused = true)]
async fn speaker_target_move_away_and_back_with_router_up_and_down() {
    // Helper to build a controller bound to a specific speaker target_id on the same repo.
    fn controller_for_target_id(
        repo: Arc<dyn RepositoryTrait>,
        pop: &str,
        target_id: Uuid,
        reconcile_seconds: u32,
    ) -> Arc<AppState> {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.pop = pop.into();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.mode = OperationMode::Enforced;
        settings.http.auth.mode = AuthMode::None;
        settings.timers.reconciliation_interval_seconds = reconcile_seconds;
        settings.alerting = alerting(vec![webhook("http://127.0.0.1:9/ops".into(), true)]);
        let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
        let binding = crate::domain::VerifiedSpeakerBinding::new(pop.into(), target_id, target);
        AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo,
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap()
        .with_speaker_binding(binding)
        .unwrap()
    }

    let target_a_id = Uuid::new_v4();
    let target_b_id = Uuid::new_v4();

    // --- Part 1: move A -> B while incident open -> clears on B without saying established again;
    // then move B -> A with router Established -> zero alerts, row corrected. ---
    let repo = Arc::new(MockRepository::new());
    let state_a = controller_for_target_id(repo.clone(), "east", target_a_id, 30);
    let mut rig_a = SessionRig::new(state_a);

    rig_a
        .sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig_a
        .sample_and_step(Some(Ok(vec![peer(
            "192.0.2.1",
            SessionState::Idle,
            PeerAdminState::MaxPrefixLatched,
            Some("edge-1"),
        )])))
        .await
        .unwrap();
    pass(60 * SEC).await;
    rig_a
        .sample_and_step(Some(Ok(vec![peer(
            "192.0.2.1",
            SessionState::Idle,
            PeerAdminState::MaxPrefixLatched,
            Some("edge-1"),
        )])))
        .await
        .unwrap();
    assert!(open_controller(&*repo, "east").await.is_some());
    let _opened_a = rig_a.next_alert(0).await;

    // Drained transfer A -> B: controller now starts bound to target B while target A's row remains.
    let state_b = controller_for_target_id(repo.clone(), "east", target_b_id, 30);
    let mut rig_b = SessionRig::new(state_b);

    // Target B knows no peers: adopts open incident and clears it after the 60 s hold.
    rig_b
        .sample_and_step(Some(Ok(vec![established("192.0.2.9")])))
        .await
        .unwrap();
    assert!(open_controller(&*repo, "east").await.is_some());
    pass(60 * SEC).await;
    rig_b
        .sample_and_step(Some(Ok(vec![established("192.0.2.9")])))
        .await
        .unwrap();
    assert!(open_controller(&*repo, "east").await.is_none());
    let recovered_b = rig_b.next_alert(0).await;
    assert_eq!(recovered_b.event_type, AlertEventType::OperationsRecovered);
    assert_eq!(
        recovered_b.message,
        "Operations recovered at east: router session down. \
         Router sessions at east: no down sessions tracked on this speaker target; recovery is not confirmed."
    );
    assert!(
        !recovered_b
            .message
            .to_lowercase()
            .contains("established again"),
        "{}",
        recovered_b.message
    );

    // Target A's old row still says confirmed_down = true in storage.
    let stale_a_rows = persisted_peers(&*repo, "east", target_a_id).await;
    assert_eq!(stale_a_rows.len(), 1);
    assert!(stale_a_rows[0].confirmed_down);

    // Transfer back B -> A (reusing target A's target_id) with router 192.0.2.1 Established.
    let state_a_up = controller_for_target_id(repo.clone(), "east", target_a_id, 30);
    let mut rig_a_up = SessionRig::new(state_a_up);
    rig_a_up
        .sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    pass(30 * SEC).await;
    rig_a_up
        .sample_and_step(Some(Ok(vec![established("192.0.2.1")])))
        .await
        .unwrap();
    assert!(
        open_controller(&*repo, "east").await.is_none(),
        "an orphaned confirmed_down row must not open an incident for an Established router"
    );
    assert_eq!(rig_a_up.evaluator.queued, 0);
    let corrected = persisted_peers(&*repo, "east", target_a_id).await;
    assert_eq!(corrected.len(), 1);
    assert!(!corrected[0].confirmed_down);
    assert_eq!(corrected[0].down_state, None);
    assert_eq!(corrected[0].description, None);

    // --- Part 2: transfer back B -> A with router DOWN and a 120 s hold
    // (reconciliation_interval_seconds = 60, crossing the 60-second reread).
    // Must wait the full 120 s hold and send exactly one alert. ---
    let repo2 = Arc::new(MockRepository::new());
    let target_a2_id = Uuid::new_v4();
    let state_a2 = controller_for_target_id(repo2.clone(), "east", target_a2_id, 60);
    // Seed the orphaned confirmed_down = true row on target A with no open incident.
    repo2.seed_router_session_peer(
        "east",
        target_a2_id,
        RouterSessionPeer {
            peer_address: "192.0.2.1".into(),
            confirmed_down: true,
            down_state: Some("max_prefix_latched".into()),
            description: Some("edge-1".into()),
        },
    );

    let mut rig_a2 = SessionRig::new(state_a2);
    // t = 0: router is down -> treated as armed and not down; full 120 s hold starts.
    rig_a2
        .sample_and_step(Some(Ok(vec![down(
            "192.0.2.1",
            SessionState::Active,
            Some("edge-1"),
        )])))
        .await
        .unwrap();
    assert!(open_controller(&*repo2, "east").await.is_none());
    assert_eq!(rig_a2.evaluator.queued, 0);

    // Even if storage still held confirmed_down = true when the 60-second periodic
    // reread runs, the reread must NOT reset the running down hold.
    repo2.seed_router_session_peer(
        "east",
        target_a2_id,
        RouterSessionPeer {
            peer_address: "192.0.2.1".into(),
            confirmed_down: true,
            down_state: Some("max_prefix_latched".into()),
            description: Some("edge-1".into()),
        },
    );
    pass(60 * SEC).await;
    rig_a2
        .sample_and_step(Some(Ok(vec![down(
            "192.0.2.1",
            SessionState::Connect,
            Some("edge-1"),
        )])))
        .await
        .unwrap();
    assert!(
        open_controller(&*repo2, "east").await.is_none(),
        "halfway through 120 s hold must not open early"
    );
    assert_eq!(rig_a2.evaluator.queued, 0);

    // t = 119 s: still inside full 120 s hold.
    pass(59 * SEC).await;
    rig_a2
        .sample_and_step(Some(Ok(vec![down(
            "192.0.2.1",
            SessionState::Idle,
            Some("edge-1"),
        )])))
        .await
        .unwrap();
    assert!(open_controller(&*repo2, "east").await.is_none());
    assert_eq!(rig_a2.evaluator.queued, 0);

    // t = 120 s: full hold complete (not reset by the 60 s reread) -> opens with exactly one alert.
    pass(SEC).await;
    rig_a2
        .sample_and_step(Some(Ok(vec![down(
            "192.0.2.1",
            SessionState::Active,
            Some("edge-1"),
        )])))
        .await
        .unwrap();
    let incident2 = open_controller(&*repo2, "east").await.unwrap();
    assert_eq!(incident2.causes, vec![CAUSE_ROUTER_SESSION_DOWN]);
    assert_eq!(
        incident2.detail.as_deref(),
        Some("Router sessions at east: 1 down (192.0.2.1 (edge-1))")
    );
    assert_eq!(rig_a2.evaluator.queued, 1);
    let alert2 = rig_a2.next_alert(0).await;
    assert_eq!(alert2.event_type, AlertEventType::OperationsDegraded);
}
