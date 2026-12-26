use super::*;
use crate::bgp::{FaultyBlackholes, FlowSpecReader};
use crate::observability::metrics::METRICS_TEST_LOCK;
use futures_util::poll;
use std::sync::atomic::Ordering::SeqCst;
use tokio::time::{Duration, Instant, advance};

fn setup(mode: OperationMode) -> (Fixture, Arc<FaultyBlackholes>, AttackEventInput) {
    let mut f = fixture(mode, |settings, _| settings.guardrails.max_ports = 1);
    let speaker = Arc::new(FaultyBlackholes::default());
    let state = Arc::get_mut(&mut f.state).unwrap();
    state.announcer = speaker.clone();
    state.clock = Arc::new(crate::clock::ManualClock::new(jiff::Timestamp::now()));
    let mut input = event("split", "udp_flood", None);
    input.victim_ip = "203.0.113.30".into(); // Owned, outside the DNS service's port allowlist.
    input.top_dst_ports = Some((1..=8).collect());
    (f, speaker, input)
}

async fn saved(f: &Fixture, response: &EventResponse, confirmed: usize) {
    assert_eq!(response.status, "accepted");
    assert_eq!(outcomes(response), [RuleOutcome::Created; 8]);
    assert_eq!(response.announcement_outcome.is_some(), confirmed < 8);
    assert_eq!(response.mitigation_ids.len(), 8);
    for (i, rule) in response.rules.iter().enumerate() {
        assert_eq!(rule.announcement_outcome.is_some(), i >= confirmed);
        let id = response.mitigation_ids[i];
        assert_eq!(rule.mitigation_id, Some(id));
        let row = get(f, id).await;
        assert_eq!(row.status, MitigationStatus::Active);
        assert_eq!(row.match_criteria.dst_ports, rule.scope.dst_ports);
    }
}

#[tokio::test(start_paused = true)]
async fn warnings_distinguish_a_timed_out_add_from_unsent_rules() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    for mute in [true, false] {
        let (f, speaker, input) = setup(OperationMode::Enforced);
        speaker.block_flowspec_adds.store(mute, SeqCst);
        let logs = crate::test_support::CapturedLogs::default();
        let _capture = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
        let response = ban(&f, input).await.unwrap();
        let text = logs.text();
        let mut warnings = text
            .lines()
            .filter(|line| line.contains("RPC deadline exceeded") || line.contains("no add sent"));
        if mute {
            let timeout = warnings.next().expect("first add timed out");
            assert!(timeout.contains("RPC deadline exceeded"));
            assert!(timeout.contains(&format!("mitigation_id={}", response.mitigation_ids[0])));
            for id in &response.mitigation_ids[1..] {
                let skipped = warnings.next().expect("missing skipped add warning");
                assert!(skipped.contains(&format!("mitigation_id={id}")));
                assert!(skipped.contains("no add sent"));
                assert!(skipped.contains("event speaker window closed"));
                assert!(skipped.contains("reconciliation"));
            }
        } else {
            assert_eq!(speaker.inner.announced_count().await, 8);
        }
        assert_eq!(warnings.next(), None);
    }
}

#[tokio::test(start_paused = true)]
async fn mute_event_releases_queued_withdrawal_after_one_timeout() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let (f, speaker, input) = setup(OperationMode::Enforced);
    let mut earlier = event("earlier", "udp_flood", None);
    earlier.top_dst_ports = Some(vec![53]);
    let id = ban(&f, earlier).await.unwrap().mitigation_ids[0];
    speaker.block_flowspec_adds.store(true, SeqCst);
    let before = speaker.flowspec_adds.load(SeqCst);
    let start = Instant::now();
    let mut request = std::pin::pin!(ban(&f, input.clone()));
    assert!(poll!(&mut request).is_pending());
    assert_eq!(speaker.flowspec_adds.load(SeqCst), before + 1);
    // Every further attempt would also hang. Queue a real operator behind the first.
    speaker.block_flowspec_adds.store(true, SeqCst);
    let turn = f.state.fence.begin_turn().unwrap();
    let sessions = crate::domain::SessionRead::new(&f.state.settings.blackhole);
    let mut withdraw = std::pin::pin!(super::super::withdraw_one(
        &f.state, id, "admin", "resolved", &turn, &sessions
    ));
    let reads = f.repo.lifecycle_read_counts().0;
    assert!(poll!(&mut withdraw).is_pending());
    advance(Duration::from_millis(2999)).await;
    assert!(poll!(&mut request).is_pending());
    assert!(poll!(&mut withdraw).is_pending());
    assert_eq!(f.repo.lifecycle_read_counts().0, reads);
    let response = request.await.unwrap();
    let (done, pending) = withdraw.await.unwrap();
    assert!(f.repo.lifecycle_read_counts().0 > reads);
    assert!(
        start.elapsed() <= Duration::from_millis(3001),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(done.status, MitigationStatus::Withdrawn);
    assert!(pending.is_none());
    assert_eq!(speaker.flowspec_adds.load(SeqCst), before + 1);
    saved(&f, &response, 0).await;
    assert!(
        matches!(ban(&f, input).await, Err(PrefixdError::DuplicateEvent { outcome, .. }) if outcome.outcome_mitigation_ids == response.mitigation_ids)
    );
    assert_eq!(rows(&f).await.len(), 9);
    assert_eq!(speaker.flowspec_adds.load(SeqCst), before + 1);
}

#[tokio::test(start_paused = true)]
async fn working_speaker_shares_six_seconds_across_chunks() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    for (ms, confirmed) in [(500, 8), (1000, 6), (2500, 2)] {
        let (f, speaker, input) = setup(OperationMode::Enforced);
        let start = Instant::now();
        let mut request = std::pin::pin!(ban(&f, input));
        speaker.block_flowspec_adds.store(true, SeqCst);
        for i in 1..=confirmed {
            assert!(poll!(&mut request).is_pending());
            assert_eq!(speaker.flowspec_adds.load(SeqCst), i);
            advance(Duration::from_millis(ms)).await;
            speaker.block_flowspec_adds.store(true, SeqCst);
            speaker.release_flowspec_add.notify_one();
        }
        // At 2.5 s each, a third call starts but gets only the last second.
        let response = request.await.unwrap();
        let elapsed = start.elapsed();
        let expected = Duration::from_millis((8 * ms).min(6000));
        assert!(
            (expected..=expected + Duration::from_millis(1)).contains(&elapsed),
            "{ms}: {elapsed:?}"
        );
        assert_eq!(
            speaker.flowspec_adds.load(SeqCst),
            confirmed + usize::from(ms == 2500)
        );
        assert_eq!(speaker.inner.announced_count().await, confirmed);
        saved(&f, &response, confirmed).await;
    }
}

#[tokio::test(start_paused = true)]
async fn only_complete_inventory_repairs_live_unsent_rows_once() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let (f, speaker, input) = setup(OperationMode::Enforced);
    speaker.block_flowspec_adds.store(true, SeqCst);
    let response = ban(&f, input).await.unwrap();
    assert_eq!(speaker.flowspec_adds.load(SeqCst), 1);
    let id = response.mitigation_ids[7];
    let turn = f.state.fence.begin_turn().unwrap();
    let sessions = crate::domain::SessionRead::new(&f.state.settings.blackhole);
    let (done, pending) =
        super::super::withdraw_one(&f.state, id, "admin", "resolved", &turn, &sessions)
            .await
            .unwrap();
    assert!(pending.is_none());
    assert_eq!(done.status, MitigationStatus::Withdrawn);
    let pass = crate::scheduler::ReconciliationLoop::new(
        f.repo.clone(),
        speaker.clone(),
        30,
        false,
        f.state.fence.clone(),
    )
    .with_app_state(f.state.clone());
    speaker.fail_flowspec_reads.store(true, SeqCst);
    assert!(pass.reconcile().await.is_err());
    assert_eq!(speaker.flowspec_adds.load(SeqCst), 1);
    speaker.fail_flowspec_reads.store(false, SeqCst);
    for _ in 0..2 {
        pass.reconcile().await.unwrap();
        assert_eq!(speaker.flowspec_adds.load(SeqCst), 1 + 7);
        let inventory = speaker.list_active().await.unwrap();
        assert_eq!(inventory.len(), 7);
        assert!(
            inventory
                .iter()
                .all(|r| r.nlri.dst_ports != done.match_criteria.dst_ports)
        );
        assert_eq!(rows(&f).await.len(), 8);
    }
}

#[tokio::test(start_paused = true)]
async fn fast_failures_do_not_close_the_window_and_dry_run_never_dispatches() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let (f, speaker, input) = setup(OperationMode::Enforced);
    speaker.fail_adds.store(true, SeqCst);
    saved(&f, &ban(&f, input).await.unwrap(), 0).await;
    assert_eq!(speaker.flowspec_adds.load(SeqCst), 8);
    let (f, speaker, input) = setup(OperationMode::DryRun);
    let response = ban(&f, input).await.unwrap();
    assert_eq!(response.mitigation_ids.len(), 8);
    assert!(
        response
            .rules
            .iter()
            .all(|r| r.announcement_outcome.is_none())
    );
    assert_eq!(speaker.flowspec_adds.load(SeqCst), 0);
}
