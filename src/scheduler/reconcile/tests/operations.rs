use super::*;
use crate::observability::metrics::gather_controller_metrics;
use crate::scheduler::run_withdrawal_observer;
use tokio::time::advance;

pub(super) fn scrape(state: &AppState) -> String {
    state
        .fence
        .with_observation_epoch(|epoch| gather_controller_metrics(state, epoch))
}

fn has(text: &str, sample: &str) {
    assert!(text.lines().any(|line| line == sample), "missing {sample}");
}

pub(super) fn scheduler(state: Arc<AppState>) -> ReconciliationLoop {
    ReconciliationLoop::new(
        state.repo.clone(),
        state.announcer.clone(),
        30,
        state.is_dry_run(),
        state.fence.clone(),
    )
    .with_app_state(state)
}

#[tokio::test(start_paused = true)]
async fn withdrawal_samples_are_independent_keep_last_good_and_reset_on_takeover() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let state = action_state(repo.clone(), Arc::new(WriteOnly::default()));
    let guard = state.mitigation_lock.lock().await;
    state.fence.set(false);
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    let mut tick = || assert!(observer.poll().is_pending());
    tick();
    advance(Duration::from_secs(90)).await;
    tick();
    let standby = scrape(&state);
    has(&standby, "prefixd_controller_fence_active 0");
    assert!(!standby.contains("prefixd_operational_active_seconds"));
    assert!(!standby.contains("prefixd_withdrawal_sample_success"));
    state.fence.set(true);
    tick();
    advance(Duration::from_millis(1)).await;
    tick();
    let empty = scrape(&state);
    has(&empty, "prefixd_controller_fence_active 1");
    has(&empty, "prefixd_withdrawals_pending 0");
    has(&empty, "prefixd_withdrawal_sample_success 1");
    assert_eq!(state.fence.active_duration(), Duration::from_millis(1));
    let mut request = WithdrawalRequest::new(
        &expired_mitigation("192.0.2.1"),
        false,
        "operator",
        "test",
        "private-marker".into(),
        false,
    )
    .unwrap();
    request.requested_at -= jiff::SignedDuration::from_secs(121);
    repo.insert_withdrawal_for_test(request.clone());
    advance(Duration::from_secs(15)).await;
    tick();
    let turn = state.fence.begin_turn().unwrap();
    crate::scheduler::operations::reconciliation(&state, &turn, true);
    let before = scrape(&state);
    has(&before, "prefixd_withdrawals_pending 1");
    assert!(!before.contains("prefixd_withdrawal_oldest_age_seconds"));
    advance(Duration::from_secs(60)).await;
    tick();
    // A later completion between sample and scrape must not hide a valid age.
    crate::scheduler::operations::reconciliation(&state, &turn, false);
    let good = scrape(&state);
    has(&good, "prefixd_withdrawals_pending 1");
    assert!(
        good.lines()
            .find_map(|line| line.strip_prefix("prefixd_withdrawal_oldest_age_seconds "))
            .unwrap()
            .parse::<f64>()
            .unwrap()
            >= 120.0
    );
    assert!(!good.contains("private-marker"));
    let last_good = good
        .lines()
        .find(|line| line.starts_with("prefixd_withdrawal_last_success_timestamp_seconds "))
        .unwrap();
    request.target_id = Some(uuid::Uuid::new_v4());
    repo.insert_withdrawal_for_test(request);
    advance(Duration::from_secs(15)).await;
    tick();
    let failed = scrape(&state);
    has(&failed, "prefixd_withdrawal_sample_success 0");
    has(&failed, "prefixd_withdrawals_pending 1");
    has(&failed, last_good);
    drop(guard);
    state.fence.set(false);
    state.fence.set(true);
    assert!(!scrape(&state).contains("prefixd_withdrawals_pending"));
    has(&scrape(&state), "prefixd_operational_active_seconds 0");
    tick();
    advance(Duration::from_millis(1)).await;
    tick();
    let failed = scrape(&state);
    has(&failed, "prefixd_withdrawal_sample_success 0");
    assert!(!failed.contains("prefixd_withdrawals_pending"));
    assert!(!failed.contains("prefixd_withdrawal_last_success_timestamp_seconds"));
    state.trigger_shutdown();
    assert!(observer.poll().is_ready());
}

#[tokio::test(start_paused = true)]
async fn drain_disables_observations_without_releasing_the_fence() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let state = action_state(Arc::new(MockRepository::new()), action_speaker(0));
    let initial = scrape(&state);
    has(&initial, "prefixd_operational_monitoring_enabled 1");
    has(&initial, "prefixd_controller_draining 0");
    state.trigger_shutdown();
    advance(Duration::from_secs(180)).await;
    let drained = scrape(&state);
    has(&drained, "prefixd_operational_monitoring_enabled 0");
    has(&drained, "prefixd_controller_draining 1");
    has(&drained, "prefixd_controller_fence_active 1");
}

#[tokio::test]
async fn peer_scrape_retains_one_complete_observation_during_replacement() {
    use crate::bgp::SessionState::{Established, Idle};
    use crate::scheduler::operations::speaker;
    use prometheus::core::Collector;
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let state = action_state(Arc::new(MockRepository::new()), action_speaker(0));
    let turn = state.fence.begin_turn().unwrap();
    let peer = |name: &str, state| PeerStatus {
        name: name.into(),
        address: "192.0.2.1".into(),
        state,
        ..PeerStatus::default()
    };
    speaker(
        &state,
        &turn,
        Some(&Ok(vec![
            peer("old", Established),
            peer("kept", Established),
        ])),
    );
    let in_flight = state.observations.current(Some(turn.epoch()));
    speaker(&state, &turn, Some(&Ok(vec![peer("kept", Idle)])));
    let now = scrape(&state);
    has(
        &now,
        r#"prefixd_bgp_session_up{backend="mock",peer="kept"} 0"#,
    );
    assert!(!now.contains("peer=\"old\""));
    has(&now, "prefixd_speaker_observation_consecutive_failures 0");
    let old = in_flight.peers.unwrap().collect();
    assert_eq!(old[0].get_metric().len(), 2);
    assert!(
        old[0]
            .get_metric()
            .iter()
            .all(|m| m.get_gauge().value() == 1.0)
    );
    speaker(&state, &turn, None);
    let unsupported = scrape(&state);
    has(&unsupported, "prefixd_speaker_observation_supported 0");
    has(
        &unsupported,
        r#"prefixd_bgp_session_up{backend="mock",peer="kept"} 0"#,
    );
    speaker(&state, &turn, Some(&Ok(vec![])));
    assert!(!scrape(&state).contains("prefixd_bgp_session_up{"));
    speaker(&state, &turn, Some(&Ok(vec![peer("kept", Established)])));
    state.fence.set(false);
    state.fence.set(true);
    assert!(!scrape(&state).contains("prefixd_bgp_session_up{"));
}

#[tokio::test(start_paused = true)]
async fn future_withdrawals_warn_at_most_once_per_five_minutes() {
    let logs = CapturedLogs::default();
    let _capture = capture(tracing_subscriber::fmt().with_writer(logs.clone()).finish());
    let repo = Arc::new(MockRepository::new());
    let state = action_state(repo.clone(), Arc::new(WriteOnly::default()));
    let mut request = WithdrawalRequest::new(
        &expired_mitigation("192.0.2.1"),
        false,
        "operator",
        "test",
        "private".into(),
        false,
    )
    .unwrap();
    request.requested_at += jiff::SignedDuration::from_hours(1);
    repo.insert_withdrawal_for_test(request);
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    assert!(observer.poll().is_pending());
    for (millis, expected) in [(1, 1), (285_000, 1), (15_000, 2)] {
        advance(Duration::from_millis(millis)).await;
        assert!(observer.poll().is_pending());
        assert_eq!(
            logs.text().matches("ahead of the database clock").count(),
            expected
        );
    }
}

#[tokio::test(start_paused = true)]
async fn observation_failures_measure_distinct_completions_and_not_scrapes() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let speaker = action_speaker(5);
    let state = action_state(Arc::new(MockRepository::new()), speaker.clone());
    let scheduler = scheduler(state.clone());
    assert!(!scrape(&state).contains("prefixd_reconciliation_last_completed_timestamp_seconds"));
    for (elapsed, count, span) in [
        (0, 1, 0),
        (59, 2, 59),
        (1, 3, 60),
        (120, 4, 180),
        (130, 5, 310),
    ] {
        advance(Duration::from_secs(elapsed)).await;
        scheduler.record_run().await;
        let text = scrape(&state);
        has(&text, "prefixd_observation_freshness_seconds 120");
        has(&text, "prefixd_speaker_observation_supported 1");
        has(
            &text,
            &format!("prefixd_speaker_observation_consecutive_failures {count}"),
        );
        has(
            &scrape(&state),
            &format!("prefixd_speaker_observation_failure_span_seconds {span}"),
        );
        has(&text, "prefixd_reconciliation_consecutive_failures 0");
    }
    speaker.mode.store(4, SeqCst);
    for _ in 0..3 {
        advance(Duration::from_secs(130)).await;
        scheduler.record_run().await;
    }
    let text = scrape(&state);
    has(&text, "prefixd_speaker_observation_consecutive_failures 0");
    has(&text, "prefixd_reconciliation_consecutive_failures 3");
    has(&text, "prefixd_reconciliation_failure_span_seconds 260");
    state.fence.set(false);
    state.fence.set(true);
    let text = scrape(&state);
    assert!(!text.contains("prefixd_reconciliation_consecutive_failures"));
    assert!(!text.contains("prefixd_speaker_observation_supported"));
    scheduler.record_run().await;
    has(
        &scrape(&state),
        "prefixd_reconciliation_consecutive_failures 1",
    );
}

/// The incident evaluator uses the session and reconciliation streams, not
/// health detail. A missed export read must not interrupt a healthy run.
#[tokio::test(start_paused = true)]
async fn intermittent_blackhole_export_errors_leave_incident_inputs_healthy() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let row = blackhole_row("192.0.2.1");
    repo.insert_mitigation(&row).await.unwrap();
    let state = blackhole_reconciler(repo, speaker.clone(), live_config(), false)
        .state
        .unwrap();
    let scheduler = scheduler(state.clone());
    let prefix = frozen(&row).prefix();
    for failed in [false, true, false, true, false] {
        if failed {
            speaker.set_exports(prefix, Err("export unavailable".into()));
        } else {
            speaker.set_exports(
                prefix,
                Ok(vec![crate::bgp::PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: crate::bgp::ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }]),
            );
        }
        scheduler.record_run().await;
        let text = scrape(&state);
        has(
            &text,
            &format!("prefixd_blackhole_export_read_errors {}", u8::from(failed)),
        );
        has(&text, "prefixd_speaker_observation_consecutive_failures 0");
        has(&text, "prefixd_reconciliation_consecutive_failures 0");
        advance(Duration::from_secs(30)).await;
    }
}

/// An export read error during an open incident's recovery hold must not
/// restart the hold (2 * reconciliation_interval, minimum 60 s).
#[tokio::test(start_paused = true)]
async fn export_read_error_does_not_restart_operations_incident_recovery_hold() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let row = blackhole_row("192.0.2.1");
    repo.insert_mitigation(&row).await.unwrap();
    let state = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false)
        .state
        .unwrap();
    let scheduler = scheduler(state.clone());
    let turn = state.fence.begin_turn().unwrap();
    let (_tx, stop) = tokio::sync::watch::channel(false);
    let mut evaluator = crate::scheduler::operations::IncidentEvaluator::default();
    let prefix = frozen(&row).prefix();
    let pop = state.settings.pop.clone();

    // Open an incident from a degraded speaker observation snapshot.
    crate::scheduler::operations::incident_evaluator_tests::set_snapshot(
        &state,
        &turn,
        crate::scheduler::operations::incident_evaluator_tests::speaker_degraded(&state),
    );
    evaluator.step(&state, &turn, &stop).await.unwrap();
    assert!(
        !repo
            .open_operations_incidents(&pop)
            .await
            .unwrap()
            .is_empty()
    );

    // Start recovery at t=0, fail export read at t=30s, succeed again at t=60s.
    for (elapsed, fail_export) in [(0, false), (30, true), (30, false)] {
        if elapsed > 0 {
            advance(Duration::from_secs(elapsed)).await;
        }
        if fail_export {
            speaker.set_exports(prefix, Err("export unavailable".into()));
        } else {
            speaker.set_exports(
                prefix,
                Ok(vec![crate::bgp::PeerExport {
                    peer_address: "192.0.2.10".into(),
                    disposition: crate::bgp::ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                }]),
            );
        }
        scheduler.record_run().await;
        crate::scheduler::operations::publish(&state, &turn, |snapshot, now| {
            snapshot.sample_success = Some(true);
            snapshot.backlog = Some(crate::scheduler::operations::BacklogSample {
                timestamp: now,
                pending: 0,
                oldest_seconds: Some(0.0),
            });
        });
        has(
            &scrape(&state),
            &format!(
                "prefixd_blackhole_export_read_errors {}",
                u8::from(fail_export)
            ),
        );
        evaluator.step(&state, &turn, &stop).await.unwrap();
    }
    assert!(
        repo.open_operations_incidents(&pop)
            .await
            .unwrap()
            .is_empty(),
        "export read error at 30 s must not restart the 60 s recovery hold"
    );
}

struct Probe {
    repo: Arc<MockRepository>,
    calls: AtomicUsize,
    inner: MockAnnouncer,
}

impl FlowSpecAnnouncer for Probe {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(self)
    }
    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(&self.inner)
    }
}

#[async_trait::async_trait]
impl FlowSpecWriter for Probe {
    async fn announce(&self, _: &FlowSpecRule, _: AddAuth<'_>) -> Result<()> {
        panic!("unexpected announcement")
    }
    async fn withdraw(&self, _: &FlowSpecRule, _: &Turn) -> Result<()> {
        panic!("unexpected withdrawal")
    }
}

#[async_trait::async_trait]
impl PeerObserver for Probe {
    async fn session_status(&self) -> Result<Vec<PeerStatus>> {
        self.calls.fetch_add(1, SeqCst);
        // All mutation stages have finished. Only the export read will fail.
        self.repo.fail_active_reads.store(true, SeqCst);
        self.inner.session_status().await
    }
}

#[tokio::test]
async fn empty_and_idle_are_successes_and_export_inventory_is_not_a_pass_failure() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    for peers in [
        vec![],
        vec![PeerStatus {
            name: "test".into(),
            address: "192.0.2.1".into(),
            state: crate::bgp::SessionState::Idle,
            ..PeerStatus::default()
        }],
    ] {
        let repo = Arc::new(MockRepository::new());
        let probe = Arc::new(Probe {
            repo: repo.clone(),
            calls: AtomicUsize::new(0),
            inner: MockAnnouncer::with_peers(peers),
        });
        let state = action_state(repo, probe.clone());
        scheduler(state.clone()).record_run().await;
        let text = scrape(&state);
        has(&text, "prefixd_speaker_observation_supported 1");
        has(&text, "prefixd_speaker_observation_consecutive_failures 0");
        assert!(text.contains("prefixd_speaker_observation_last_completed_timestamp_seconds"));
        has(&text, "prefixd_reconciliation_consecutive_failures 0");
        has(&text, "prefixd_flowspec_export_read_errors 1");
        assert_eq!(probe.calls.load(SeqCst), 1);
    }
}

#[tokio::test]
async fn unsupported_dry_run_is_not_a_successful_empty_observation() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let mut state = action_state(
        Arc::new(MockRepository::new()),
        Arc::new(WriteOnly::default()),
    );
    let settings = &mut Arc::get_mut(&mut state).unwrap().settings;
    settings.mode = crate::config::OperationMode::DryRun;
    settings.timers.reconciliation_interval_seconds = 90;
    scheduler(state.clone()).record_run().await;
    let text = scrape(&state);
    has(&text, "prefixd_operational_monitoring_enabled 0");
    has(&text, "prefixd_observation_freshness_seconds 270");
    has(&text, "prefixd_speaker_observation_supported 0");
    assert!(!text.contains("prefixd_speaker_observation_consecutive_failures"));
}

fn metric_value(text: &str, name: &str, labels: &[&str]) -> f64 {
    let prefix = if labels.is_empty() {
        format!("{name} ")
    } else {
        format!("{name}{{")
    };
    let line = text
        .lines()
        .find(|line| line.starts_with(&prefix) && labels.iter().all(|label| line.contains(label)))
        .unwrap_or_else(|| panic!("missing {name} {labels:?} in:\n{text}"));
    line.rsplit_once(' ')
        .expect("metric sample has a value")
        .1
        .parse()
        .expect("metric value parses")
}

fn seed_diversion(
    repo: &MockRepository,
    pop: &str,
    customer_id: &str,
    status: crate::scrubber::DiversionStatus,
    pair: bool,
) {
    let now = jiff::Timestamp::now();
    let owner = format!("prefixd.scrub.{pop}");
    let rule = crate::bgp::GuardedRule {
        nlri: crate::domain::FlowSpecNlri {
            dst_prefix: "203.0.113.20/32".into(),
            protocol: Some(6),
            dst_ports: vec![443],
            ..Default::default()
        },
        route_targets: vec![],
        target: Some("198.51.100.99".parse().unwrap()),
        redirect_route_target: None,
        owner: owner.clone(),
        revision: 1,
        export_community: None,
    };
    let return_rule = pair.then(|| crate::bgp::GuardedRule {
        nlri: crate::domain::FlowSpecNlri {
            dst_prefix: String::new(),
            src_prefix: Some("203.0.113.20/32".into()),
            protocol: Some(6),
            src_ports: vec![443],
            ..Default::default()
        },
        route_targets: vec![],
        target: Some("198.51.100.99".parse().unwrap()),
        redirect_route_target: None,
        owner,
        revision: 1,
        export_community: Some("64496:100".into()),
    });
    repo.insert_diversion_for_test(crate::scrubber::Diversion {
        id: uuid::Uuid::new_v4(),
        controller_incarnation: uuid::Uuid::new_v4(),
        controller_epoch: 1,
        pop: pop.into(),
        customer_id: customer_id.into(),
        profile: crate::scrubber::ProfileSnapshot {
            id: "a".into(),
            revision: "r1".into(),
            scope: "global".into(),
            router_peers: vec![],
            policy_binding: "p".into(),
            qualification_receipt: "q".into(),
            destinations: vec![],
            redirect_route_target: None,
            return_leg: None,
        },
        rule,
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(5),
        actor: "admin".into(),
        reason: "test".into(),
        dry_run: false,
        status,
        withdrawal_reason: None,
        withdrawal_actor: None,
        windows: vec![],
        generation: None,
        last_error: None,
        export_observation: None,
        return_rule,
        return_export_observation: None,
    });
}

async fn insert_mitigation(
    repo: &MockRepository,
    pop: &str,
    action: crate::domain::ActionType,
    status: crate::domain::MitigationStatus,
) {
    let mut row = expired_mitigation("192.0.2.1");
    row.mitigation_id = uuid::Uuid::new_v4();
    row.pop = pop.into();
    row.action_type = action;
    row.status = status;
    crate::db::RepositoryTrait::insert_mitigation(repo, &row)
        .await
        .unwrap();
}

#[tokio::test]
async fn quota_gauge_matches_guardrails_and_admission_usage() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    use crate::domain::{ActionType, MitigationStatus};
    for (pop, action, status) in [
        ("test", ActionType::Discard, MitigationStatus::Active),
        ("test", ActionType::Police, MitigationStatus::Active),
        ("other", ActionType::Discard, MitigationStatus::Active),
        ("test", ActionType::Discard, MitigationStatus::Withdrawn),
        ("test", ActionType::Blackhole, MitigationStatus::Active),
        ("other", ActionType::Blackhole, MitigationStatus::Active),
        ("other", ActionType::Blackhole, MitigationStatus::Active),
        ("test", ActionType::Blackhole, MitigationStatus::Withdrawn),
    ] {
        insert_mitigation(&repo, pop, action, status).await;
    }
    seed_diversion(
        &repo,
        "test",
        "cust_a",
        crate::scrubber::DiversionStatus::Active,
        true,
    );
    seed_diversion(
        &repo,
        "test",
        "cust_a",
        crate::scrubber::DiversionStatus::Pending,
        false,
    );
    seed_diversion(
        &repo,
        "test",
        "cust_a",
        crate::scrubber::DiversionStatus::Withdrawn,
        true,
    );

    let mut state = action_state(repo.clone(), Arc::new(WriteOnly::default()));
    Arc::get_mut(&mut state).unwrap().settings.blackhole.enabled = true;
    state.fence.set(true);
    let turn = state.fence.begin_turn().unwrap();
    crate::scheduler::operations::sample_quota(&state, &turn).await;
    let text = scrape(&state);

    let flow_pop = metric_value(
        &text,
        "prefixd_quota_usage",
        &[r#"quota_type="pop""#, r#"pop="test""#],
    );
    let flow_global = metric_value(
        &text,
        "prefixd_quota_usage",
        &[r#"quota_type="global""#, r#"pop="""#],
    );
    let bh_pop = metric_value(
        &text,
        "prefixd_quota_usage",
        &[r#"quota_type="blackhole_pop""#, r#"pop="test""#],
    );
    let bh_global = metric_value(
        &text,
        "prefixd_quota_usage",
        &[r#"quota_type="blackhole_global""#, r#"pop="""#],
    );
    // Two active FlowSpec mitigations at test + a pair (2 rules) and one
    // ordinary diversion = 5; another POP adds 1 global; withdrawn rows and
    // the withdrawn pair are ignored. Blackholes use their own predicate.
    assert_eq!(
        (flow_pop, flow_global, bh_pop, bh_global),
        (5.0, 6.0, 1.0, 3.0)
    );
    assert_eq!(
        repo.count_active_flowspec_by_pop("test").await.unwrap(),
        flow_pop as u32
    );
    assert_eq!(
        repo.count_active_flowspec_global().await.unwrap(),
        flow_global as u32
    );

    let intent = crate::domain::MitigationIntent {
        event_id: uuid::Uuid::new_v4(),
        customer_id: None,
        service_id: None,
        pop: "test".into(),
        match_criteria: crate::domain::MatchCriteria {
            dst_prefix: "203.0.113.10/32".into(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        },
        action_type: ActionType::Discard,
        action_params: crate::domain::ActionParams::default(),
        ttl_seconds: 60,
        reason: "quota agreement".into(),
        unban_hold_seconds: 0,
    };
    let mut quotas = state.settings.quotas.clone();
    quotas.max_active_per_pop = flow_pop as u32;
    quotas.max_active_global = 999;
    let guardrails = crate::guardrails::Guardrails::with_timers(
        state.settings.guardrails.clone(),
        quotas.clone(),
        &state.settings.timers,
    );
    let error = guardrails
        .validate(&intent, repo.as_ref(), false)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        crate::error::PrefixdError::GuardrailViolation(
            crate::error::GuardrailError::QuotaExceeded {
                quota_type,
                current,
                max,
            }
        ) if quota_type == "pop" && current == flow_pop as u32 && max == flow_pop as u32
    ));

    quotas.max_active_per_pop = flow_pop as u32 + 100;
    quotas.max_active_global = flow_global as u32;
    let guardrails = crate::guardrails::Guardrails::with_timers(
        state.settings.guardrails.clone(),
        quotas.clone(),
        &state.settings.timers,
    );
    let error = guardrails
        .validate(&intent, repo.as_ref(), false)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        crate::error::PrefixdError::GuardrailViolation(
            crate::error::GuardrailError::QuotaExceeded {
                quota_type,
                current,
                max,
            }
        ) if quota_type == "global" && current == flow_global as u32 && max == flow_global as u32
    ));

    let blackhole_intent = crate::domain::MitigationIntent {
        action_type: ActionType::Blackhole,
        match_criteria: crate::domain::MatchCriteria {
            dst_prefix: "192.0.2.55/32".into(),
            protocol: Some(0),
            ..Default::default()
        },
        ..intent.clone()
    };
    let mut blackhole = crate::domain::Mitigation::from_intent(
        blackhole_intent,
        "192.0.2.55".into(),
        crate::domain::AttackVector::UdpFlood,
    );
    blackhole.activate();
    let actor = crate::observability::CreationActor::Operator("admin".into());
    let mut blackhole_settings = state.settings.blackhole.clone();
    quotas.max_active_per_pop = bh_pop as u32;
    quotas.max_active_global = 999;
    blackhole_settings.max_active_per_pop = bh_pop as u32;
    blackhole_settings.max_active_global = 999;
    let error = repo
        .admit_mitigation(&blackhole, &quotas, &blackhole_settings, &actor, None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        crate::error::PrefixdError::GuardrailViolation(
            crate::error::GuardrailError::QuotaExceeded {
                quota_type,
                current,
                max,
            }
        ) if quota_type == "blackhole_pop" && current == bh_pop as u32 && max == bh_pop as u32
    ));
    quotas.max_active_per_pop = bh_pop as u32 + 100;
    quotas.max_active_global = bh_global as u32;
    blackhole_settings.max_active_per_pop = bh_pop as u32 + 100;
    blackhole_settings.max_active_global = bh_global as u32;
    let error = repo
        .admit_mitigation(&blackhole, &quotas, &blackhole_settings, &actor, None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        crate::error::PrefixdError::GuardrailViolation(
            crate::error::GuardrailError::QuotaExceeded {
                quota_type,
                current,
                max,
            }
        ) if quota_type == "blackhole_global" && current == bh_global as u32 && max == bh_global as u32
    ));
}

#[tokio::test(start_paused = true)]
async fn token_expiry_keeps_one_snapshot_through_timeout_recovery_and_takeover() {
    use crate::auth::token::{NewToken, create};
    use crate::domain::{AccessWriter, TokenScope};

    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let clock = Arc::new(crate::clock::ManualClock::new(jiff::Timestamp::now()));
    let mut state = action_state(repo.clone(), Arc::new(WriteOnly::default()))
        .with_clock(clock.clone())
        .unwrap();
    Arc::get_mut(&mut state).unwrap().settings.http.auth.mode =
        crate::config::AuthMode::Credentials;
    let now = clock.now();
    let (token, secret) = create(
        repo.as_ref(),
        NewToken {
            name: "private-name".into(),
            scope: TokenScope::Ingest,
            source: Some("private-source".into()),
            pop: Some(state.settings.pop.clone()),
            expires_at: Some(now + jiff::SignedDuration::from_secs(120)),
        },
        "private-creator",
        &AccessWriter::LocalCli,
        now,
    )
    .await
    .unwrap();
    repo.touch_api_token(token.token_id, now, now)
        .await
        .unwrap();

    let pause_next = || {
        let pause = Arc::new(crate::db::MockPause::default());
        *repo.during_token_expiry.lock().unwrap() = Some(pause.clone());
        pause
    };
    let _guard = state.mitigation_lock.lock().await;
    state.fence.set(true);
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    let tick = |seconds| {
        clock.advance(jiff::SignedDuration::from_secs(seconds));
        advance(Duration::from_secs(seconds as u64))
    };
    let first = pause_next();
    assert!(observer.poll().is_pending());
    assert!(repo.during_token_expiry.lock().unwrap().is_none());
    has(&scrape(&state), "prefixd_withdrawal_sample_success 1");
    tick(3).await;
    assert!(observer.poll().is_pending());
    let cold = scrape(&state);
    has(&cold, "prefixd_api_token_expiry_monitoring_enabled 1");
    has(&cold, "prefixd_api_token_expiry_sample_success 0");
    assert!(!cold.contains("prefixd_api_token_expiry_count"));
    assert!(!cold.contains("prefixd_api_token_expiry_last_success"));
    drop(first);

    let check = |text: &str, age: i64, expected: &str| {
        assert!(!text.contains("private-") && !text.contains(&secret));
        assert_eq!(
            metric_value(
                text,
                "prefixd_api_token_expiry_last_success_timestamp_seconds",
                &[]
            ),
            (now.as_second() + age) as f64
        );
        let count = "prefixd_api_token_expiry_count";
        assert_eq!(
            text.lines().filter(|line| line.starts_with(count)).count(),
            9
        );
        for scope in ["ingest", "operator", "admin"] {
            for window in ["soon", "expired_recent_use", "expired_other"] {
                let labels = [
                    &format!("scope=\"{scope}\"")[..],
                    &format!("window=\"{window}\"")[..],
                ];
                assert_eq!(
                    metric_value(text, count, &labels),
                    f64::from(scope == "ingest" && window == expected)
                );
            }
        }
    };
    tick(57).await;
    assert!(observer.poll().is_pending());
    let good = scrape(&state);
    has(&good, "prefixd_api_token_expiry_sample_success 1");
    check(&good, 60, "soon");

    // Scrape while a new read straddles expiry. Neither an incomplete read
    // nor its timeout can replace the previous sample with a healthy zero.
    let _blocked = pause_next();
    tick(60).await;
    assert!(observer.poll().is_pending());
    assert!(repo.during_token_expiry.lock().unwrap().is_none());
    check(&scrape(&state), 60, "soon");
    tick(3).await;
    assert!(observer.poll().is_pending());
    let failed = scrape(&state);
    has(&failed, "prefixd_api_token_expiry_sample_success 0");
    check(&failed, 60, "soon");
    // Scrape A has taken its snapshot but not collected the vector yet.
    let retained = state
        .fence
        .with_observation_epoch(|epoch| state.observations.current(epoch).token_expiry.unwrap());
    tick(57).await;
    assert!(observer.poll().is_pending());
    let recovered = scrape(&state);
    has(&recovered, "prefixd_api_token_expiry_sample_success 1");
    check(&recovered, 180, "expired_recent_use");
    // Finish A after scrape B has already collected the replacement vector.
    assert_eq!(retained.timestamp, now.as_second() + 60);
    assert_eq!(
        retained.counts.with_label_values(&["ingest", "soon"]).get(),
        1.0
    );
    assert_eq!(
        retained
            .counts
            .with_label_values(&["ingest", "expired_recent_use"])
            .get(),
        0.0
    );

    let old = pause_next();
    tick(60).await;
    assert!(observer.poll().is_pending());
    assert!(repo.during_token_expiry.lock().unwrap().is_none());
    state.fence.set(false);
    let standby = scrape(&state);
    has(&standby, "prefixd_api_token_expiry_monitoring_enabled 0");
    assert!(!standby.contains("prefixd_api_token_expiry_count"));
    state.fence.set(true);
    let new = pause_next();
    old.release.notify_one();
    assert!(observer.poll().is_pending());
    let pending = scrape(&state);
    assert!(!pending.contains("prefixd_api_token_expiry_sample_success"));
    assert!(!pending.contains("prefixd_api_token_expiry_count"));
    new.release.notify_one();
    assert!(observer.poll().is_pending());
    check(&scrape(&state), 240, "expired_recent_use");
    state.trigger_shutdown();
    assert!(observer.poll().is_ready());
    let draining = scrape(&state);
    has(&draining, "prefixd_api_token_expiry_monitoring_enabled 0");
    assert!(!draining.contains("prefixd_api_token_expiry_count"));
}

#[tokio::test(start_paused = true)]
async fn token_expiry_never_reads_outside_credentials_mode() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    for mode in [crate::config::AuthMode::None, crate::config::AuthMode::Mtls] {
        let repo = Arc::new(MockRepository::new());
        let mut state = action_state(repo.clone(), Arc::new(WriteOnly::default()));
        Arc::get_mut(&mut state).unwrap().settings.http.auth.mode = mode;
        state.fence.set(true);
        *repo.during_token_expiry.lock().unwrap() = Some(Default::default());
        let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
        assert!(observer.poll().is_pending());
        advance(Duration::from_secs(65)).await;
        assert!(observer.poll().is_pending());
        assert!(repo.during_token_expiry.lock().unwrap().is_some());
        let text = scrape(&state);
        has(&text, "prefixd_api_token_expiry_monitoring_enabled 0");
        assert!(!text.contains("prefixd_api_token_expiry_count"));
        state.trigger_shutdown();
        assert!(observer.poll().is_ready());
    }
}

#[tokio::test(start_paused = true)]
async fn quota_failure_keeps_last_good_usage_and_timestamp() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    insert_mitigation(
        &repo,
        "test",
        crate::domain::ActionType::Discard,
        crate::domain::MitigationStatus::Active,
    )
    .await;
    let clock = Arc::new(crate::clock::ManualClock::new(jiff::Timestamp::now()));
    let state = action_state(repo.clone(), Arc::new(WriteOnly::default()))
        .with_clock(clock.clone())
        .unwrap();
    state.fence.set(true);
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    assert!(observer.poll().is_pending());
    let before = scrape(&state);
    has(&before, "prefixd_quota_read_ok 1");
    let old_usage = metric_value(
        &before,
        "prefixd_quota_usage",
        &[r#"quota_type="pop""#, r#"pop="test""#],
    );
    let old_timestamp = metric_value(&before, "prefixd_quota_last_success_timestamp_seconds", &[]);
    assert_eq!(old_timestamp, clock.now().as_second() as f64);

    insert_mitigation(
        &repo,
        "test",
        crate::domain::ActionType::Discard,
        crate::domain::MitigationStatus::Active,
    )
    .await;
    repo.fail_quota_reads
        .store(true, std::sync::atomic::Ordering::SeqCst);
    clock.advance(jiff::SignedDuration::from_secs(15));
    advance(Duration::from_secs(15)).await;
    assert!(observer.poll().is_pending());

    let failed = scrape(&state);
    has(&failed, "prefixd_quota_read_ok 0");
    assert_eq!(
        metric_value(
            &failed,
            "prefixd_quota_usage",
            &[r#"quota_type="pop""#, r#"pop="test""#],
        ),
        old_usage
    );
    assert_eq!(
        metric_value(&failed, "prefixd_quota_last_success_timestamp_seconds", &[],),
        old_timestamp
    );
    assert_eq!(
        metric_value(
            &failed,
            "prefixd_quota_limit",
            &[r#"quota_type="pop""#, r#"pop="test""#],
        ),
        state.settings.quotas.max_active_per_pop as f64
    );
    state.trigger_shutdown();
    assert!(observer.poll().is_ready());
}

#[tokio::test(start_paused = true)]
async fn stalled_quota_read_does_not_delay_withdrawal_sample() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.during_quota_usage.lock().unwrap() = Some(pause.clone());
    let state = action_state(repo.clone(), Arc::new(WriteOnly::default()));
    state.fence.set(true);
    let _lifecycle = state.mitigation_lock.lock().await;
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    assert!(observer.poll().is_pending());
    pause.entered.notified().await;

    let mut during = scrape(&state);
    for _ in 0..100 {
        if during.contains("prefixd_withdrawal_sample_success 1") {
            break;
        }
        tokio::task::yield_now().await;
        during = scrape(&state);
    }
    has(&during, "prefixd_withdrawal_sample_success 1");
    assert!(!during.contains("prefixd_quota_read_ok"));
    pause.release.notify_one();
    assert!(observer.poll().is_pending());
    let after = scrape(&state);
    has(&after, "prefixd_quota_read_ok 1");
    assert!(after.contains("prefixd_quota_usage{"));
    drop(_lifecycle);
    state.trigger_shutdown();
    assert!(observer.poll().is_ready());
}

/// Build info survives standby; quota series belong to one active tenure and
/// are absent on standby and after a takeover until that tenure reads again.
#[tokio::test(start_paused = true)]
async fn build_info_is_gathered_on_active_and_standby() {
    let _metrics = RECONCILIATION_TEST_LOCK.lock().await;
    crate::observability::metrics::init_metrics("test");
    let state = action_state(
        Arc::new(MockRepository::new()),
        Arc::new(WriteOnly::default()),
    );
    let expected = format!(
        r#"prefixd_build_info{{version="{}"}} 1"#,
        env!("CARGO_PKG_VERSION")
    );
    state.fence.set(true);
    let mut observer = tokio_test::task::spawn(run_withdrawal_observer(state.clone()));
    assert!(observer.poll().is_pending());
    let active = scrape(&state);
    has(&active, &expected);
    has(&active, "prefixd_quota_read_ok 1");
    assert!(active.contains("prefixd_quota_usage{"));

    state.fence.set(false);
    let standby = scrape(&state);
    has(&standby, &expected);
    assert!(!standby.contains("prefixd_quota_"), "{standby}");

    // Takeover starts a new tenure: the previous tenure's quota samples are gone.
    state.fence.set(true);
    let takeover = scrape(&state);
    has(&takeover, &expected);
    assert!(!takeover.contains("prefixd_quota_"), "{takeover}");
    state.trigger_shutdown();
    assert!(observer.poll().is_ready());
}
