use super::*;
use crate::bgp::InjectionLeases;
use crate::domain::{SpeakerTarget, VerifiedSpeakerBinding, mitigation_rule};
use crate::fence::fixture::auth;
use uuid::Uuid;

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn late_add_postgres_bounds_each_history_in_one_batch() {
    use crate::db::{Repository, turn_tests::postgres};
    let (_container, pool) = postgres().await;
    let repo = Arc::new(Repository::new(pool.clone()));
    let target = SpeakerTarget {
        backend: "rustbgpd",
        endpoint: "http://127.0.0.1:50051".into(),
        namespace: "GLOBAL",
    };
    let binding = repo
        .register_speaker_target("test", &target, false)
        .await
        .unwrap();
    let mut hashes = Vec::new();
    for i in 0..11 {
        let m = row(
            &binding,
            if i == 0 {
                "192.0.2.1/32"
            } else {
                "192.0.2.2/32"
            },
        );
        repo.insert_mitigation(&m).await.unwrap();
        let request = request_withdrawal(
            repo.as_ref(),
            &m,
            false,
            "operator",
            "test",
            "test".into(),
            true,
            Some(&binding),
        )
        .await
        .unwrap();
        repo.finish_withdrawal(&request, &[], None)
            .await
            .unwrap()
            .unwrap();
        if i < 2 {
            hashes.push(request.nlri_hash);
        }
    }
    let read = repo
        .clone()
        .for_bounded_reads(tokio::time::Instant::now() + Duration::from_millis(800))
        .unwrap();
    let rows = read
        .completed_flowspec(binding.target_id(), "test", &hashes)
        .await
        .unwrap();
    assert_eq!(rows.iter().filter(|r| r.nlri_hash == hashes[0]).count(), 1);
    assert_eq!(rows.iter().filter(|r| r.nlri_hash == hashes[1]).count(), 9);
    assert!(
        rows.iter()
            .all(|r| r.status == "withdrawn" && r.origin_mode.as_deref() == Some("enforced"))
    );
    assert!(
        read.completed_flowspec(Uuid::new_v4(), "test", &hashes)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        read.completed_flowspec(binding.target_id(), "other", &hashes)
            .await
            .unwrap()
            .is_empty()
    );
}

async fn binding(repo: &MockRepository) -> VerifiedSpeakerBinding {
    let target = SpeakerTarget {
        backend: "mock",
        endpoint: "mock".into(),
        namespace: "GLOBAL",
    };
    repo.register_speaker_target("test", &target, false)
        .await
        .unwrap()
}

fn row(binding: &VerifiedSpeakerBinding, ip: &str) -> Mitigation {
    let mut m = leased_rule_row(ip);
    m.origin_mode = Some(crate::config::OperationMode::Enforced);
    m.action_params.injection_owner = binding.owner();
    m
}

fn controller(
    repo: Arc<MockRepository>,
    speaker: Arc<FaultyBlackholes>,
    binding: VerifiedSpeakerBinding,
) -> ReconciliationLoop {
    let lease = Arc::new(crate::domain::LeaseKeeper::new(binding.owner(), 60));
    ReconciliationLoop::new(
        repo,
        speaker,
        30,
        false,
        Arc::new(crate::fence::ControllerFence::new(true)),
    )
    .with_speaker_binding(binding)
    .with_lease(lease)
}

#[tokio::test(start_paused = true)]
async fn late_add_after_missing_delete_is_reported_once_without_mutation() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    for (manual, expired) in [(false, false), (true, false), (false, true)] {
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let binding = binding(&repo).await;
        let scheduler = controller(repo.clone(), speaker.clone(), binding.clone());
        let mut m = row(&binding, "192.0.2.5/32");
        if manual {
            m.vector = AttackVector::Unknown;
        }
        let sibling = row(&binding, "192.0.2.6/32");
        let generation = speaker
            .announce_leased(&mitigation_rule(&sibling).unwrap(), 60, auth())
            .await
            .unwrap();
        scheduler.lease().unwrap().observe_add(generation);
        repo.insert_mitigation(&sibling).await.unwrap();
        repo.insert_mitigation(&m).await.unwrap();
        speaker.block_flowspec_adds.store(true, SeqCst);
        // A dispatched server-side operation outlives the caller's deadline.
        let mut add = tokio::spawn({
            let speaker = speaker.clone();
            let rule = mitigation_rule(&m).unwrap();
            async move { speaker.announce_leased(&rule, 60, auth()).await }
        });
        speaker.flowspec_add_entered.notified().await;
        assert!(
            tokio::time::timeout(Duration::from_secs(3), &mut add)
                .await
                .is_err()
        );
        if expired {
            m.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
            repo.update_mitigation(&m).await.unwrap();
        }
        let request = request_withdrawal(
            repo.as_ref(),
            &m,
            expired,
            if expired { "system" } else { "operator" },
            "test",
            "private-reason".into(),
            true,
            Some(&binding),
        )
        .await
        .unwrap();
        let turn = scheduler.fence.begin_turn().unwrap();
        crate::domain::finish_withdrawal_request(
            repo.as_ref(),
            speaker.as_ref(),
            false,
            &request,
            Some(&binding),
            RetryPolicy::Bounded,
            &crate::clock::SystemClock,
            &turn,
            None,
        )
        .await
        .unwrap();
        assert_eq!(speaker.list_active().await.unwrap().len(), 1);
        speaker.release_flowspec_add.notify_one();
        assert_eq!(add.await.unwrap().unwrap(), generation);
        assert!(
            speaker
                .renew_lease(&binding.owner(), generation, 60)
                .await
                .unwrap()
        );
        repo.fail_history.store(true, SeqCst);
        scheduler.reconcile().await.unwrap();
        let failed = logs.text();
        assert!(!failed.contains("possible late add"));
        let unknown = failed
            .lines()
            .find(|line| line.contains("unknown route in BGP RIB"))
            .unwrap();
        assert!(unknown.contains("dst_prefix=192.0.2.5/32"));
        assert!(unknown.contains("routing_scope=None"));
        assert!(unknown.contains("route_targets=[]"));
        assert!(unknown.contains(&request.nlri_hash));
        repo.fail_history.store(false, SeqCst);
        scheduler.reconcile().await.unwrap();
        speaker.fail_flowspec_reads.store(true, SeqCst);
        assert!(scheduler.reconcile().await.is_err());
        speaker.fail_flowspec_reads.store(false, SeqCst);
        tokio::time::advance(Duration::from_secs(600)).await;
        scheduler.reconcile().await.unwrap();
        let text = logs.text();
        assert_eq!(text.matches("unknown route in BGP RIB").count(), 3);
        assert_eq!(text.matches("possible late add").count(), 1, "{text}");
        let warning = text
            .lines()
            .find(|s| s.contains("possible late add"))
            .unwrap();
        assert!(warning.contains(&m.mitigation_id.to_string()));
        assert!(warning.contains(&request.operation_id.to_string()));
        assert!(!warning.contains("private-reason") && !warning.contains("192.0.2.5"));
        assert_eq!(repo.history_reads.load(SeqCst), 2);
        assert_eq!(speaker.flowspec_delete_owners.lock().unwrap().len(), 1);
        assert_eq!(speaker.list_active().await.unwrap().len(), 2);
        assert_eq!(
            crate::observability::metrics::UNKNOWN_LOCAL_ROUTES
                .with_label_values(&["flowspec"])
                .get(),
            1.0
        );
        let rule = mitigation_rule(&m).unwrap();
        speaker.inner.withdraw(&rule, &turn).await.unwrap();
        scheduler.reconcile().await.unwrap();
        speaker
            .inner
            .announce_leased(&rule, 60, auth())
            .await
            .unwrap();
        scheduler.reconcile().await.unwrap();
        assert_eq!(logs.text().matches("possible late add").count(), 2);
    }
}

#[tokio::test]
async fn late_add_rejects_insufficient_proof() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    for case in [
        "foreign pop",
        "other target",
        "foreign mitigation",
        "wrong terminal status",
        "wrong rule kind",
        "invalid history",
        "frozen owner",
        "foreign owner",
        "unleased",
        "wrong action",
        "other match",
        "no delete",
        "pending",
        "dry origin",
        "dry run",
        "standby",
        "live alias",
        "purged",
    ] {
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let binding = binding(&repo).await;
        let mut scheduler = controller(repo.clone(), speaker.clone(), binding.clone());
        let mut m = row(&binding, "192.0.2.9/32");
        let mut observed = mitigation_rule(&m).unwrap();
        let mut request =
            WithdrawalRequest::new(&m, false, "operator", "alice", "test".into(), true).unwrap();
        request.target_id = Some(binding.target_id());
        request.completed_at = Some(jiff::Timestamp::now());
        m.withdraw(None);
        match case {
            "foreign pop" => request.pop = "other".into(),
            "other target" => request.target_id = Some(Uuid::new_v4()),
            "foreign owner" => observed.owner = "other".into(),
            "unleased" => observed.owner.clear(),
            "wrong action" => observed.actions = vec![FlowSpecAction::police(500)],
            "other match" => {
                let mut frozen = observed.clone();
                frozen.nlri.protocol = Some(6);
                request.rule_json = serde_json::to_string(&frozen).unwrap();
            }
            "foreign mitigation" => m.pop = "other".into(),
            "wrong terminal status" => request.terminal_status = "expired".into(),
            "wrong rule kind" => request.rule_kind = "blackhole".into(),
            "invalid history" => request.rule_json = "not-json".into(),
            "frozen owner" => {
                let mut frozen = observed.clone();
                frozen.owner = "other".into();
                request.rule_json = serde_json::to_string(&frozen).unwrap();
            }
            "no delete" => request.speaker_delete_required = false,
            "pending" => request.completed_at = None,
            "dry origin" => m.origin_mode = Some(crate::config::OperationMode::DryRun),
            "dry run" => scheduler.dry_run = true,
            "standby" => scheduler.fence.set(false),
            "live alias" => {
                let mut alias = row(&binding, "192.0.2.9/32");
                alias.match_criteria.dst_ports.push(53);
                alias.origin_mode = Some(crate::config::OperationMode::DryRun);
                repo.insert_mitigation(&alias).await.unwrap();
            }
            "purged" => (),
            _ => unreachable!(),
        }
        if case != "purged" {
            repo.insert_mitigation(&m).await.unwrap();
            repo.insert_withdrawal_for_test(request);
        }
        if observed.owner.is_empty() {
            speaker.announce(&observed, auth()).await.unwrap();
        } else {
            speaker
                .announce_leased(&observed, 60, auth())
                .await
                .unwrap();
        }
        // Exercise observation alone so pending work is not dispatched by expiry.
        let mut snapshot = None;
        let result = match scheduler.fence.begin_turn() {
            Ok(turn) => {
                scheduler
                    .sync_announcements_with(&turn, false, &mut false, &mut snapshot, None)
                    .await
            }
            Err(error) => Err(error.into()),
        };
        assert_eq!(result.is_err(), case == "standby", "{case}: {result:?}");
        if let Some(snapshot) = snapshot {
            scheduler
                .report_late_adds(&scheduler.fence.begin_turn().unwrap(), snapshot)
                .await;
        }
        assert!(!logs.text().contains("possible late add"), "{case}");
        if matches!(
            case,
            "foreign owner" | "unleased" | "pending" | "live alias" | "dry run" | "standby"
        ) {
            assert_eq!(repo.history_reads.load(SeqCst), 0, "{case}");
        }
        assert!(speaker.flowspec_delete_owners.lock().unwrap().is_empty());
        assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    }
}

async fn seed_history(
    repo: &MockRepository,
    binding: &VerifiedSpeakerBinding,
    ip: &str,
) -> FlowSpecRule {
    let mut old = row(binding, ip);
    let rule = mitigation_rule(&old).unwrap();
    let mut request =
        WithdrawalRequest::new(&old, false, "operator", "alice", "test".into(), true).unwrap();
    request.target_id = Some(binding.target_id());
    request.completed_at = Some(jiff::Timestamp::now());
    old.withdraw(None);
    repo.insert_mitigation(&old).await.unwrap();
    repo.insert_withdrawal_for_test(request);
    rule
}

#[tokio::test]
async fn late_add_rechecks_ownership_after_the_speaker_read() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    for case in [
        "live",
        "pending",
        "alias",
        "pending error",
        "active error",
        "undecodable",
    ] {
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let repo = Arc::new(MockRepository::new());
        let binding = binding(&repo).await;
        let ip = "192.0.2.17/32";
        let rule = seed_history(&repo, &binding, ip).await;
        let speaker = Arc::new(PausedActionInventory {
            inner: action_speaker(0),
            observed: Default::default(),
            release: Default::default(),
        });
        speaker
            .inner
            .inner
            .announce_leased(&rule, 60, auth())
            .await
            .unwrap();
        let scheduler = ReconciliationLoop::new(
            repo.clone(),
            speaker.clone(),
            30,
            false,
            crate::fence::fixture::fence(),
        )
        .with_speaker_binding(binding.clone());
        let turn = scheduler.fence.begin_turn().unwrap();
        let pass = || async {
            let mut snapshot = None;
            scheduler
                .sync_announcements_with(&turn, false, &mut false, &mut snapshot, None)
                .await
                .unwrap();
            scheduler.report_late_adds(&turn, snapshot.unwrap()).await;
        };

        // Pause inside list_active, after both original ledger reads.
        let mut owner = row(&binding, ip);
        let mut first = Box::pin(pass());
        assert!(futures_util::poll!(&mut first).is_pending());
        tokio::time::timeout(EVENT_WAIT, speaker.observed.notified())
            .await
            .unwrap();
        match case {
            "live" | "alias" => {
                if case == "alias" {
                    owner.match_criteria.dst_ports.push(53);
                    owner.scope_hash = owner.match_criteria.compute_scope_hash();
                    let alias = mitigation_rule(&owner).unwrap();
                    assert_ne!(alias.nlri_hash(), rule.nlri_hash());
                    assert_eq!(ownership_key(&alias), ownership_key(&rule));
                }
                repo.insert_mitigation(&owner).await.unwrap();
            }
            "pending" | "undecodable" => {
                // Isolate the frozen key check: no active row to mask a missed pending read.
                let mut pending =
                    WithdrawalRequest::new(&owner, false, "operator", "alice", "test".into(), true)
                        .unwrap();
                pending.target_id = Some(binding.target_id());
                if case == "undecodable" {
                    pending.rule_json = "not-json".into();
                }
                repo.insert_withdrawal_for_test(pending);
            }
            "pending error" => repo.fail_pending_reads.store(true, SeqCst),
            "active error" => repo.fail_active_reads.store(true, SeqCst),
            _ => unreachable!(),
        }
        speaker.release.notify_one();
        first.await;
        let text = logs.text();
        assert!(text.contains("unknown route in BGP RIB"), "{case}");
        assert!(!text.contains("possible late add"), "{case}: {text}");
        assert_eq!(repo.history_reads.load(SeqCst), 1);
        assert_eq!(
            text.contains("ownership recheck unavailable"),
            matches!(case, "pending error" | "active error" | "undecodable"),
            "{case}"
        );
        match case {
            "pending" | "undecodable" => continue,
            "live" | "alias" => {
                owner.withdraw(None);
                repo.update_mitigation(&owner).await.unwrap();
            }
            _ => {
                repo.fail_pending_reads.store(false, SeqCst);
                repo.fail_active_reads.store(false, SeqCst);
            }
        }
        // Neither a held match nor a failed read can suppress the next pass.
        speaker.release.notify_one();
        pass().await;
        assert_eq!(
            logs.text().matches("possible late add").count(),
            1,
            "{case}"
        );
        assert_eq!(repo.history_reads.load(SeqCst), 2);
    }
}

#[tokio::test]
async fn late_add_incomplete_history_only_warns_for_unmatched_rules() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    for matched in [true, false] {
        let logs = CapturedLogs::default();
        let _capture = capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        let repo = Arc::new(MockRepository::new());
        let binding = binding(&repo).await;
        let speaker = Arc::new(FaultyBlackholes::default());
        let scheduler = controller(repo.clone(), speaker.clone(), binding.clone());
        let ip = "192.0.2.18/32";
        let mut rule = seed_history(&repo, &binding, ip).await;
        for _ in 1..9 {
            seed_history(&repo, &binding, ip).await;
        }
        if !matched {
            rule.actions = vec![FlowSpecAction::police(500)];
        }
        speaker.announce_leased(&rule, 60, auth()).await.unwrap();
        let mut snapshot = None;
        let turn = scheduler.fence.begin_turn().unwrap();
        scheduler
            .sync_announcements_with(&turn, false, &mut false, &mut snapshot, None)
            .await
            .unwrap();
        let before = repo.lifecycle_read_counts().1;
        scheduler.report_late_adds(&turn, snapshot.unwrap()).await;
        assert_eq!(logs.text().contains("history incomplete"), !matched);
        assert_eq!(logs.text().contains("possible late add"), matched);
        assert_eq!(
            repo.lifecycle_read_counts().1 - before,
            usize::from(matched)
        );
    }
}

#[tokio::test]
async fn late_add_cap_defers_history_but_not_unknown_warnings() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(FaultyBlackholes::default());
    let binding = binding(&repo).await;
    let scheduler = controller(repo.clone(), speaker.clone(), binding.clone());
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    for i in 1..=101 {
        let rule = mitigation_rule(&row(&binding, &format!("192.0.2.{i}/32"))).unwrap();
        speaker.announce_leased(&rule, 60, auth()).await.unwrap();
    }
    for pass in 1..=3 {
        scheduler.reconcile().await.unwrap();
        assert_eq!(
            logs.text().matches("unknown route in BGP RIB").count(),
            pass * 101
        );
    }
    assert!(logs.text().contains("hash limit"));
    assert_eq!(repo.history_reads.load(SeqCst), 2);
    assert!(speaker.flowspec_delete_owners.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn late_add_rechecks_a_miss_after_ten_minutes() {
    let _guard = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(FaultyBlackholes::default());
    let binding = binding(&repo).await;
    let scheduler = controller(repo.clone(), speaker.clone(), binding.clone());
    let logs = CapturedLogs::default();
    let _capture = capture(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    let m = row(&binding, "192.0.2.1/32");
    speaker
        .announce_leased(&mitigation_rule(&m).unwrap(), 60, auth())
        .await
        .unwrap();
    scheduler.reconcile().await.unwrap();
    repo.insert_mitigation(&m).await.unwrap();
    let request = request_withdrawal(
        repo.as_ref(),
        &m,
        false,
        "operator",
        "test",
        "test".into(),
        true,
        Some(&binding),
    )
    .await
    .unwrap();
    repo.finish_withdrawal(&request, &[], None)
        .await
        .unwrap()
        .unwrap();
    tokio::time::advance(Duration::from_secs(599)).await;
    scheduler.reconcile().await.unwrap();
    assert_eq!(repo.history_reads.load(SeqCst), 1);
    assert!(!logs.text().contains("possible late add"));
    tokio::time::advance(Duration::from_secs(1)).await;
    scheduler.reconcile().await.unwrap();
    assert_eq!(repo.history_reads.load(SeqCst), 2);
    assert_eq!(logs.text().matches("possible late add").count(), 1);
    assert!(speaker.flowspec_delete_owners.lock().unwrap().is_empty());
}
