//! Interactions between ADR 045 renewal and other ways a rule can end.
use super::*;

async fn control(w: &World, action: &str) {
    let path = format!("/v1/automation/{action}");
    let (status, body) = w.call("POST", &path, json!({"reason":"review"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn due_rule(db: &Db) -> World {
    let w = World::at(db, past(70), |_| {});
    send(&w, ban("live")).await;
    w.advance(70);
    w
}

/// Automation Pause: renewal stops but expiry still runs. Resume cannot
/// recreate the expired rule even though the attack is still open.
async fn expiry_during_pause_survives_resume(db: Db) {
    let w = due_rule(&db).await;
    control(&w, "pause").await;
    check(&w, 0).await;
    w.advance(51);
    w.sweep().await;
    assert!(!only(&w).await.is_active());
    assert_eq!(w.speaker.all_deletes(), 1);
    control(&w, "resume").await;
    w.settle().await;
    assert_eq!(w.ended_by("live").await, None);
    assert_eq!(
        w.attack("live").await.unwrap().coverage(),
        AttackCoverage::None
    );
    check(&w, 0).await;
}

/// A committed pause outlives the controller, not the attack. A still-live
/// rule can renew immediately after resume without another detector report.
async fn restart_keeps_pause_until_resume(db: Db) {
    let w = due_rule(&db).await;
    control(&w, "pause").await;
    let next = World::at(&db, w.clock.clone(), |_| {});
    next.settle().await;
    check(&next, 0).await;
    control(&next, "resume").await;
    check(&next, 1).await;
}

/// Unbans still run while paused. Another source's open attack spares the
/// shared rule and can renew it after resume (ADR 045 amendment).
async fn paused_unban_spares_the_other_holder(db: Db) {
    let w = World::at(&db, past(71), |_| {});
    send(&w, ban("creator")).await;
    w.advance(1);
    let mut other = ban("other");
    other["source"] = json!("alertmanager");
    assert_eq!(send(&w, other).await["status"], "extended");
    w.advance(70);
    control(&w, "pause").await;
    let answer = send(&w, report("creator", "unban")).await;
    assert_eq!(answer["status"], "rule_kept");
    assert_eq!(
        answer["kept_mitigation_ids"],
        json!([only(&w).await.mitigation_id])
    );
    assert_eq!(w.speaker.all_deletes(), 0);
    check(&w, 0).await;
    control(&w, "resume").await;
    check(&w, 1).await;
}

/// Automation Pause: a paused re-ban cannot clear a deferred unban. The
/// original hold deadline still causes withdrawal, even before resume.
async fn paused_reban_preserves_deferred_withdrawal(db: Db) {
    let w = World::new(&db, |s| s.timers.unban_hold_seconds = 90);
    send(&w, ban("live")).await;
    control(&w, "pause").await;
    let answer = send(&w, report("live", "unban")).await;
    assert_eq!(answer["status"], "unban_deferred");
    let held = only(&w).await;
    assert!(held.deferred_by.is_some());
    w.advance(10);
    assert_eq!(send(&w, ban("again")).await["status"], "paused");
    assert_eq!(only(&w).await, held);
    w.advance(81);
    w.sweep().await;
    assert_eq!(
        only(&w).await.status,
        crate::domain::MitigationStatus::Withdrawn
    );
    assert_eq!(w.speaker.all_deletes(), 1);
}

/// Add to Safelist: host FlowSpec stays installed, but the exemption ends
/// its attack permanently. Neither removal nor resume restores renewal.
async fn temporary_exemption_during_pause_ends_renewal(db: Db) {
    let w = due_rule(&db).await;
    let before = only(&w).await;
    control(&w, "pause").await;
    let entry = json!({"prefix": format!("{VICTIM}/32")});
    let (status, body) = w.call("POST", "/v1/safelist", entry).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["withdrawn_mitigation_ids"], json!([]));
    let path = format!("/v1/safelist/{VICTIM}/32");
    assert_eq!(
        w.call("DELETE", &path, Value::Null).await.0,
        StatusCode::NO_CONTENT
    );
    control(&w, "resume").await;
    assert_eq!(w.ended_by("live").await.as_deref(), Some("safelist"));
    assert_eq!(only(&w).await, before);
    assert_eq!(w.speaker.all_deletes(), 0);
    check(&w, 0).await;
}

/// Observe a playbook: an observer above the enforcing match cannot lend
/// its longer TTL to renewal, even when the match and action are identical.
async fn observer_cannot_lengthen_the_enforced_step(db: Db) {
    let w = due_rule(&db).await;
    let books = PLAYBOOKS.replace(
        "  - name: flood",
        "  - name: trial\n    mode: observe\n    match: {vector: udp_flood}\n    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 600}]\n  - name: flood",
    );
    w.state.playbooks.write().await.value = Playbooks::from_yaml(&books).unwrap();
    let rule = &check(&w, 1).await[0];
    assert_eq!(
        rule.expires_at - rule.updated_at,
        SignedDuration::from_secs(120)
    );
}

/// ADR 045 §3: a policy change does not end the attack. An observing
/// playbook cannot keep the rule alive until enforcement returns.
async fn restoring_enforcement_after_expiry_does_not_recreate(db: Db) {
    let w = due_rule(&db).await;
    let observe = PLAYBOOKS.replace("name: flood", "name: flood\n    mode: observe");
    w.state.playbooks.write().await.value = Playbooks::from_yaml(&observe).unwrap();
    w.settle().await;
    check(&w, 0).await;
    w.advance(51);
    w.sweep().await;
    w.state.playbooks.write().await.value = Playbooks::from_yaml(PLAYBOOKS).unwrap();
    w.settle().await;
    assert_eq!(w.ended_by("live").await, None);
    assert!(!only(&w).await.is_active());
    check(&w, 0).await;
    assert_eq!(w.speaker.all_adds(), 1);
}

/// ADR 045 §§2–3: withdrawing one sibling leaves the other eligible for
/// renewal. Renewal cannot fill the gap or report full coverage again.
async fn only_the_survivor_renews_after_partial_withdrawal(db: Db) {
    let w = World::at(&db, past(155), |_| {});
    send(&w, pair("pair")).await;
    w.advance(155);
    let rules = w.rules().await;
    assert_eq!(rules.len(), 2);
    let path = format!("/v1/mitigations/{}/withdraw", rules[0].mitigation_id);
    let (status, body) = w.call("POST", &path, json!({"reason":"narrow"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = check(&w, 1).await;
    assert!(!after[0].is_active());
    assert!(after[1].expires_at > rules[1].expires_at);
    assert_eq!(
        w.attack("pair").await.unwrap().coverage(),
        AttackCoverage::Some
    );
}

/// ADR 045 §3: once a pass records the mode change, returning to enforced
/// mode cannot renew a still-live rule on the old attack's authority.
async fn persisted_mode_end_survives_return_to_enforcement(db: Db) {
    let w = due_rule(&db).await;
    let dry = World::at(&db, w.clock.clone(), |s| s.mode = OperationMode::DryRun);
    dry.settle().await;
    let back = World::at(&db, w.clock.clone(), |_| {});
    assert_eq!(back.ended_by("live").await.as_deref(), Some("mode"));
    assert!(only(&back).await.is_active());
    check(&back, 0).await;
}

/// ADR 036 §3 and ADR 045 amendment: an operator may override the hold
/// while paused. Replaying the saved unban must not undo that extension.
async fn replay_respects_operator_override_during_pause(db: Db) {
    let w = World::new(&db, |s| s.timers.unban_hold_seconds = 90);
    send(&w, ban("held")).await;
    let unban = report("held", "unban");
    let first = send(&w, unban.clone()).await;
    assert_eq!(first["status"], "unban_deferred");
    let held = only(&w).await;
    control(&w, "pause").await;
    let path = format!("/v1/mitigations/{}/extend", held.mitigation_id);
    let body = json!({"ttl_seconds":600,"reason":"still needed"});
    let (status, answer) = w.call("POST", &path, body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let longer = only(&w).await;
    assert!(longer.expires_at > held.expires_at);
    assert_eq!(longer.unban_hold_until, held.unban_hold_until);
    assert!(longer.deferred_by.is_none());
    w.advance(91);
    assert_eq!(send(&w, unban).await, first);
    w.sweep().await;
    assert_eq!(only(&w).await, longer);
    assert_eq!(w.speaker.all_deletes(), 0);
}

/// Automation Pause stops grants to the rule, not the independent speaker
/// lease loop. The keeper must still refresh the same lease on later ticks.
#[tokio::test(start_paused = true)]
async fn automation_pause_keeps_speaker_lease_ticks_running() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let w = super::super::renewal_lease::leased(&Db::mock(), now());
    send(&w, ban("leased")).await;
    let rule = only(&w).await;
    control(&w, "pause").await;
    let keeper = w.state.lease.as_ref().unwrap();
    let renewals = crate::domain::run_lease_renewals(keeper.clone(), w.speaker.clone());
    tokio::pin!(renewals);
    assert!(futures_util::poll!(renewals.as_mut()).is_pending());
    let initial = w.speaker.renewals.load(SeqCst);
    for tick in 1..=3 {
        tokio::time::advance(keeper.renew_interval()).await;
        w.advance(20);
        assert!(futures_util::poll!(renewals.as_mut()).is_pending());
        assert_eq!(w.speaker.renewals.load(SeqCst), initial + tick);
    }
    assert_eq!(keeper.health().renew_until, Some(rule.expires_at));
    assert_eq!(w.speaker.all_adds(), 1);
    assert_eq!(w.speaker.all_deletes(), 0);
    assert_eq!(only(&w).await, rule);
}

/// ADR 036 §3: bulk withdrawal supersedes the detector's operation. Compare
/// the completion against the durable request while the delete is in flight.
async fn bulk_withdrawal_supersedes_the_detector_hold(db: Db) {
    let w = World::new(&db, |s| s.timers.unban_hold_seconds = 90);
    send(&w, ban("bulk")).await;
    let answer = send(&w, report("bulk", "unban")).await;
    assert_eq!(answer["status"], "unban_deferred");
    let held = only(&w).await;
    let deferred = held.deferred_by.unwrap().operation_id;
    let id = held.mitigation_id;
    let body = json!({"mitigation_ids":[id], "reason":"false positive"});
    w.speaker.block_deletes.store(true, SeqCst);
    let bulk = w.call("POST", "/v1/mitigations/withdraw", body);
    tokio::pin!(bulk);
    tokio::select! {
        _ = w.speaker.delete_entered.notified() => {}
        early = &mut bulk => panic!("bulk returned before delete: {early:?}"),
    }
    let pending = w.state.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    let request = &pending[0];
    assert_eq!(request.mitigation_id, id);
    assert_ne!(request.operation_id, deferred);
    assert_eq!(request.actor_type, "operator");
    assert_eq!(request.actor, "anonymous");
    assert_eq!(request.reason, "anonymous: false positive");
    w.speaker.release_delete.notify_one();
    let (status, answer) = bulk.await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["withdrawn"], 1);
    assert_eq!(answer["results"][0]["status"], "withdrawn");
    assert_eq!(answer["results"][0]["mitigation_id"], json!(id));
    let finished = only(&w).await;
    assert_eq!(finished.status, crate::domain::MitigationStatus::Withdrawn);
    assert_eq!(w.speaker.all_deletes(), 1);

    w.clock.set(held.expires_at + SignedDuration::from_secs(1));
    w.sweep().await;
    assert_eq!(only(&w).await, finished);
    assert_eq!(w.speaker.all_deletes(), 1);
    assert!(
        w.state
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
    let audit = w
        .state
        .repo
        .list_audit(&ListParams {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let mut completions = audit.iter().filter(|e| e.action == "withdraw");
    let entry = completions.next().unwrap();
    assert!(completions.next().is_none());
    assert_eq!(entry.actor_type.as_str(), "operator");
    assert_eq!(entry.actor_id.as_ref(), Some(&request.actor));
    assert_eq!(entry.details["reason"], request.reason);
    assert_eq!(entry.details["operation_id"], json!(request.operation_id));
    assert_eq!(entry.details["superseded_deferral"], json!(deferred));
}

mod both {
    stores!(
        expiry_during_pause_survives_resume,
        restart_keeps_pause_until_resume,
        paused_unban_spares_the_other_holder,
        paused_reban_preserves_deferred_withdrawal,
        temporary_exemption_during_pause_ends_renewal,
        observer_cannot_lengthen_the_enforced_step,
        restoring_enforcement_after_expiry_does_not_recreate,
        only_the_survivor_renews_after_partial_withdrawal,
        persisted_mode_end_survives_return_to_enforcement,
        replay_respects_operator_override_during_pause,
        bulk_withdrawal_supersedes_the_detector_hold,
    );
}
