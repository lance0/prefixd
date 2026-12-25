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
    assert_eq!(
        longer.unban_hold_requested_until,
        held.unban_hold_requested_until
    );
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

fn watched_source() -> (World, String) {
    let repo = Arc::new(MockRepository::new());
    let token = repo.mint_token_for_test(FNM, crate::domain::TokenScope::Ingest, Some(FNM));
    let w = World::new(&Db::Mock(repo), |s| {
        s.http.auth.mode = crate::config::AuthMode::Credentials;
        s.correlation
            .sources
            .get_mut(FNM)
            .unwrap()
            .heartbeat_interval_seconds = Some(60);
    });
    (w, token)
}

async fn post(w: &World, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = crate::api::create_test_router(w.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Silence is an operational incident, not a withdrawal or a TTL change.
#[tokio::test(start_paused = true)]
async fn detector_silence_leaves_the_active_rule_alone() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (w, token) = watched_source();
    let beat = post(&w, &token, "/v1/detectors/heartbeat", json!({})).await;
    assert!(beat.0.is_success(), "{beat:?}");
    let ban = post(&w, &token, "/v1/events", ban("live")).await;
    assert_eq!(ban.0, StatusCode::ACCEPTED, "{ban:?}");
    let before = only(&w).await;
    assert!(before.is_active());
    crate::scheduler::operations::seed_incident_evaluation(&w.state, true);
    let evaluator = crate::scheduler::run_incident_evaluator(w.state.clone());
    tokio::pin!(evaluator);
    let incident = async || {
        w.state
            .repo
            .open_operations_incidents(&w.state.settings.pop)
            .await
            .unwrap()
            .into_iter()
            .next()
    };
    assert!(futures_util::poll!(evaluator.as_mut()).is_pending());
    assert!(incident().await.is_none());
    w.advance(60);
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    assert!(futures_util::poll!(evaluator.as_mut()).is_pending());
    assert_eq!(incident().await.unwrap().causes, ["detector_silent"]);
    assert_eq!(only(&w).await, before);
    assert!(
        w.state
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(w.speaker.all_deletes(), 0);
    assert_eq!(w.speaker.inner.announced_count().await, 1);
}

/// None of these authenticated requests is an explicit detector beat.
#[tokio::test(start_paused = true)]
async fn reports_do_not_postpone_detector_silence() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (w, token) = watched_source();
    w.state
        .repo
        .insert_safelist("203.0.113.15/32", "test", None)
        .await
        .unwrap();
    let watch = || {
        w.state
            .detector_watches
            .snapshot(&w.state.fence)
            .1
            .pop()
            .unwrap()
    };
    assert_eq!(watch().liveness.as_str(), "waiting");
    let mut outgoing = ban_for("out", "203.0.113.30");
    outgoing["direction"] = json!("outgoing");
    outgoing["pps"] = json!(10);
    outgoing["bps"] = json!(10_000);
    outgoing["outgoing_pps"] = json!(100_000);
    outgoing["outgoing_bps"] = json!(100_000_000);
    let unban = report("end", "unban");
    for (body, code, outcome) in [
        (ban("live"), 202, "accepted"),
        (outgoing, 202, "outgoing_only"),
        (ban_for("refused", "203.0.113.15"), 422, "safelisted"),
        (ban("live"), 409, "duplicate_event"),
        (unban.clone(), 202, "withdrawn"),
        (unban, 202, "withdrawn"),
    ] {
        w.advance(8);
        tokio::time::advance(std::time::Duration::from_secs(8)).await;
        let (status, answer) = post(&w, &token, "/v1/events", body).await;
        assert_eq!(status.as_u16(), code, "{answer}");
        assert_eq!(answer[if code == 202 { "status" } else { "code" }], outcome);
        assert_eq!(watch().last_heartbeat_age_seconds, None, "{outcome}");
    }
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    assert_eq!(watch().liveness.as_str(), "waiting");
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    assert_eq!(watch().liveness.as_str(), "silent");
}

/// An ordinary delete has no admission revision. Deliver its saved payload
/// after retry and replacement, as a speaker can after a lost RPC reply.
async fn late_delete_of_the_old_rule_is_repaired(db: Db) {
    use crate::bgp::{FlowSpecReader, FlowSpecWriter};
    let w = World::new(&db, |_| {});
    let speaker = &w.speaker.inner;
    send(&w, ban("old")).await;
    let old = only(&w).await;
    w.speaker.withdraw_fault.store(1, SeqCst);
    let path = format!("/v1/mitigations/{}/withdraw", old.mitigation_id);
    let (status, answer) = w.call("POST", &path, json!({"reason":"done"})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let pending = w.state.repo.pending_withdrawals(None).await.unwrap();
    assert_eq!(pending.len(), 1);
    let delayed = pending[0].flowspec_rule().unwrap();
    assert_eq!(speaker.announced_count().await, 1);

    w.speaker.withdraw_fault.store(0, SeqCst);
    let scheduler = super::super::renewal_ticks::scheduler(&w);
    scheduler.reconcile().await.unwrap();
    assert_eq!(
        only(&w).await.status,
        crate::domain::MitigationStatus::Withdrawn
    );
    assert_eq!(speaker.announced_count().await, 0);

    w.advance(1);
    send(&w, ban("replacement")).await;
    let replacement = w.rules().await.pop().unwrap();
    assert_ne!(replacement.mitigation_id, old.mitigation_id);
    assert!(replacement.is_active());
    let installed = speaker.list_active().await.unwrap();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].nlri_hash(), delayed.nlri_hash());
    assert_eq!(installed[0].owner, delayed.owner);

    speaker.withdraw(&delayed, &w.turn()).await.unwrap();
    assert_eq!(speaker.announced_count().await, 0);
    assert_eq!(w.rules().await.last(), Some(&replacement));
    scheduler.reconcile().await.unwrap();
    assert_eq!(
        json!(speaker.list_active().await.unwrap()),
        json!(installed)
    );
    assert_eq!(w.rules().await.last(), Some(&replacement));
}

/// ADR 036: only an extension *after* deferral can cancel the hold.
async fn unban_shortens_an_earlier_operator_extension(db: Db) {
    let w = World::new(&db, |s| s.timers.unban_hold_seconds = 90);
    send(&w, ban("held")).await;
    let before = only(&w).await;
    let deadline = before.unban_hold_requested_until.unwrap();
    let path = format!("/v1/mitigations/{}/extend", before.mitigation_id);
    let (status, body) = w
        .call(
            "POST",
            &path,
            json!({"ttl_seconds":600,"reason":"still needed"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(only(&w).await.expires_at > before.expires_at);
    w.advance(10);
    assert_eq!(
        send(&w, report("held", "unban")).await["status"],
        "unban_deferred"
    );
    let held = only(&w).await;
    assert_eq!(held.expires_at, deadline);
    assert!(held.deferred_by.is_some());
    w.clock.set(deadline - SignedDuration::from_micros(1));
    w.sweep().await;
    assert_eq!(only(&w).await, held);
    assert_eq!(w.speaker.all_deletes(), 0);
    w.clock.set(deadline);
    w.sweep().await;
    assert_eq!(
        only(&w).await.status,
        crate::domain::MitigationStatus::Withdrawn
    );
    assert_eq!(w.speaker.all_deletes(), 1);
}

/// The playbook override takes effect on the next ban, never retroactively.
async fn reload_changes_only_later_ban_holds(db: Db) {
    let dir = config_dir();
    write_sources(&dir, &[FNM, "alertmanager"]);
    let w = World::in_dir(
        &db,
        Arc::new(ManualClock::new(now())),
        dir.path().into(),
        |s| s.timers.unban_hold_seconds = 90,
    );
    send(&w, ban("before")).await;
    let old = only(&w).await;
    let books = PLAYBOOKS.replace("name: flood", "name: flood\n    unban_hold_seconds: 30");
    std::fs::write(dir.path().join("playbooks.yaml"), books).unwrap();
    let (status, answer) = w.call("POST", "/v1/config/reload", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    w.advance(1);
    let other = "203.0.113.11";
    send(&w, ban_for("after", other)).await;
    let mut end = report("after", "unban");
    end["victim_ip"] = json!(other);
    for unban in [report("before", "unban"), end] {
        assert_eq!(send(&w, unban).await["status"], "unban_deferred");
    }
    let rules = w.rules().await;
    assert_eq!(rules[0].expires_at, old.unban_hold_requested_until.unwrap());
    assert_eq!(
        rules[1].expires_at,
        rules[1].created_at + SignedDuration::from_secs(30)
    );
    w.clock.set(rules[1].expires_at);
    w.sweep().await;
    let saved = w.rules().await;
    assert_eq!(saved[0], rules[0]);
    assert_eq!(saved[1].status, crate::domain::MitigationStatus::Withdrawn);
}

mod both {
    stores!(
        late_delete_of_the_old_rule_is_repaired,
        unban_shortens_an_earlier_operator_extension,
        reload_changes_only_later_ban_holds,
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
