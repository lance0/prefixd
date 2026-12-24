//! The event page shows live links, not admission history.
use super::*;

async fn page(w: &World, suffix: &str) -> Value {
    let (status, body) = w
        .call("GET", &format!("/v1/events{suffix}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 1);
    body
}

fn detail(rule: &crate::domain::Mitigation) -> Value {
    json!({"mitigation_id": rule.mitigation_id, "action_type": rule.action_type, "expires_at": rule.expires_at})
}

pub(super) async fn live_rules_show_distinct_deadlines(db: Db) {
    let w = World::new(&db, |_| {});
    w.event(pair("two")).await;
    let mut rules = w.rules().await;
    assert_eq!(rules.len(), 2);
    rules[1].expires_at -= SignedDuration::from_secs(20);
    w.state.repo.update_mitigation(&rules[1]).await.unwrap();
    let body = page(&w, "").await;
    let attack = &body["events"][0]["attack"];
    assert_eq!(attack["rule_expires_at"], json!(rules[1].expires_at));
    assert_eq!(
        attack["rules"],
        json!([detail(&rules[1]), detail(&rules[0])])
    );
}

pub(super) async fn live_rules_follow_shared_links_across_pages(db: Db) {
    let w = World::new(&db, |_| {});
    w.event(ban("first")).await;
    w.advance(5);
    assert_eq!(w.event(ban("second")).await.1["status"], "extended");
    let expected = json!([detail(&w.rules().await[0])]);
    let newest = page(&w, "?attack=all&limit=1").await;
    let cursor = newest["next_cursor"].as_str().unwrap();
    let older = page(&w, &format!("?attack=all&limit=1&cursor={cursor}")).await;
    for (body, id) in [(newest, "second"), (older, "first")] {
        let event = &body["events"][0];
        assert_eq!(event["external_event_id"], id);
        assert_eq!(event["attack"]["rules"], expected);
    }
}

pub(super) async fn live_rules_exclude_expired_before_sweep(db: Db) {
    let w = World::new(&db, |_| {});
    w.event(ban("expires")).await;
    w.advance(120);
    assert!(w.rules().await[0].is_active());
    let body = page(&w, "?attack=none").await;
    assert_eq!(body["events"][0]["attack"]["rules"], json!([]));
}

pub(super) async fn live_rules_exclude_pending_before_delete(db: Db) {
    let w = World::new(&db, |_| {});
    w.event(pair("waiting")).await;
    let rules = w.rules().await;
    let request = crate::domain::WithdrawalRequest::new(
        &rules[0],
        false,
        "system",
        "scheduler",
        "test".into(),
        true,
    )
    .unwrap();
    w.state.repo.begin_withdrawal(&request, None).await.unwrap();
    let body = page(&w, "?attack=some").await;
    assert_eq!(
        body["events"][0]["attack"]["rules"],
        json!([detail(&rules[1])])
    );
}

pub(super) async fn live_rules_include_unknown_answers(db: Db) {
    let w = World::new(&db, |_| {});
    db.fail_answers(true).await;
    w.event(ban("lost-answer")).await;
    db.fail_answers(false).await;
    w.settle().await;
    let body = page(&w, "?attack=unknown").await;
    assert_eq!(
        body["events"][0]["attack"]["rules"],
        json!([detail(&w.rules().await[0])])
    );
}

pub(super) async fn live_rules_include_dry_run(db: Db) {
    let w = World::new(&db, |s| s.mode = OperationMode::DryRun);
    w.event(ban("simulated")).await;
    let body = page(&w, "").await;
    assert_eq!(body["events"][0]["outcome"], "dry_run");
    assert_eq!(
        body["events"][0]["attack"]["rules"],
        json!([detail(&w.rules().await[0])])
    );
    assert_eq!(w.speaker.inner.mutation_calls(), 0);
}

pub(super) async fn live_rules_cap_details_not_count(db: Db) {
    use std::fmt::Write as _;
    let mut books = String::from(
        "playbooks:\n  - name: many\n    match: {vector: udp_amplification}\n    steps:\n      - ttl_seconds: 300\n        rules:\n",
    );
    for port in 1..=21 {
        writeln!(
            books,
            "          - {{match: {{src_ports: [{port}]}}, action: discard}}"
        )
        .unwrap();
    }
    let w = World::with_playbooks(&db, &books, |s| {
        alerting(s);
        s.quotas.max_active_per_customer = 30;
        s.guardrails.max_lifetime_seconds = Some(300);
    });
    w.event(pair("many")).await;
    let mut rules = w.rules().await;
    assert_eq!(rules.len(), 21);
    rules.sort_by_key(|r| r.mitigation_id);
    let body = page(&w, "?attack=all").await;
    let attack = &body["events"][0]["attack"];
    assert_eq!(attack["rules_live"], 21);
    assert_eq!(
        attack["rules"],
        json!(rules[..20].iter().map(detail).collect::<Vec<_>>())
    );
    let mut window = AttackWindow::default();
    w.advance(150);
    for (batch, remaining) in rules.chunks(8).zip([13, 5, 0]) {
        w.pass(&mut window).await;
        let alerts = w.attack_alerts().await;
        assert_eq!(alerts.len(), batch.len());
        for (alert, rule) in alerts.iter().zip(batch) {
            assert_eq!(alert.event_type, AlertEventType::AttackEnding);
            assert_eq!(alert.mitigation_id, Some(rule.mitigation_id.to_string()));
            if remaining == 0 {
                assert!(!alert.message.contains("more rules"));
            } else {
                assert!(alert.message.contains(&format!("{remaining} more rules")));
            }
        }
    }
    w.pass(&mut window).await;
    assert!(w.attack_alerts().await.is_empty());
}
