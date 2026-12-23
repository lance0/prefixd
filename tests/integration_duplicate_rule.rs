//! Equal match intents from one amplification step admit one rule on PostgreSQL.
//! Preview, real bans and observing playbooks share the same deduplication.
mod common;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use common::TestContext;
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::{FlowSpecReader, MockAnnouncer},
    config::{OperationMode, Playbooks, Settings},
    db::{ListParams, MitigationListParams},
    domain::Mitigation,
    observability::AuditEntry,
};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Arc};
use tower::ServiceExt;
use uuid::Uuid;
const SOURCE: &str = "dup-probe";
const HOST: &str = "203.0.113.10";
const PREFIX: &str = "203.0.113.0/24";
const HOST_DIFFERENT_ACTIONS: &str = "playbooks: [{name: dup_different_actions, match: {vector: udp_amplification}, steps: [{ttl_seconds: 300, rules: [{match: {src_ports: [53]}, action: discard}, {match: {src_ports: from_event}, action: police, rate_bps: 20000000}]}]}]";
const HOST_FROM_EVENT_TWICE: &str = "playbooks: [{name: dup_from_event_twice, match: {vector: udp_amplification}, steps: [{ttl_seconds: 300, rules: [{match: {src_ports: from_event}, action: discard}, {match: {src_ports: from_event}, action: discard}]}]}]";
const PREFIX_DUPLICATE: &str = "playbooks: [{name: dup_prefix, match: {vector: udp_amplification, scope: prefix}, steps: [{ttl_seconds: 300, rules: [{match: {src_ports: [17, 19, 53, 111, 123]}, action: police, rate_bps: 20000000}, {match: {src_ports: from_event}, action: police, rate_bps: 20000000}]}]}]";
const PARITY_BOOKS: &str = "playbooks: [\
    {name: observed_dup, mode: observe, match: {vector: udp_amplification}, steps: [{ttl_seconds: 300, rules: [{match: {src_ports: [53]}, action: discard}, {match: {src_ports: from_event}, action: police, rate_bps: 20000000}]}]}, \
    {name: real_dup, match: {vector: udp_amplification}, steps: [{ttl_seconds: 300, rules: [{match: {src_ports: [53]}, action: discard}, {match: {src_ports: from_event}, action: police, rate_bps: 20000000}]}]}]";
fn event(event_id: &str, victim_ip: &str, src_ports: &[u16]) -> Value {
    json!({
        "event_id": event_id, "timestamp": jiff::Timestamp::now(), "source": SOURCE,
        "victim_ip": victim_ip, "vector": "udp_amplification", "top_dst_ports": [40123],
        "top_src_ports": src_ports, "confidence": 0.9,
    })
}
async fn build_state(
    ctx: &TestContext,
    pop: &str,
    yaml: &str,
    tweak: impl FnOnce(&mut Settings),
) -> (Arc<AppState>, Arc<MockAnnouncer>) {
    let mut settings = common::test_settings();
    settings.pop = pop.to_string();
    settings.mode = OperationMode::Enforced;
    settings.storage.connection_string = ctx.state.settings.storage.connection_string.clone();
    tweak(&mut settings);
    let playbooks = Playbooks::from_yaml(yaml).expect("fixture playbooks");
    let speaker = Arc::new(MockAnnouncer::new());
    let state = AppState::new(
        settings,
        common::test_inventory(),
        playbooks,
        ctx.repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .expect("fixture state");
    (state, speaker)
}
async fn post_path(state: Arc<AppState>, path: &str, body: &Value) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = create_test_router(state).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}
async fn post_event(state: Arc<AppState>, body: &Value) -> (StatusCode, Value) {
    post_path(state, "/v1/events", body).await
}
fn only_rule(body: &Value) -> Value {
    let rules = body["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "{body}");
    rules[0].clone()
}
fn assert_rule(body: &Value, outcome: &str, ports: &[u16]) -> Value {
    let rule = only_rule(body);
    assert_eq!(rule["outcome"], json!(outcome), "{body}");
    assert_eq!(rule["action_type"], json!("police"), "{body}");
    assert_eq!(rule["rate_bps"], json!(20_000_000), "{body}");
    assert_eq!(rule["scope"]["src_ports"], json!(ports), "{body}");
    assert!(rule["code"].is_null(), "{body}");
    rule
}
async fn saved_rules(ctx: &TestContext, victim_ip: &str) -> Vec<Mitigation> {
    let params = MitigationListParams {
        limit: 100,
        ..Default::default()
    };
    ctx.repo
        .list_mitigations(None, None, Some(victim_ip), None, &params)
        .await
        .unwrap()
}
async fn one_saved(ctx: &TestContext, victim_ip: &str) -> Mitigation {
    let rows = saved_rules(ctx, victim_ip).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows.into_iter().next().unwrap()
}
async fn audits(ctx: &TestContext) -> Vec<AuditEntry> {
    let params = ListParams {
        limit: 1000,
        ..Default::default()
    };
    ctx.repo.list_audit(&params).await.unwrap()
}
async fn new_audits(ctx: &TestContext, before: &[AuditEntry]) -> Vec<AuditEntry> {
    let ids: HashSet<Uuid> = before.iter().map(|e| e.audit_id).collect();
    let mut after = audits(ctx).await;
    after.retain(|e| !ids.contains(&e.audit_id));
    after
}
fn assert_created_audits(created: &[AuditEntry], count: usize, reason: &str) {
    assert_eq!(created.len(), count, "{created:?}");
    for entry in created {
        assert_eq!(entry.action, "create");
        assert!(entry.details["reason"].as_str().unwrap().contains(reason));
    }
}
#[tokio::test]
async fn preview_real_ban_and_observing_playbook_agree_on_equal_rules() {
    let ctx = TestContext::new().await;
    let (state, speaker) = build_state(&ctx, "probe-parity", PARITY_BOOKS, |_| {}).await;
    let sample = json!({
        "event": {"source": SOURCE, "victim_ip": HOST, "vector": "udp_amplification",
            "top_dst_ports": [40123], "top_src_ports": [53], "confidence": 0.9},
        "policy": {"kind": "loaded"},
    });
    let (status, preview) = post_path(state.clone(), "/v1/events/preview", &sample).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let policy = &preview["policy"];
    assert_eq!(policy["status"], json!("selected"), "{preview}");
    assert_eq!(policy["code"], Value::Null, "{preview}");
    let preview_rule = only_rule(policy);
    assert_eq!(
        preview_rule["match_criteria"]["src_ports"],
        json!([53]),
        "{preview}"
    );
    let observed = policy["observed"].as_array().unwrap();
    assert_eq!(observed.len(), 1, "{preview}");
    assert_eq!(observed[0]["playbook"], json!("observed_dup"), "{preview}");
    assert_eq!(observed[0]["status"], json!("selected"), "{preview}");
    let observed_rule = only_rule(&observed[0]);
    for rule in [&preview_rule, &observed_rule] {
        assert_eq!(rule["action_type"], json!("police"), "{preview}");
        assert_eq!(rule["rate_bps"], json!(20_000_000), "{preview}");
        assert_eq!(rule["selection"]["rule_index"], json!(1), "{preview}");
    }
    let (status, response) = post_event(state, &event("parity-create", HOST, &[53])).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(response["warning"], Value::Null, "{response}");
    assert_rule(&response, "created", &[53]);
    assert_eq!(speaker.announced_count().await, 1);
    assert_eq!(ctx.repo.count_active_global().await.unwrap(), 1);
    let id: Uuid = response["mitigation_id"].as_str().unwrap().parse().unwrap();
    let row = ctx.repo.get_mitigation(id).await.unwrap().unwrap();
    let selection = serde_json::to_value(&row.policy_record().unwrap().selection).unwrap();
    assert_eq!(preview_rule["selection"], selection);
    let mut observed_selection = selection.clone();
    observed_selection["playbook"] = json!("observed_dup");
    assert_eq!(observed_rule["selection"], observed_selection);
}
#[tokio::test]
async fn a_ban_makes_one_rule_and_a_repeat_extends_it() {
    let ctx = TestContext::new().await;
    let (state, speaker) = build_state(&ctx, "probe-repeat", HOST_DIFFERENT_ACTIONS, |_| {}).await;
    let before = audits(&ctx).await;
    let mutations = speaker.mutation_calls();
    let (status, first) = post_event(state.clone(), &event("repeat-1", HOST, &[53])).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    assert!(first["warning"].is_null(), "{first}");
    assert_rule(&first, "created", &[53]);
    let id = first["mitigation_id"].clone();
    assert_eq!(speaker.mutation_calls() - mutations, 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    let first_row = one_saved(&ctx, HOST).await;
    assert_created_audits(&new_audits(&ctx, &before).await, 1, "rule 1");
    let before = audits(&ctx).await;
    let mutations = speaker.mutation_calls();
    let (status, second) = post_event(state, &event("repeat-2", HOST, &[53])).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{second}");
    assert_eq!(second["status"], json!("extended"), "{second}");
    assert!(second["warning"].is_null(), "{second}");
    assert_rule(&second, "extended", &[53]);
    assert_eq!(second["mitigation_id"], id, "{second}");
    assert_eq!(speaker.mutation_calls() - mutations, 0);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    let second_row = one_saved(&ctx, HOST).await;
    assert_eq!(second_row.mitigation_id, first_row.mitigation_id);
    assert!(second_row.expires_at > first_row.expires_at);
    assert!(new_audits(&ctx, &before).await.is_empty());
}
#[tokio::test]
async fn repeated_rules_share_one_set_of_chunks() {
    let ctx = TestContext::new().await;
    let (state, speaker) = build_state(&ctx, "probe-chunks", HOST_FROM_EVENT_TWICE, |s| {
        s.guardrails.max_ports = 8;
    })
    .await;
    let before = audits(&ctx).await;
    let mutations = speaker.mutation_calls();
    let ports = [17, 19, 53, 111, 123, 137, 161, 389, 427, 520];
    let (status, response) = post_event(state, &event("chunks-create", HOST, &ports)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert!(response["warning"].is_null(), "{response}");
    let rules = response["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2, "{response}");
    let chunk = json!([17, 19, 53, 111, 123, 137, 161, 389]);
    assert_eq!(rules[0]["scope"]["src_ports"], chunk, "{response}");
    assert_eq!(
        rules[1]["scope"]["src_ports"],
        json!([427, 520]),
        "{response}"
    );
    for rule in rules {
        assert_eq!(rule["outcome"], json!("created"), "{rule}");
        assert!(rule["code"].is_null(), "{rule}");
    }
    assert_eq!(saved_rules(&ctx, HOST).await.len(), 2);
    assert_eq!(speaker.mutation_calls() - mutations, 2);
    assert_eq!(speaker.list_active().await.unwrap().len(), 2);
    assert_created_audits(&new_audits(&ctx, &before).await, 2, "rule 0");
}
#[tokio::test]
async fn a_prefix_event_with_equal_rules_admits_one_rule() {
    let ctx = TestContext::new().await;
    let (state, speaker) = build_state(&ctx, "probe-prefix", PREFIX_DUPLICATE, |s| {
        s.guardrails.allow_detector_prefix = true;
        s.guardrails.detector_prefix_sources = vec![SOURCE.to_string()];
        s.guardrails.dst_prefix_minlen = 24;
        s.guardrails.dst_prefix_maxlen = 32;
        s.guardrails.max_ports = 5;
    })
    .await;
    let before = audits(&ctx).await;
    let mutations = speaker.mutation_calls();
    let (status, response) = post_event(state, &event("prefix-create", PREFIX, &[53])).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert!(response["warning"].is_null(), "{response}");
    assert_rule(&response, "created", &[17, 19, 53, 111, 123]);
    one_saved(&ctx, PREFIX).await;
    assert_eq!(speaker.mutation_calls() - mutations, 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    assert_created_audits(&new_audits(&ctx, &before).await, 1, "rule 1");
}
