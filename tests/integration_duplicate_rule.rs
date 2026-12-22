//! Equal match intents from one amplification step admit one rule on PostgreSQL.
//! Preview, real bans and observing playbooks share the same deduplication.

mod common;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::{FlowSpecMatchSupport, FlowSpecReader, MockAnnouncer},
    config::{OperationMode, Playbooks, Settings},
    db::{ListParams, MitigationListParams},
    observability::metrics::gather_metrics,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fmt::Debug,
    sync::Arc,
};
use tower::ServiceExt;
use uuid::Uuid;

static METRICS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SOURCE: &str = "dup-probe";

const HOST_SAME_ACTION: &str = r#"
playbooks:
  - name: dup_same_action
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: [53] }
            action: discard
          - match: { src_ports: from_event }
            action: discard
"#;

const HOST_DIFFERENT_ACTIONS: &str = r#"
playbooks:
  - name: dup_different_actions
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: [53] }
            action: discard
          - match: { src_ports: from_event }
            action: police
            rate_bps: 20000000
"#;

const HOST_FIXED_REVERSED: &str = r#"
playbooks:
  - name: dup_fixed_reversed
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: [53, 123] }
            action: discard
          - match: { src_ports: [123, 53] }
            action: discard
"#;

const HOST_FROM_EVENT_TWICE: &str = r#"
playbooks:
  - name: dup_from_event_twice
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: from_event }
            action: discard
          - match: { src_ports: from_event }
            action: discard
"#;

const PREFIX_DUPLICATE: &str = r#"
playbooks:
  - name: dup_prefix
    match: { vector: udp_amplification, scope: prefix }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: [17, 19, 53, 111, 123] }
            action: police
            rate_bps: 20000000
          - match: { src_ports: from_event }
            action: police
            rate_bps: 20000000
"#;

const PARITY_BOOKS: &str = r#"
playbooks:
  - name: observed_dup
    mode: observe
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: [53] }
            action: discard
          - match: { src_ports: from_event }
            action: police
            rate_bps: 20000000
  - name: real_dup
    match: { vector: udp_amplification }
    steps:
      - ttl_seconds: 300
        rules:
          - match: { src_ports: [53] }
            action: discard
          - match: { src_ports: from_event }
            action: police
            rate_bps: 20000000
"#;

const METRIC_PREFIXES: &[&str] = &[
    "prefixd_events_ingested_total",
    "prefixd_events_rejected_total",
    "prefixd_mitigations_created_total",
    "prefixd_announcements_total",
    "prefixd_guardrail_rejections_total",
    "prefixd_event_rule_quota_rejections_total",
    "prefixd_http_requests_total",
];

fn metrics_snapshot() -> BTreeMap<String, f64> {
    let text = gather_metrics();
    let mut snapshot = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw)) = line.rsplit_once(' ') else {
            continue;
        };
        if !METRIC_PREFIXES.iter().any(|prefix| key.starts_with(prefix)) {
            continue;
        }
        if let Ok(value) = raw.parse::<f64>() {
            snapshot.insert(key.to_string(), value);
        }
    }
    snapshot
}

fn metrics_delta(
    before: &BTreeMap<String, f64>,
    after: &BTreeMap<String, f64>,
) -> Vec<(String, f64)> {
    let mut keys: HashSet<&str> = before.keys().map(String::as_str).collect();
    keys.extend(after.keys().map(String::as_str));
    let mut changed: Vec<(String, f64)> = keys
        .into_iter()
        .filter_map(|key| {
            let old = before.get(key).copied().unwrap_or(0.0);
            let new = after.get(key).copied().unwrap_or(0.0);
            (new != old).then(|| (key.to_string(), new - old))
        })
        .collect();
    changed.sort_by(|left, right| left.0.cmp(&right.0));
    changed
}

async fn audit_ids(ctx: &common::TestContext) -> HashSet<Uuid> {
    ctx.repo
        .list_audit(&ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.audit_id)
        .collect()
}

async fn audit_since(ctx: &common::TestContext, before: &HashSet<Uuid>) -> Vec<Value> {
    let mut entries: Vec<_> = ctx
        .repo
        .list_audit(&ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| !before.contains(&entry.audit_id))
        .collect();
    entries.sort_by_key(|entry| (entry.timestamp, entry.audit_id));
    entries
        .into_iter()
        .map(|entry| {
            json!({
                "action": entry.action,
                "actor_type": entry.actor_type.as_str(),
                "target_type": entry.target_type,
                "target_id": entry.target_id,
                "details_scope": entry.details.get("scope"),
                "details_action_type": entry.details.get("action_type"),
                "details_reason": entry.details.get("reason"),
            })
        })
        .collect()
}

async fn saved_rules(ctx: &common::TestContext, pop: &str, victim_ip: &str) -> Vec<Value> {
    let params = MitigationListParams {
        pop: Some(pop.to_string()),
        limit: 100,
        ..Default::default()
    };
    let mut rows = ctx
        .repo
        .list_mitigations(None, None, Some(victim_ip), None, &params)
        .await
        .unwrap();
    rows.sort_by_key(|row| (row.created_at, row.mitigation_id));
    rows.into_iter()
        .map(|row| {
            json!({
                "mitigation_id": row.mitigation_id,
                "scope_hash": row.scope_hash,
                "action_type": row.action_type,
                "rate_bps": row.action_params.rate_bps,
                "src_ports": row.match_criteria.src_ports,
                "dst_prefix": row.match_criteria.dst_prefix,
                "protocol": row.match_criteria.protocol,
                "status": row.status.as_str(),
                "triggering_event_id": row.triggering_event_id,
                "last_event_id": row.last_event_id,
                "expires_at": row.expires_at,
            })
        })
        .collect()
}

async fn build_state(
    ctx: &common::TestContext,
    pop: &str,
    playbooks_yaml: &str,
    tweak: impl FnOnce(&mut Settings),
) -> (Arc<AppState>, Arc<MockAnnouncer>) {
    let mut settings = common::test_settings();
    settings.pop = pop.to_string();
    settings.mode = OperationMode::Enforced;
    settings.storage.connection_string = ctx.state.settings.storage.connection_string.clone();
    settings.guardrails.allow_fragment_match = true;
    settings.guardrails.allow_packet_length_match = true;
    tweak(&mut settings);
    let playbooks = Playbooks::from_yaml(playbooks_yaml).expect("fixture playbooks must load");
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
    let response = create_test_router(state)
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
        json!({
            "non_json_body": String::from_utf8_lossy(&bytes),
            "parse_error": error.to_string(),
        })
    });
    (status, value)
}

async fn post(state: Arc<AppState>, body: Value) -> (StatusCode, Value) {
    post_path(state, "/v1/events", &body).await
}

fn host_event(event_id: &str, victim_ip: &str, src_ports: &[u16]) -> Value {
    json!({
        "event_id": event_id,
        "timestamp": chrono::Utc::now(),
        "source": SOURCE,
        "victim_ip": victim_ip,
        "vector": "udp_amplification",
        "top_dst_ports": [40123],
        "top_src_ports": src_ports,
        "confidence": 0.9,
    })
}

fn prefix_event(event_id: &str, src_ports: &[u16]) -> Value {
    json!({
        "event_id": event_id,
        "timestamp": chrono::Utc::now(),
        "source": SOURCE,
        "victim_ip": "203.0.113.0/24",
        "vector": "udp_amplification",
        "top_dst_ports": [40123],
        "top_src_ports": src_ports,
        "confidence": 0.9,
    })
}

#[derive(Debug)]
struct Step {
    status: StatusCode,
    body: Value,
    saved_rules: Vec<Value>,
    announcements_sent_delta: usize,
    active_speaker_rules: Vec<Value>,
    audit_entries: Vec<Value>,
    metrics_delta: Vec<(String, f64)>,
}

async fn run_events(
    ctx: &common::TestContext,
    pop: &str,
    playbooks_yaml: &str,
    tweak: impl FnOnce(&mut Settings),
    events: Vec<Value>,
) -> Vec<Step> {
    let (state, speaker) = build_state(ctx, pop, playbooks_yaml, tweak).await;
    let victim_ip = events[0]["victim_ip"].as_str().unwrap().to_string();
    let mut steps = Vec::new();
    for event in events {
        let before_metrics = metrics_snapshot();
        let before_audit = audit_ids(ctx).await;
        let before_mutations = speaker.mutation_calls();
        let (status, body) = post(state.clone(), event).await;
        let delta_metrics = metrics_delta(&before_metrics, &metrics_snapshot());
        let new_audits = audit_since(ctx, &before_audit).await;
        let rows = saved_rules(ctx, pop, &victim_ip).await;
        let active_rules: Vec<Value> = speaker
            .list_active()
            .await
            .unwrap()
            .iter()
            .map(|rule| serde_json::to_value(rule).unwrap())
            .collect();
        let mutations = speaker.mutation_calls() - before_mutations;
        steps.push(Step {
            status,
            body,
            saved_rules: rows,
            announcements_sent_delta: mutations,
            active_speaker_rules: active_rules,
            audit_entries: new_audits,
            metrics_delta: delta_metrics,
        });
    }
    steps
}

fn expect(
    failures: &mut Vec<String>,
    label: &str,
    condition: bool,
    detail: impl FnOnce() -> String,
) {
    if !condition {
        failures.push(format!("{label}: {}", detail()));
    }
}

fn expect_eq<T: PartialEq + Debug + serde::Serialize>(
    failures: &mut Vec<String>,
    label: &str,
    actual: impl Into<Value>,
    expected: T,
) {
    let actual = actual.into();
    let expected = serde_json::to_value(expected).unwrap();
    expect(failures, label, actual == expected, || {
        format!("expected {expected}, got {actual}")
    });
}

fn rule_list(step: &Step) -> Vec<Value> {
    step.body["rules"].as_array().cloned().unwrap_or_default()
}

struct ExpectedRule<'a> {
    outcome: &'a str,
    action: &'a str,
    rate: Option<u64>,
    src_ports: &'a [u16],
    reason_part: &'a str,
}

fn check_single_rule(
    failures: &mut Vec<String>,
    label: &str,
    step: &Step,
    expected: ExpectedRule<'_>,
) {
    let ExpectedRule {
        outcome: expected_outcome,
        action: expected_action,
        rate: expected_rate,
        src_ports: expected_src_ports,
        reason_part: expected_reason_part,
    } = expected;
    expect(
        failures,
        &format!("{label}/status"),
        step.status == StatusCode::ACCEPTED,
        || format!("expected 202, got {}: {}", step.status, step.body),
    );
    expect(
        failures,
        &format!("{label}/body.status"),
        step.body["status"]
            == json!(if expected_outcome == "created" {
                "accepted"
            } else {
                "extended"
            }),
        || format!("body: {}", step.body),
    );
    expect(
        failures,
        &format!("{label}/warning"),
        step.body["warning"].is_null(),
        || format!("unexpected partial warning in body: {}", step.body),
    );
    let rules = rule_list(step);
    expect(
        failures,
        &format!("{label}/rules.len"),
        rules.len() == 1,
        || {
            format!(
                "expected one admitted rule, got rules: {rules:?}; body: {}",
                step.body
            )
        },
    );
    if let Some(rule) = rules.first() {
        expect(
            failures,
            &format!("{label}/rule.outcome"),
            rule["outcome"] == json!(expected_outcome),
            || format!("expected {expected_outcome}, got {rule}"),
        );
        expect(
            failures,
            &format!("{label}/rule.action"),
            rule["action_type"] == json!(expected_action),
            || format!("expected action {expected_action}, got {rule}"),
        );
        expect(
            failures,
            &format!("{label}/rule.rate"),
            rule.get("rate_bps").and_then(Value::as_u64) == expected_rate
                || (expected_rate.is_none() && rule["rate_bps"].is_null()),
            || format!("expected rate {expected_rate:?}, got {rule}"),
        );
        expect_eq(
            failures,
            &format!("{label}/rule.src_ports"),
            rule["scope"]["src_ports"].clone(),
            expected_src_ports,
        );
        expect(
            failures,
            &format!("{label}/rule.code"),
            rule["code"].is_null(),
            || format!("rejected/error code in rule: {rule}"),
        );
        expect(
            failures,
            &format!("{label}/rule.mitigation_id"),
            rule["mitigation_id"].is_string(),
            || format!("missing mitigation_id: {rule}"),
        );
    }
    expect(
        failures,
        &format!("{label}/body.mitigation_ids.len"),
        step.body["mitigation_ids"].as_array().map_or(0, Vec::len) == 1,
        || format!("expected one mitigation id, got {}", step.body),
    );
    expect(
        failures,
        &format!("{label}/saved_rules.len"),
        step.saved_rules.len() == 1,
        || format!("expected one saved rule, got {:?}", step.saved_rules),
    );
    if let Some(row) = step.saved_rules.first() {
        expect(
            failures,
            &format!("{label}/saved.action"),
            row["action_type"] == json!(expected_action),
            || format!("saved row: {row}"),
        );
        expect(
            failures,
            &format!("{label}/saved.rate"),
            row["rate_bps"].as_u64() == expected_rate,
            || format!("saved row: {row}"),
        );
        expect_eq(
            failures,
            &format!("{label}/saved.src_ports"),
            row["src_ports"].clone(),
            expected_src_ports,
        );
        expect(
            failures,
            &format!("{label}/saved.status"),
            row["status"] == json!("active"),
            || format!("saved row: {row}"),
        );
    }
    expect(
        failures,
        &format!("{label}/active_speaker"),
        step.active_speaker_rules.len() == 1,
        || format!("active speaker rules: {:?}", step.active_speaker_rules),
    );
    if expected_outcome == "created" {
        expect(
            failures,
            &format!("{label}/audit"),
            step.audit_entries.len() == 1
                && step.audit_entries[0]["action"] == json!("create")
                && step.audit_entries[0]["details_action_type"] == json!(expected_action)
                && step.audit_entries[0]["details_reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains(expected_reason_part)),
            || format!("audit entries: {:?}", step.audit_entries),
        );
        expect(
            failures,
            &format!("{label}/announcements"),
            step.announcements_sent_delta == 1,
            || {
                format!(
                    "expected 1 announcement, got {}",
                    step.announcements_sent_delta
                )
            },
        );
    }
}

fn metric_value(step: &Step, key: &str) -> f64 {
    step.metrics_delta
        .iter()
        .find(|(metric, _)| metric == key)
        .map_or(0.0, |(_, delta)| *delta)
}

fn check_created_metrics(
    failures: &mut Vec<String>,
    label: &str,
    step: &Step,
    expected_action: &str,
    pop: &str,
    expected_created: f64,
    expected_announcements: f64,
) {
    expect(
        failures,
        &format!("{label}/metric.events"),
        metric_value(
            step,
            "prefixd_events_ingested_total{source=\"dup-probe\",vector=\"udp_amplification\"}",
        ) == 1.0,
        || format!("metrics: {:?}", step.metrics_delta),
    );
    expect(
        failures,
        &format!("{label}/metric.http"),
        metric_value(
            step,
            "prefixd_http_requests_total{method=\"POST\",route=\"/v1/events\",status_class=\"2xx\"}",
        ) == 1.0,
        || format!("metrics: {:?}", step.metrics_delta),
    );
    expect(
        failures,
        &format!("{label}/metric.created"),
        metric_value(
            step,
            &format!(
                "prefixd_mitigations_created_total{{action_type=\"{expected_action}\",pop=\"{pop}\"}}"
            ),
        ) == expected_created,
        || format!("metrics: {:?}", step.metrics_delta),
    );
    expect(
        failures,
        &format!("{label}/metric.announcements"),
        metric_value(
            step,
            "prefixd_announcements_total{backend=\"mock\",status=\"announced\"}",
        ) == expected_announcements,
        || format!("metrics: {:?}", step.metrics_delta),
    );
    expect(
        failures,
        &format!("{label}/metric.no_guardrail_or_rejection"),
        step.metrics_delta.iter().all(|(metric, _)| {
            !metric.starts_with("prefixd_guardrail_rejections_total")
                && !metric.starts_with("prefixd_event_rule_quota_rejections_total")
                && !metric.starts_with("prefixd_events_rejected_total")
        }),
        || format!("metrics: {:?}", step.metrics_delta),
    );
}

fn check_repeat_metrics(failures: &mut Vec<String>, label: &str, step: &Step) {
    expect(
        failures,
        &format!("{label}/metric.delta"),
        step.metrics_delta
            == vec![
                (
                    "prefixd_events_ingested_total{source=\"dup-probe\",vector=\"udp_amplification\"}"
                        .to_string(),
                    1.0,
                ),
                (
                    "prefixd_http_requests_total{method=\"POST\",route=\"/v1/events\",status_class=\"2xx\"}"
                        .to_string(),
                    1.0,
                ),
            ],
        || format!("metrics: {:?}", step.metrics_delta),
    );
}

fn check_extended_same_id(
    failures: &mut Vec<String>,
    label: &str,
    before: &Step,
    after: &Step,
    expected_action: &str,
) {
    let before_id = before.body["mitigation_id"].clone();
    expect(
        failures,
        &format!("{label}/same_id"),
        after.body["mitigation_id"] == before_id
            && after.body["mitigation_ids"] == json!([before_id]),
        || format!("before: {} after: {}", before.body, after.body),
    );
    expect(
        failures,
        &format!("{label}/last_event"),
        after.saved_rules[0]["last_event_id"] == json!(after.body["event_id"]),
        || format!("saved: {:?} body: {}", after.saved_rules, after.body),
    );
    expect(
        failures,
        &format!("{label}/expires_extended"),
        after.saved_rules[0]["expires_at"]
            .as_str()
            .zip(before.saved_rules[0]["expires_at"].as_str())
            .is_some_and(|(after, before)| after > before),
        || {
            format!(
                "before: {:?} after: {:?}",
                before.saved_rules, after.saved_rules
            )
        },
    );
    expect(
        failures,
        &format!("{label}/observer_announcements"),
        after.announcements_sent_delta == 0,
        || format!("announcements delta: {}", after.announcements_sent_delta),
    );
    expect(
        failures,
        &format!("{label}/audit"),
        after.audit_entries.is_empty(),
        || format!("unexpected audit entries: {:?}", after.audit_entries),
    );
    expect(
        failures,
        &format!("{label}/extended.action"),
        after.saved_rules[0]["action_type"] == json!(expected_action),
        || format!("saved: {:?}", after.saved_rules),
    );
}

#[tokio::test]
async fn duplicate_rules_admit_one_rule_on_postgres() {
    let _metrics = METRICS_LOCK.lock().await;
    let ctx = common::TestContext::new().await;
    let mut failures = Vec::new();

    // Same action in both rules: ranked from_event copy wins today.
    let steps = run_events(
        &ctx,
        "probe-same",
        HOST_SAME_ACTION,
        |_| {},
        vec![host_event("same-create", "203.0.113.10", &[53])],
    )
    .await;
    check_single_rule(
        &mut failures,
        "same_create",
        &steps[0],
        ExpectedRule {
            outcome: "created",
            action: "discard",
            rate: None,
            src_ports: &[53],
            reason_part: "rule 1",
        },
    );
    check_created_metrics(
        &mut failures,
        "same_create",
        &steps[0],
        "discard",
        "probe-same",
        1.0,
        1.0,
    );

    // Different actions: today's winner is the ranked from_event police rule.
    let steps = run_events(
        &ctx,
        "probe-diff",
        HOST_DIFFERENT_ACTIONS,
        |_| {},
        vec![host_event("diff-create", "203.0.113.10", &[53])],
    )
    .await;
    check_single_rule(
        &mut failures,
        "different_actions",
        &steps[0],
        ExpectedRule {
            outcome: "created",
            action: "police",
            rate: Some(20_000_000),
            src_ports: &[53],
            reason_part: "rule 1",
        },
    );
    check_created_metrics(
        &mut failures,
        "different_actions",
        &steps[0],
        "police",
        "probe-diff",
        1.0,
        1.0,
    );

    // Same-action repeat: one extension, one rule.
    let steps = run_events(
        &ctx,
        "probe-same-repeat",
        HOST_SAME_ACTION,
        |_| {},
        vec![
            host_event("same-repeat-1", "203.0.113.10", &[53]),
            host_event("same-repeat-2", "203.0.113.10", &[53]),
        ],
    )
    .await;
    check_single_rule(
        &mut failures,
        "same_repeat_1",
        &steps[0],
        ExpectedRule {
            outcome: "created",
            action: "discard",
            rate: None,
            src_ports: &[53],
            reason_part: "rule 1",
        },
    );
    check_single_rule(
        &mut failures,
        "same_repeat_2",
        &steps[1],
        ExpectedRule {
            outcome: "extended",
            action: "discard",
            rate: None,
            src_ports: &[53],
            reason_part: "rule 1",
        },
    );
    check_extended_same_id(
        &mut failures,
        "same_repeat",
        &steps[0],
        &steps[1],
        "discard",
    );
    check_repeat_metrics(&mut failures, "same_repeat", &steps[1]);

    // Different-action repeat: the police winner stays the one rule.
    let steps = run_events(
        &ctx,
        "probe-diff-repeat",
        HOST_DIFFERENT_ACTIONS,
        |_| {},
        vec![
            host_event("diff-repeat-1", "203.0.113.10", &[53]),
            host_event("diff-repeat-2", "203.0.113.10", &[53]),
        ],
    )
    .await;
    check_single_rule(
        &mut failures,
        "diff_repeat_1",
        &steps[0],
        ExpectedRule {
            outcome: "created",
            action: "police",
            rate: Some(20_000_000),
            src_ports: &[53],
            reason_part: "rule 1",
        },
    );
    check_single_rule(
        &mut failures,
        "diff_repeat_2",
        &steps[1],
        ExpectedRule {
            outcome: "extended",
            action: "police",
            rate: Some(20_000_000),
            src_ports: &[53],
            reason_part: "rule 1",
        },
    );
    check_extended_same_id(&mut failures, "diff_repeat", &steps[0], &steps[1], "police");
    check_repeat_metrics(&mut failures, "diff_repeat", &steps[1]);

    // Static lists equal after canonicalization: rule 0 wins.
    let steps = run_events(
        &ctx,
        "probe-fixed",
        HOST_FIXED_REVERSED,
        |_| {},
        vec![host_event("fixed-create", "203.0.113.10", &[123, 53])],
    )
    .await;
    check_single_rule(
        &mut failures,
        "fixed_reversed",
        &steps[0],
        ExpectedRule {
            outcome: "created",
            action: "discard",
            rate: None,
            src_ports: &[53, 123],
            reason_part: "rule 0",
        },
    );
    check_created_metrics(
        &mut failures,
        "fixed_reversed",
        &steps[0],
        "discard",
        "probe-fixed",
        1.0,
        1.0,
    );

    // Two from_event rules: both chunks from the first rule admit, the second rule drops.
    let steps = run_events(
        &ctx,
        "probe-chunks",
        HOST_FROM_EVENT_TWICE,
        |settings| settings.guardrails.max_ports = 2,
        vec![host_event("chunks-create", "203.0.113.10", &[17, 19, 53])],
    )
    .await;
    let step = &steps[0];
    expect(
        &mut failures,
        "chunks/status",
        step.status == StatusCode::ACCEPTED,
        || format!("status: {} body: {}", step.status, step.body),
    );
    expect(
        &mut failures,
        "chunks/warning",
        step.body["warning"].is_null(),
        || format!("body: {}", step.body),
    );
    let rules = rule_list(step);
    expect(&mut failures, "chunks/rules.len", rules.len() == 2, || {
        format!("expected two admitted chunks, got rules: {rules:?}")
    });
    let chunk_ports: Vec<Value> = rules
        .iter()
        .map(|rule| rule["scope"]["src_ports"].clone())
        .collect();
    expect_eq(
        &mut failures,
        "chunks/rule.src_ports",
        json!(chunk_ports),
        vec![json!([17, 19]), json!([53])],
    );
    expect(
        &mut failures,
        "chunks/rules.created",
        rules
            .iter()
            .all(|rule| rule["outcome"] == json!("created") && rule["code"].is_null()),
        || format!("rules: {rules:?}"),
    );
    expect(
        &mut failures,
        "chunks/saved",
        step.saved_rules.len() == 2
            && step
                .saved_rules
                .iter()
                .all(|row| row["action_type"] == json!("discard")),
        || format!("saved: {:?}", step.saved_rules),
    );
    expect(
        &mut failures,
        "chunks/active",
        step.active_speaker_rules.len() == 2,
        || format!("active: {:?}", step.active_speaker_rules),
    );
    expect(
        &mut failures,
        "chunks/audit",
        step.audit_entries.len() == 2
            && step.audit_entries.iter().all(|entry| {
                entry["action"] == json!("create")
                    && entry["details_reason"]
                        .as_str()
                        .is_some_and(|reason| reason.contains("rule 0"))
            }),
        || format!("audit: {:?}", step.audit_entries),
    );
    expect(
        &mut failures,
        "chunks/announcements",
        step.announcements_sent_delta == 2,
        || format!("announcements: {}", step.announcements_sent_delta),
    );
    check_created_metrics(
        &mut failures,
        "chunks",
        step,
        "discard",
        "probe-chunks",
        2.0,
        2.0,
    );

    // Prefix from_event group equals a static group: the ranked from_event rule wins.
    let steps = run_events(
        &ctx,
        "probe-prefix",
        PREFIX_DUPLICATE,
        |settings| {
            settings.guardrails.allow_detector_prefix = true;
            settings.guardrails.detector_prefix_sources = vec![SOURCE.to_string()];
            settings.guardrails.dst_prefix_minlen = 24;
            settings.guardrails.dst_prefix_maxlen = 32;
            settings.guardrails.max_ports = 5;
        },
        vec![prefix_event("prefix-create", &[53])],
    )
    .await;
    check_single_rule(
        &mut failures,
        "prefix",
        &steps[0],
        ExpectedRule {
            outcome: "created",
            action: "police",
            rate: Some(20_000_000),
            src_ports: &[17, 19, 53, 111, 123],
            reason_part: "rule 1",
        },
    );
    check_created_metrics(
        &mut failures,
        "prefix",
        &steps[0],
        "police",
        "probe-prefix",
        1.0,
        1.0,
    );

    assert!(
        failures.is_empty(),
        "duplicate rule regressions:\n{}",
        failures.join("\n")
    );
}

#[tokio::test]
async fn preview_real_ban_and_observing_playbook_agree_on_equal_rules() {
    let _metrics = METRICS_LOCK.lock().await;
    let ctx = common::TestContext::new().await;
    let (state, speaker) = build_state(&ctx, "probe-parity", PARITY_BOOKS, |_| {}).await;
    let sample = json!({
        "event": {
            "source": SOURCE,
            "victim_ip": "203.0.113.10",
            "vector": "udp_amplification",
            "top_dst_ports": [40123],
            "top_src_ports": [53],
            "confidence": 0.9,
        },
        "policy": { "kind": "loaded" },
    });
    let (status, preview) = post_path(state.clone(), "/v1/events/preview", &sample).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(ctx.repo.count_active_global().await.unwrap(), 0);

    let preview_policy = &preview["policy"];
    assert_eq!(preview_policy["status"], json!("selected"), "{preview}");
    assert_eq!(preview_policy["code"], Value::Null, "{preview}");
    let preview_rules = preview_policy["rules"].as_array().unwrap();
    assert_eq!(preview_rules.len(), 1, "{preview}");
    assert_eq!(
        preview_rules[0]["action_type"],
        json!("police"),
        "{preview}"
    );
    assert_eq!(preview_rules[0]["rate_bps"], json!(20_000_000), "{preview}");
    assert_eq!(
        preview_rules[0]["selection"]["rule_index"],
        json!(1),
        "{preview}"
    );
    assert_eq!(
        preview_rules[0]["match_criteria"]["src_ports"],
        json!([53]),
        "{preview}"
    );

    let observed = preview_policy["observed"].as_array().unwrap();
    assert_eq!(observed.len(), 1, "{preview}");
    assert_eq!(observed[0]["playbook"], json!("observed_dup"), "{preview}");
    assert_eq!(observed[0]["status"], json!("selected"), "{preview}");
    let observed_rules = observed[0]["rules"].as_array().unwrap();
    assert_eq!(observed_rules.len(), 1, "{preview}");
    assert_eq!(
        observed_rules[0]["action_type"],
        json!("police"),
        "{preview}"
    );
    assert_eq!(
        observed_rules[0]["rate_bps"],
        json!(20_000_000),
        "{preview}"
    );
    assert_eq!(
        observed_rules[0]["selection"]["rule_index"],
        json!(1),
        "{preview}"
    );

    let (status, response) = post(state, host_event("parity-create", "203.0.113.10", &[53])).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(response["warning"], Value::Null, "{response}");
    let rules = response["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "{response}");
    assert_eq!(rules[0]["outcome"], json!("created"), "{response}");
    assert_eq!(rules[0]["action_type"], json!("police"), "{response}");
    assert_eq!(rules[0]["rate_bps"], json!(20_000_000), "{response}");
    assert_eq!(speaker.announced_count().await, 1);
    assert_eq!(ctx.repo.count_active_global().await.unwrap(), 1);

    let id: Uuid = response["mitigation_id"].as_str().unwrap().parse().unwrap();
    let row = ctx.repo.get_mitigation(id).await.unwrap().unwrap();
    let selection = serde_json::to_value(&row.policy_record().unwrap().selection).unwrap();
    assert_eq!(preview_rules[0]["selection"], selection);
    assert_eq!(
        observed_rules[0]["selection"]["rule_index"],
        selection["rule_index"]
    );
    assert_eq!(
        observed_rules[0]["selection"]["chunk_index"],
        selection["chunk_index"]
    );
    assert_eq!(
        observed_rules[0]["selection"]["playbook"],
        json!("observed_dup")
    );
    assert_eq!(selection["playbook"], json!("real_dup"));
    let saved_match = json!({
        "match_criteria": row.match_criteria,
        "action_type": row.action_type,
        "rate_bps": row.action_params.rate_bps,
    });
    for rule in [&preview_rules[0], &observed_rules[0]] {
        assert_eq!(rule["match_criteria"], saved_match["match_criteria"]);
        assert_eq!(rule["action_type"], saved_match["action_type"]);
        assert_eq!(rule["rate_bps"], saved_match["rate_bps"]);
    }
}

#[test]
fn config_still_accepts_equal_rule_shapes() {
    let settings = common::test_settings();
    for (label, yaml, max_ports) in [
        ("host_fixed_same_ports_reversed", HOST_FIXED_REVERSED, 8),
        ("host_from_event_twice", HOST_FROM_EVENT_TWICE, 8),
        ("prefix_static_and_from_event", PREFIX_DUPLICATE, 5),
    ] {
        let loaded = Playbooks::from_yaml(yaml);
        let mut guardrails = settings.guardrails.clone();
        guardrails.max_ports = max_ports;
        let match_errors = loaded.as_ref().ok().map(|playbooks| {
            playbooks.check_match_settings(&guardrails, FlowSpecMatchSupport::ALL)
        });
        assert!(
            loaded.is_ok(),
            "{label}: expected config to accept this shape"
        );
        assert_eq!(match_errors.unwrap(), Vec::<String>::new(), "{label}");
    }
}
