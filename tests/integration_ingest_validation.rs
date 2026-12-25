#![forbid(unsafe_code)]
//! Every ingest route refuses the values PostgreSQL or policy can't use, and a
//! bad value never stops a withdrawal it doesn't identify.
mod common;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use prefixd::{
    AppState, api::create_test_router, bgp::MockAnnouncer, config::OperationMode,
    correlation::CorrelationConfig,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const EVENTS: &str = "/v1/events";
const BATCH: &str = "/v1/events/batch";
const PREVIEW: &str = "/v1/events/preview";
const ALERTMANAGER: &str = "/v1/signals/alertmanager";
const FASTNETMON: &str = "/v1/signals/fastnetmon";
const WEBHOOK: &str = "/v1/signals/webhook/hook";
const CORROBORATOR: &str = "/v1/signals/corroborator";

struct Fixture {
    ctx: common::TestContext,
    app: Router,
    /// Every failed case, so one run shows them all.
    failures: Vec<String>,
}

impl Fixture {
    async fn new() -> Self {
        let mut ctx = common::TestContext::new().await;
        let mut settings = ctx.state.settings.clone();
        settings.mode = OperationMode::Enforced;
        settings.guardrails.allow_detector_prefix = true;
        settings.guardrails.detector_prefix_sources = vec!["fastnetmon-hostgroup".into()];
        settings.guardrails.dst_prefix_minlen = 24;
        settings.correlation = serde_json::from_value::<CorrelationConfig>(json!({
            "enabled": true,
            "sources": {"witness": {"mode": "corroborating", "match_dimensions": ["pop"]}},
            "webhook_adapters": [{
                "name": "hook",
                "auth": {"type": "none"},
                "root_path": "$.events[*]",
                "fields": {
                    "victim_ip": "$.ip", "vector": "$.vector", "bps": "$.bps", "pps": "$.pps",
                    "confidence": "$.score", "source_id": "$.id", "action": "$.action",
                    "top_src_ports": "$.ports", "timestamp": "$.at"
                }
            }]
        }))
        .unwrap();
        let mut playbooks = common::test_playbooks();
        let mut prefix = playbooks.playbooks[0].clone();
        prefix.name = "udp_prefix".into();
        prefix.match_criteria.scope = prefixd::config::EventScope::Prefix;
        playbooks.playbooks.push(prefix);
        ctx.state = AppState::new(
            settings,
            common::test_inventory(),
            playbooks,
            ctx.repo.clone(),
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = create_test_router(ctx.state.clone());
        Self {
            ctx,
            app,
            failures: Vec::new(),
        }
    }

    async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn rows(&self) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM mitigations),
                    (SELECT COUNT(*) FROM corroborating_signals)",
        )
        .fetch_one(&self.ctx.pool)
        .await
        .unwrap()
    }

    /// `item` picks the refused entry of a route that answers per item; its
    /// siblings must still be processed.
    async fn refused(&mut self, path: &str, body: Value, item: Option<usize>, reason: &str) {
        let before = self.rows().await;
        let (status, answer) = self.post(path, &body).await;
        let after = self.rows().await;
        let (expected, error, stored) = match item {
            None => (StatusCode::BAD_REQUEST, &answer, 0),
            Some(index) => (
                if path == BATCH {
                    StatusCode::MULTI_STATUS
                } else {
                    StatusCode::OK
                },
                &answer["results"][index],
                index as i64,
            ),
        };
        if status != expected
            || error["code"] != "validation_failed"
            || error["error"] != format!("invalid request: {reason}")
            || after != (before.0 + stored, before.1 + stored, before.2)
        {
            self.failures.push(format!(
                "{path} {reason:?}: {status}, rows {before:?} -> {after:?}, {answer}"
            ));
        }
    }

    /// Withdraws the ban's rule and stores none of the unban's bad values.
    async fn withdrawn(&mut self, path: &str, ban: Value, unban: Value, case: &str) {
        let (status, banned) = self.post(path, &ban).await;
        assert!(status.is_success(), "{path} {case}: {banned}");
        let first = |answer: &Value| match answer.get("results") {
            Some(results) => results[0].clone(),
            None => answer.clone(),
        };
        let rule = first(&banned)["mitigation_id"].clone();
        assert!(rule.is_string(), "{path} {case}: {banned}");
        let (status, answer) = self.post(path, &unban).await;
        let result = first(&answer);
        type Stored = (
            Option<i64>,
            Option<i64>,
            Option<f32>,
            Option<String>,
            Option<Value>,
        );
        let nul = unban.to_string().contains("\\u0000");
        let stored: Option<Stored> = sqlx::query_as(
            "SELECT bps, pps, confidence, top_src_ports_json, raw_details FROM events
             WHERE action = 'unban' AND event_id::text = $1",
        )
        .bind(result["event_id"].as_str())
        .fetch_optional(&self.ctx.pool)
        .await
        .unwrap();
        if !status.is_success()
            || result["status"] != "withdrawn"
            || result["mitigation_id"] != rule
            || !stored
                .as_ref()
                .is_some_and(|(bps, pps, confidence, ports, raw)| {
                    bps.is_none()
                        && pps.is_none()
                        && confidence.is_none_or(|value| (0.0..=1.0).contains(&value))
                        && ports.is_none()
                        && (!nul || raw.is_none())
                })
        {
            self.failures.push(format!(
                "{path} unban {case}: {status}, stored {stored:?}, {answer}"
            ));
        }
    }

    fn finish(self) {
        assert!(
            self.failures.is_empty(),
            "{} failed cases:\n{}",
            self.failures.len(),
            self.failures.join("\n")
        );
    }
}

/// Each case bans its own host, so no case extends another's rule.
fn victim(n: u8) -> String {
    format!("203.0.113.{n}")
}

fn event(id: &str, n: u8) -> Value {
    json!({"event_id": id, "timestamp": "2026-12-21T00:00:00Z", "source": "sample",
        "victim_ip": victim(n), "vector": "udp_flood", "confidence": 0.9})
}

fn alert(id: &str, n: u8) -> Value {
    json!({"status": "firing", "fingerprint": id, "startsAt": "2026-12-21T00:00:00Z",
        "labels": {"victim_ip": victim(n), "vector": "udp_flood", "severity": "critical"},
        "annotations": {}})
}

fn alerts(alerts: &[Value]) -> Value {
    json!({"version": "4", "alerts": alerts})
}

fn notify(id: &str, n: u8) -> Value {
    json!({"action": "ban", "ip": victim(n), "attack_details": {
        "attack_uuid": id, "incoming_udp_pps": 5000, "incoming_tcp_pps": 0,
        "incoming_syn_tcp_pps": 0, "incoming_icmp_pps": 0}})
}

fn hostgroup(id: &str) -> Value {
    let mut body = notify(id, 0);
    body.as_object_mut().unwrap().remove("ip");
    body["alert_scope"] = json!("hostgroup");
    body["hostgroup_networks"] = json!(["203.0.113.0/24"]);
    body
}

fn mapped(id: &str, n: u8) -> Value {
    json!({"id": id, "ip": victim(n), "vector": "udp_flood", "score": 0.9})
}

fn with(mut body: Value, pointer: &str, value: Value) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    body.pointer_mut(parent).unwrap()[key] = value;
    body
}

/// Random, so PostgreSQL can't compress it to fit an index entry.
fn long_id() -> String {
    (0..600).map(|_| uuid::Uuid::new_v4().to_string()).collect()
}

const LONG_SOURCE: &str = "source exceeds maximum length of 1024 bytes";
const LONG_ID: &str = "event_id exceeds maximum length of 1024 bytes";
const CONFIDENCE: &str = "confidence must be finite and between 0 and 1 inclusive";
const PORTS: &str = "top_src_ports accepts at most 64 entries";
const BLANK: &str = "source must not be blank";
const NUL_SOURCE: &str = "source must not contain a NUL character";
const NUL_ID: &str = "event_id must not contain a NUL character";
const NUL_RAW: &str = "raw_details must not contain a NUL character";
const BPS: &str = "bps must not be negative";
const PPS: &str = "pps must not be negative";

#[tokio::test]
async fn bans_are_refused_on_every_route() {
    let mut f = Fixture::new().await;
    let mut n = 0;
    for (field, value, reason) in [
        ("/source", json!(""), BLANK),
        ("/source", json!(" \t"), BLANK),
        ("/source", json!("a\0b"), NUL_SOURCE),
        ("/source", json!("s".repeat(1025)), LONG_SOURCE),
        ("/bps", json!(-1), BPS),
        ("/pps", json!(i64::MIN), PPS),
        ("/event_id", json!("a\0b"), NUL_ID),
        ("/raw_details", json!("a\0b"), NUL_RAW),
        ("/raw_details", json!({"a": [{"b": "c\0"}]}), NUL_RAW),
        ("/raw_details", json!({"a\0": 1}), NUL_RAW),
        ("/event_id", json!(long_id()), LONG_ID),
        ("/confidence", json!(1.5), CONFIDENCE),
        ("/top_src_ports", json!(vec![53; 65]), PORTS),
    ] {
        n += 2;
        let bad = with(event(&format!("bad-{n}"), n), field, value);
        f.refused(EVENTS, bad.clone(), None, reason).await;
        let good = event(&format!("good-{n}"), n + 1);
        f.refused(BATCH, json!({"events": [good, bad]}), Some(1), reason)
            .await;
    }
    for (field, value, reason) in [
        ("/annotations/bps", json!("-1"), BPS),
        ("/annotations/pps", json!("-1"), PPS),
        ("/fingerprint", json!("a\0b"), NUL_ID),
        ("/fingerprint", json!(long_id()), LONG_ID),
    ] {
        n += 2;
        let bad = with(alert(&format!("bad-{n}"), n), field, value);
        let good = alert(&format!("good-{n}"), n + 1);
        f.refused(ALERTMANAGER, alerts(&[good, bad]), Some(1), reason)
            .await;
    }
    for (field, value, reason) in [
        ("/bps", json!(-1), BPS),
        ("/bps", json!(-0.5), BPS),
        ("/pps", json!(-1), PPS),
        ("/pps", json!(-0.5), PPS),
        ("/id", json!("a\0b"), NUL_ID),
        ("/id", json!(long_id()), LONG_ID),
        ("/ports", json!(vec![53; 65]), PORTS),
        ("/unmapped", json!("a\0b"), NUL_RAW),
    ] {
        n += 2;
        let bad = with(mapped(&format!("bad-{n}"), n), field, value);
        let good = mapped(&format!("good-{n}"), n + 1);
        f.refused(WEBHOOK, json!({"events": [good, bad]}), Some(1), reason)
            .await;
    }
    for (field, value, reason) in [
        (
            "/attack_details/total_incoming_traffic_bits",
            json!(-1),
            BPS,
        ),
        ("/attack_details/total_incoming_pps", json!(-1), PPS),
        ("/attack_details/attack_uuid", json!("a\0b"), NUL_ID),
        ("/attack_details/attack_uuid", json!(long_id()), LONG_ID),
        ("/attack_details/unmodeled", json!("a\0b"), NUL_RAW),
    ] {
        n += 1;
        f.refused(
            FASTNETMON,
            with(notify(&format!("bad-{n}"), n), field, value.clone()),
            None,
            reason,
        )
        .await;
        f.refused(
            FASTNETMON,
            with(hostgroup(&format!("bad-{n}")), field, value),
            None,
            reason,
        )
        .await;
    }
    let signal = json!({"source": "witness", "pop": "test-pop", "confidence": 0.5});
    let (status, answer) = f.post(CORROBORATOR, &signal).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for (field, value) in [
        ("source", json!(" ")),
        ("source", json!("a\0b")),
        ("vector", json!("a\0b")),
        ("customer_id", json!("a\0b")),
        ("pop", json!("a\0b")),
        ("service_id", json!("a\0b")),
        ("interface", json!("a\0b")),
        ("raw_details", json!({"a": "b\0"})),
    ] {
        let reason = if value == " " {
            BLANK.into()
        } else {
            format!("{field} must not contain a NUL character")
        };
        let bad = with(signal.clone(), &format!("/{field}"), value);
        f.refused(CORROBORATOR, bad, None, &reason).await;
    }
    let bad = with(signal.clone(), "/source", json!("s".repeat(1025)));
    f.refused(CORROBORATOR, bad, None, LONG_SOURCE).await;
    // One index entry holds all four names.
    let mut longest = signal.clone();
    for field in ["customer_id", "pop", "service_id", "interface"] {
        longest[field] = json!(common::noise(field, 255));
        for value in [common::noise(field, 256), common::noise(field, 4000)] {
            let reason = format!("{field} exceeds maximum length of 255 bytes");
            let bad = with(signal.clone(), &format!("/{field}"), json!(value));
            f.refused(CORROBORATOR, bad, None, &reason).await;
        }
    }
    let (status, answer) = f.post(CORROBORATOR, &longest).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    f.finish();
}

#[tokio::test]
async fn a_value_that_picks_no_rule_never_stops_a_withdrawal() {
    let mut f = Fixture::new().await;
    let mut n = 0;
    for (case, field, value) in [
        ("bps", "/bps", json!(-1)),
        ("pps", "/pps", json!(-1)),
        ("raw", "/raw_details", json!({"a": "b\0"})),
        ("confidence", "/confidence", json!(1.5)),
        ("confidence", "/confidence", json!(-0.1)),
        ("ports", "/top_src_ports", json!(vec![53; 65])),
    ] {
        n += 1;
        let ban = event(&format!("ban-{n}"), n);
        let unban = with(
            with(event(&format!("unban-{n}"), n), field, value.clone()),
            "/action",
            json!("unban"),
        );
        f.withdrawn(EVENTS, ban, unban, case).await;
        n += 1;
        let ban = event(&format!("ban-{n}"), n);
        let unban = with(
            with(event(&format!("unban-{n}"), n), field, value),
            "/action",
            json!("unban"),
        );
        f.withdrawn(
            BATCH,
            json!({"events": [ban]}),
            json!({"events": [unban]}),
            case,
        )
        .await;
    }
    for key in ["bps", "pps"] {
        n += 1;
        let ban = alert(&format!("firing-{n}"), n);
        let resolved = with(
            with(ban.clone(), "/status", json!("resolved")),
            &format!("/annotations/{key}"),
            json!("-1"),
        );
        f.withdrawn(ALERTMANAGER, alerts(&[ban]), alerts(&[resolved]), key)
            .await;
    }
    for (field, value) in [
        ("/bps", json!(-1)),
        ("/pps", json!(-1)),
        ("/bps", json!(-0.5)),
        ("/pps", json!(-0.5)),
        // Outside the range a ban accepts, which the mapping itself refuses.
        ("/bps", json!(-1e300)),
        ("/pps", json!(1e300)),
        ("/unmapped", json!("a\0b")),
        ("/score", json!(-1e300)),
        ("/score", json!("high")),
        ("/ports", json!(vec![53; 65])),
        ("/ports", json!("53")),
        ("/at", json!("yesterday")),
        ("/at", json!(5)),
    ] {
        n += 1;
        let ban = mapped(&format!("ban-{n}"), n);
        let unban = with(
            with(mapped(&format!("unban-{n}"), n), field, value),
            "/action",
            json!("unban"),
        );
        f.withdrawn(
            WEBHOOK,
            json!({"events": [ban]}),
            json!({"events": [unban]}),
            field,
        )
        .await;
    }
    for (field, value) in [
        ("/attack_details/total_incoming_traffic_bits", json!(-1)),
        ("/attack_details/total_incoming_pps", json!(-1)),
        ("/attack_details/unmodeled", json!("a\0b")),
    ] {
        n += 1;
        for ban in [
            notify(&format!("host-{n}"), n),
            hostgroup(&format!("group-{n}")),
        ] {
            let unban = with(
                with(ban.clone(), field, value.clone()),
                "/action",
                json!("unban"),
            );
            f.withdrawn(FASTNETMON, ban, unban, field).await;
        }
    }

    // What names the unban or its rules still has to be right.
    for (field, value, reason) in [
        ("/source", json!(""), BLANK),
        ("/source", json!("\n"), BLANK),
        ("/source", json!("a\0b"), NUL_SOURCE),
        ("/event_id", json!("a\0b"), NUL_ID),
        ("/event_id", json!(long_id()), LONG_ID),
    ] {
        let unban = with(event("x", 200), "/action", json!("unban"));
        let unban = with(unban, field, value);
        f.refused(EVENTS, unban.clone(), None, reason).await;
        f.refused(BATCH, json!({"events": [unban]}), Some(0), reason)
            .await;
    }
    for (id, reason) in [("a\0b".to_string(), NUL_ID), (long_id(), LONG_ID)] {
        let resolved = with(alert(&id, 200), "/status", json!("resolved"));
        f.refused(ALERTMANAGER, alerts(&[resolved]), Some(0), reason)
            .await;
        let unban = with(mapped(&id, 200), "/action", json!("unban"));
        f.refused(WEBHOOK, json!({"events": [unban]}), Some(0), reason)
            .await;
        for body in [notify(&id, 200), hostgroup(&id)] {
            let unban = with(body, "/action", json!("unban"));
            f.refused(FASTNETMON, unban, None, reason).await;
        }
    }
    f.finish();
}

#[tokio::test]
async fn preview_and_ingest_give_the_same_answer() {
    let f = Fixture::new().await;
    for (index, (field, value, accepted)) in [
        ("/source", json!(""), false),
        ("/source", json!(" "), false),
        ("/source", json!("a\0b"), false),
        ("/source", json!("s".repeat(1025)), false),
        // Kept as sent: a padded source is another source.
        ("/source", json!(" sample "), true),
        ("/bps", json!(-1), false),
        ("/bps", json!(0), true),
        ("/pps", json!(-1), false),
        ("/pps", json!(0), true),
        ("/confidence", json!(1.5), false),
        ("/top_src_ports", json!(vec![53; 65]), false),
        ("/top_src_ports", json!(vec![53; 64]), true),
    ]
    .into_iter()
    .enumerate()
    {
        let ban = with(event(&format!("same-{index}"), index as u8), field, value);
        let mut sample = ban.clone();
        for key in ["event_id", "timestamp"] {
            sample.as_object_mut().unwrap().remove(key);
        }
        let (status, preview) = f
            .post(
                PREVIEW,
                &json!({"event": sample, "policy": {"kind": "loaded"}}),
            )
            .await;
        let (ingest_status, ingest) = f.post(EVENTS, &ban).await;
        if accepted {
            assert_eq!(status, StatusCode::OK, "{field}: {preview}");
            assert_eq!(preview["policy"]["status"], "selected", "{preview}");
            assert_eq!(ingest_status, StatusCode::ACCEPTED, "{field}: {ingest}");
            assert!(ingest["mitigation_id"].is_string(), "{ingest}");
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {preview}");
            assert_eq!(ingest_status, status, "{field}: {ingest}");
            assert_eq!(preview["code"], ingest["code"], "{field}");
            let reason = preview["details"]["errors"][0].as_str().unwrap();
            assert_eq!(ingest["error"], format!("invalid request: {reason}"));
        }
    }
}

/// Earlier releases let an Admin ban under a blank source. No unban can name
/// that source any more, so the operator withdrawal must still work.
#[tokio::test]
async fn an_operator_can_withdraw_a_rule_from_a_blank_source() {
    let f = Fixture::new().await;
    let (_, ban) = f.post(EVENTS, &event("old", 1)).await;
    let id = ban["mitigation_id"].as_str().unwrap();
    sqlx::query("UPDATE events SET source = ' '")
        .execute(&f.ctx.pool)
        .await
        .unwrap();
    let unban = with(event("new", 1), "/action", json!("unban"));
    let (status, answer) = f.post(EVENTS, &with(unban, "/source", json!(" "))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    let path = format!("/v1/mitigations/{id}/withdraw");
    let (status, answer) = f.post(&path, &json!({"reason": "blank source"})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "withdrawn", "{answer}");
}

fn event_with_id(id: Option<&str>, n: u8) -> Value {
    let mut body = event("", n);
    match id {
        Some(id) => body["event_id"] = json!(id),
        None => {
            body.as_object_mut().unwrap().remove("event_id");
        }
    }
    body
}

#[tokio::test]
async fn empty_event_id_is_stored_as_no_id_on_every_route_postgres() {
    let f = Fixture::new().await;
    let mut n = 20u8;
    let mut victims = Vec::new();
    for id in ["", "   "] {
        // /v1/events
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let mut answers = Vec::new();
        for k in [first, second] {
            let (status, answer) = f.post(EVENTS, &event(id, k)).await;
            assert_eq!(status, StatusCode::ACCEPTED, "events {id:?} {k}: {answer}");
            assert!(
                answer["mitigation_id"].is_string(),
                "events {id:?} {k}: {answer}"
            );
            answers.push((k, answer));
        }
        for (k, answer) in answers {
            assert!(
                answer["external_event_id"].is_null(),
                "events {id:?} {k}: {answer}"
            );
            victims.push(k);
        }

        // Batch
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let batch = json!({"events": [event(id, first), event(id, second)]});
        let (status, answer) = f.post(BATCH, &batch).await;
        assert_eq!(status, StatusCode::ACCEPTED, "batch {id:?}: {answer}");
        assert_eq!(answer["accepted"], 2, "batch {id:?}: {answer}");
        for result in answer["results"].as_array().unwrap() {
            assert!(
                result["mitigation_id"].is_string(),
                "batch {id:?}: {answer}"
            );
        }
        victims.extend([first, second]);

        // Webhook adapter
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let webhook = json!({"events": [mapped(id, first), mapped(id, second)]});
        let (status, answer) = f.post(WEBHOOK, &webhook).await;
        assert_eq!(status, StatusCode::OK, "webhook {id:?}: {answer}");
        assert_eq!(answer["processed"], 2, "webhook {id:?}: {answer}");
        for result in answer["results"].as_array().unwrap() {
            assert!(
                result["mitigation_id"].is_string(),
                "webhook {id:?}: {answer}"
            );
        }
        victims.extend([first, second]);

        // FastNetMon adapter
        let first = n + 1;
        let second = n + 2;
        n += 2;
        let mut answers = Vec::new();
        for k in [first, second] {
            let (status, answer) = f.post(FASTNETMON, &notify(id, k)).await;
            assert_eq!(
                status,
                StatusCode::ACCEPTED,
                "fastnetmon {id:?} {k}: {answer}"
            );
            assert!(
                answer["mitigation_id"].is_string(),
                "fastnetmon {id:?} {k}: {answer}"
            );
            answers.push((k, answer));
        }
        for (k, answer) in answers {
            assert!(
                answer["external_event_id"].is_null(),
                "fastnetmon {id:?} {k}: {answer}"
            );
            victims.push(k);
        }
    }

    let victim_ips: Vec<String> = victims.iter().map(|n| victim(*n)).collect();
    let (stored, unnamed): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE external_event_id IS NULL)
         FROM events WHERE victim_ip = ANY($1)",
    )
    .bind(&victim_ips)
    .fetch_one(&f.ctx.pool)
    .await
    .unwrap();
    assert_eq!(stored, victim_ips.len() as i64);
    assert_eq!(unnamed, stored);
    let rules: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mitigations
         WHERE victim_ip = ANY($1) AND status IN ('active', 'escalated')",
    )
    .bind(&victim_ips)
    .fetch_one(&f.ctx.pool)
    .await
    .unwrap();
    assert_eq!(rules, victim_ips.len() as i64);
}

#[tokio::test]
async fn prefixed_webhook_source_id_keeps_empty_and_blank_ids_missing_postgres() {
    let f = Fixture::new().await;
    f.ctx
        .state
        .correlation_config
        .write()
        .await
        .webhook_adapters[0]
        .source_id_prefix = Some("radware-".into());
    for (id, n) in [("", 70u8), ("   ", 71u8)] {
        let body = json!({"events": [mapped(id, n)]});
        let (status, answer) = f.post(WEBHOOK, &body).await;
        assert_eq!(status, StatusCode::OK, "{id:?}: {answer}");
        assert_eq!(answer["processed"], 1, "{id:?}: {answer}");
        assert!(
            answer["results"][0]["mitigation_id"].is_string(),
            "{id:?}: {answer}"
        );
    }
    let ips = vec![victim(70), victim(71)];
    let (stored, unnamed, rules): (i64, i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT COUNT(*) FROM events WHERE victim_ip = ANY($1)),
             (SELECT COUNT(*) FROM events WHERE victim_ip = ANY($1) AND external_event_id IS NULL),
             (SELECT COUNT(*) FROM mitigations
              WHERE victim_ip = ANY($1) AND status IN ('active', 'escalated'))",
    )
    .bind(&ips)
    .fetch_one(&f.ctx.pool)
    .await
    .unwrap();
    assert_eq!((stored, unnamed, rules), (2, 2, 2));
}

#[tokio::test]
async fn empty_event_id_stored_row_does_not_block_postgres() {
    let f = Fixture::new().await;
    sqlx::query(
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp,
             ingested_at, victim_ip, vector, top_dst_ports_json, action)
         VALUES (gen_random_uuid(), '', 'sample', now(), now(), '203.0.113.40',
             'udp_flood', '[]', 'ban')",
    )
    .execute(&f.ctx.pool)
    .await
    .unwrap();
    let (status, answer) = f.post(EVENTS, &event("", 41)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(answer["mitigation_id"].is_string(), "{answer}");
    assert!(answer["external_event_id"].is_null(), "{answer}");
}

#[tokio::test]
async fn empty_event_id_on_tracked_source_opens_no_attack_postgres() {
    let reported_end = Fixture::new().await;
    reported_end
        .ctx
        .state
        .correlation_config
        .write()
        .await
        .sources
        .insert(
            "sample".into(),
            prefixd::correlation::SourceConfig {
                reports_end: Some(true),
                ..Default::default()
            },
        );
    for (k, id) in [(50, Some("")), (51, Some("   ")), (52, None)] {
        let (status, answer) = reported_end.post(EVENTS, &event_with_id(id, k)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{id:?}: {answer}");
        assert!(answer["mitigation_id"].is_string(), "{id:?}: {answer}");
    }
    let opened: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM events
         WHERE victim_ip = ANY($1) AND attack_mode IS NOT NULL",
    )
    .bind(vec![victim(50), victim(51), victim(52)])
    .fetch_one(&reported_end.ctx.pool)
    .await
    .unwrap();
    assert_eq!(opened, 0);
}

#[tokio::test]
async fn empty_event_id_unban_acts_like_missing_id_postgres() {
    let f = Fixture::new().await;
    for (n, unban_id) in [(60u8, Some("")), (61u8, None)] {
        let (status, ban) = f.post(EVENTS, &event_with_id(None, n)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{ban}");
        let mitigation = ban["mitigation_id"].clone();
        assert!(mitigation.is_string(), "{ban}");

        let mut unban = event_with_id(unban_id, n);
        unban["action"] = json!("unban");
        let (status, answer) = f.post(EVENTS, &unban).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{unban_id:?}: {answer}");
        assert_eq!(answer["status"], "withdrawn", "{unban_id:?}: {answer}");
        assert_eq!(
            answer["mitigation_id"], mitigation,
            "{unban_id:?}: {answer}"
        );
        assert!(
            answer["external_event_id"].is_null(),
            "{unban_id:?}: {answer}"
        );
        let stored: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM events
             WHERE action = 'unban' AND victim_ip = $1 AND external_event_id IS NULL",
        )
        .bind(victim(n))
        .fetch_one(&f.ctx.pool)
        .await
        .unwrap();
        assert_eq!(stored, 1, "{unban_id:?}");
    }
}
