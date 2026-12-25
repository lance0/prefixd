//! Grafana version "1" webhook behavior on `POST /v1/signals/alertmanager`
//! backed by PostgreSQL.
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use common::TestContext;
use prefixd::api::create_test_router;
use prefixd::db::ListParams;
use prefixd::domain::{AttackEvent, AttackEventInput, AttackVector};
use serde_json::{Value, json};
use tower::ServiceExt;

fn alert_at(fingerprint: &str, status: &str, starts_at: &str, ends_at: &str) -> Value {
    json!({
        "status": status,
        "labels": {
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "severity": "critical",
            "alertname": "DDoS_Alert"
        },
        "annotations": {
            "bps": "100000000",
            "pps": "50000"
        },
        "startsAt": starts_at,
        "endsAt": ends_at,
        "generatorURL": "http://grafana.example.com/alerting/grafana/rule-1/view",
        "fingerprint": fingerprint
    })
}

fn payload_v(version: &str, alerts: &[Value]) -> Value {
    json!({
        "version": version,
        "status": alerts.first().and_then(|a| a["status"].as_str()).unwrap_or("firing"),
        "alerts": alerts,
        "groupLabels": {},
        "commonLabels": {},
        "commonAnnotations": {},
        "externalURL": "http://grafana.example.com"
    })
}

async fn post_json(app: &Router, uri: &str, body: &Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn active_count(ctx: &TestContext) -> usize {
    ctx.repo
        .active_mitigations_for_pop(&ctx.state.settings.pop)
        .await
        .unwrap()
        .len()
}

#[tokio::test]
async fn postgres_grafana_v1_end_replay_late_end_other_source_other_pop_and_v4() {
    let ctx = TestContext::new().await;
    let app = create_test_router(ctx.state.clone());

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:10:00Z";
    let t3 = "2026-01-16T14:15:00Z";

    // 1. Firing T0, end with startsAt = endsAt = T1 withdraws; second end is a replay.
    let (status, fired) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v(
            "1",
            &[alert_at("pg-fp-1", "firing", t0, "0001-01-01T00:00:00Z")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fired}");
    assert_eq!(fired["results"][0]["status"], "accepted", "{fired}");
    assert_eq!(active_count(&ctx).await, 1);

    let (status, end1) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[alert_at("pg-fp-1", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end1}");
    assert_eq!(end1["results"][0]["status"], "withdrawn", "{end1}");
    assert_eq!(active_count(&ctx).await, 0);

    let events_before = ctx
        .repo
        .list_events(&ListParams::default())
        .await
        .unwrap()
        .len();
    let (status, end2) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[alert_at("pg-fp-1", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end2}");
    assert_eq!(end2["results"][0]["status"], "withdrawn", "{end2}");
    assert_eq!(
        end2["results"][0]["event_id"],
        end1["results"][0]["event_id"]
    );
    assert_eq!(
        ctx.repo
            .list_events(&ListParams::default())
            .await
            .unwrap()
            .len(),
        events_before
    );

    // 2. End T1 after a newer firing T2 leaves T2 intact; T3 withdraws T2.
    let (status, f0) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v(
            "1",
            &[alert_at("pg-fp-late", "firing", t0, "0001-01-01T00:00:00Z")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{f0}");
    let (status, f2) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v(
            "1",
            &[alert_at("pg-fp-late", "firing", t2, "0001-01-01T00:00:00Z")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{f2}");
    assert_eq!(active_count(&ctx).await, 1);

    let (status, late) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[alert_at("pg-fp-late", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{late}");
    assert_eq!(
        late["results"][0]["status"], "no_active_mitigation",
        "{late}"
    );
    assert_eq!(active_count(&ctx).await, 1);

    let (status, end_t3) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[alert_at("pg-fp-late", "resolved", t3, t3)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end_t3}");
    assert_eq!(end_t3["results"][0]["status"], "withdrawn", "{end_t3}");
    assert_eq!(active_count(&ctx).await, 0);

    // 3. Other source is never matched or withdrawn.
    let other_source = json!({
        "timestamp": t0,
        "source": "other-detector",
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "confidence": 0.9,
        "event_id": "pg-fp-other:2026-01-16T14:00:00.000000000Z",
        "action": "ban"
    });
    let (status, seeded) = post_json(&app, "/v1/events", &other_source).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{seeded}");
    assert_eq!(active_count(&ctx).await, 1);

    let (status, miss) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[alert_at("pg-fp-other", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{miss}");
    assert_eq!(
        miss["results"][0]["status"], "no_active_mitigation",
        "{miss}"
    );
    assert_eq!(active_count(&ctx).await, 1);

    // 4. Newer ban from another POP does not shadow this POP's ban.
    let mut own_fire = alert_at("pg-fp-pop", "firing", t1, "0001-01-01T00:00:00Z");
    own_fire["labels"]["victim_ip"] = json!("203.0.113.11");
    let (status, own_ban) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[own_fire]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own_ban}");
    assert_eq!(own_ban["results"][0]["status"], "accepted", "{own_ban}");
    assert_eq!(active_count(&ctx).await, 2);

    let mut foreign = AttackEvent::from_input(AttackEventInput {
        event_id: Some("pg-fp-pop:2026-01-16T14:10:00.000000000Z".into()),
        timestamp: t2.parse().unwrap(),
        source: "alertmanager".into(),
        victim_ip: "203.0.113.11".into(),
        vector: AttackVector::UdpFlood,
        bps: None,
        pps: None,
        direction: None,
        outgoing_bps: None,
        outgoing_pps: None,
        top_dst_ports: None,
        top_src_ports: None,
        confidence: Some(0.9),
        action: "ban".into(),
        raw_details: None,
    });
    foreign.ban_admission_pop = Some("pop-other".into());
    ctx.repo.insert_event(&foreign).await.unwrap();

    let mut own_resolve = alert_at("pg-fp-pop", "resolved", t3, t3);
    own_resolve["labels"]["victim_ip"] = json!("203.0.113.11");
    let (status, own_end) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[own_resolve]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own_end}");
    assert_eq!(own_end["results"][0]["status"], "withdrawn", "{own_end}");
    assert_eq!(active_count(&ctx).await, 1);

    // 5. Version 4 now closes earlier firings too.
    let mut v4_firing = alert_at("pg-fp-v4", "firing", t0, "0001-01-01T00:00:00Z");
    v4_firing["labels"]["victim_ip"] = json!("203.0.113.11");
    let (status, v4_fire) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("4", &[v4_firing]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v4_fire}");
    assert_eq!(active_count(&ctx).await, 2);

    let mut v4_resolved = alert_at("pg-fp-v4", "resolved", t1, t1);
    v4_resolved["labels"]["victim_ip"] = json!("203.0.113.11");
    let (status, v4_end) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("4", &[v4_resolved]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v4_end}");
    assert_eq!(v4_end["results"][0]["status"], "withdrawn", "{v4_end}");
    assert_eq!(active_count(&ctx).await, 1);
}

#[tokio::test]
async fn postgres_grafana_v1_lookup_failure_is_retryable_503() {
    let ctx = TestContext::new().await;
    let app = create_test_router(ctx.state.clone());

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";

    let (status, fired) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v(
            "1",
            &[alert_at("pg-fp-err", "firing", t0, "0001-01-01T00:00:00Z")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fired}");
    assert_eq!(active_count(&ctx).await, 1);

    // Close the pool so the lookup fails against PostgreSQL.
    ctx.pool.close().await;
    let (status, failed) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[alert_at("pg-fp-err", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failed}");
    assert_eq!(failed["processed"], 0, "{failed}");
    assert_eq!(failed["failed"], 1, "{failed}");
    assert_eq!(
        failed["results"][0]["code"], "lookup_unavailable",
        "{failed}"
    );
}

#[tokio::test]
async fn postgres_reports_end_closes_all_earlier_firings_of_same_fingerprint_and_honors_guards() {
    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:10:00Z";
    let t3 = "2026-01-16T14:15:00Z";

    for reports_end in [false, true] {
        for version in ["1", "4"] {
            let ctx = TestContext::new().await;
            {
                let mut corr = ctx.state.correlation_config.write().await;
                corr.sources.insert(
                    "alertmanager".into(),
                    prefixd::correlation::SourceConfig {
                        weight: 1.0,
                        r#type: "telemetry".into(),
                        confidence_mapping: std::collections::HashMap::new(),
                        reports_end: Some(reports_end),
                        ..Default::default()
                    },
                );
            }
            let app = create_test_router(ctx.state.clone());

            // 1. Firing T0 -> Updated resolve (skipped) -> Firing T2 -> real resolve T2/T3 withdraws.
            let (status, f0) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    version,
                    &[alert_at("pg-multi", "firing", t0, "0001-01-01T00:00:00Z")],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{f0}");
            assert_eq!(active_count(&ctx).await, 1);

            for reason in [
                "Updated",
                "NoData",
                "Error",
                "Error, KeepLast",
                "NoData, KeepLast",
            ] {
                let mut updated = alert_at("pg-multi", "resolved", t0, t1);
                updated["annotations"]["grafana_state_reason"] = json!(reason);
                let (status, skip) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v(version, &[updated]),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{version} {reason}: {skip}");
                assert_eq!(skip["results"][0]["code"], "validation_failed", "{skip}");
                assert_eq!(active_count(&ctx).await, 1);
            }

            let (status, f2) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    version,
                    &[alert_at("pg-multi", "firing", t2, "0001-01-01T00:00:00Z")],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{f2}");
            assert_eq!(f2["results"][0]["status"], "extended", "{f2}");

            // Late end T1 leaves T2 intact (rule_kept with reports_end, no_active_mitigation without).
            let late_start = if version == "1" { t1 } else { t0 };
            let (status, late) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(version, &[alert_at("pg-multi", "resolved", late_start, t1)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{late}");
            let expected_late = if reports_end {
                "rule_kept"
            } else {
                "no_active_mitigation"
            };
            assert_eq!(
                late["results"][0]["status"], expected_late,
                "v={version} reports_end={reports_end}: {late}"
            );
            assert_eq!(active_count(&ctx).await, 1);

            // Real end for T2 closes T0 and T2 together and withdraws the rule.
            let (status, end) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(version, &[alert_at("pg-multi", "resolved", t2, t3)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{end}");
            assert_eq!(
                end["results"][0]["status"], "withdrawn",
                "v={version} reports_end={reports_end}: {end}"
            );
            assert_eq!(active_count(&ctx).await, 0);

            // 2. Two distinct fingerprints with reports_end: true: ending fp-a keeps rule for fp-b.
            if reports_end {
                for fp in ["pg-fp-a", "pg-fp-b"] {
                    let (status, body) = post_json(
                        &app,
                        "/v1/signals/alertmanager",
                        &payload_v(
                            version,
                            &[alert_at(fp, "firing", t0, "0001-01-01T00:00:00Z")],
                        ),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                }
                let (status, kept) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v(version, &[alert_at("pg-fp-a", "resolved", t0, t1)]),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{kept}");
                assert_eq!(kept["results"][0]["status"], "rule_kept", "{kept}");
                assert_eq!(active_count(&ctx).await, 1);

                let (status, gone) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v(version, &[alert_at("pg-fp-b", "resolved", t0, t1)]),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{gone}");
                assert_eq!(gone["results"][0]["status"], "withdrawn", "{gone}");
                assert_eq!(active_count(&ctx).await, 0);
            }

            // 3. Version 4 with an unmatched end closes T0 too, with reports_end on or off.
            if version == "4" {
                let (status, _) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v(
                        "4",
                        &[alert_at("pg-v4-miss", "firing", t0, "0001-01-01T00:00:00Z")],
                    ),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                let (status, miss) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v("4", &[alert_at("pg-v4-miss", "resolved", t1, t1)]),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{miss}");
                assert_eq!(miss["results"][0]["status"], "withdrawn", "{miss}");
                assert_eq!(active_count(&ctx).await, 0);
            }

            // 4. Version 1 HA resolve with startsAt < firing <= endsAt withdraws.
            if version == "1" {
                let (status, _) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v(
                        "1",
                        &[alert_at(
                            "pg-ha",
                            "firing",
                            "2026-01-16T14:00:10Z",
                            "0001-01-01T00:00:00Z",
                        )],
                    ),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                let (status, ha_end) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v("1", &[alert_at("pg-ha", "resolved", t0, t1)]),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{ha_end}");
                assert_eq!(ha_end["results"][0]["status"], "withdrawn", "{ha_end}");
                assert_eq!(active_count(&ctx).await, 0);
            }

            // 5. Plain health-alert names without rulename work; "No Error" ends normally.
            for alertname in ["DatasourceNoData", "DatasourceError"] {
                let fp = format!("pg-plain-{alertname}");
                let mut fire = alert_at(&fp, "firing", t0, "0001-01-01T00:00:00Z");
                fire["labels"]["alertname"] = json!(alertname);
                let (status, body) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v(version, &[fire]),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{version} {alertname}: {body}");
                assert_eq!(body["results"][0]["status"], "accepted", "{body}");
                assert_eq!(active_count(&ctx).await, 1);
                let mut end = alert_at(&fp, "resolved", t0, t1);
                end["labels"]["alertname"] = json!(alertname);
                let (status, body) = post_json(
                    &app,
                    "/v1/signals/alertmanager",
                    &payload_v(version, &[end]),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{version} {alertname}: {body}");
                assert_eq!(body["results"][0]["status"], "withdrawn", "{body}");
                assert_eq!(active_count(&ctx).await, 0);
            }
            let (status, fire) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    version,
                    &[alert_at(
                        "pg-no-error",
                        "firing",
                        t0,
                        "0001-01-01T00:00:00Z",
                    )],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{fire}");
            assert_eq!(active_count(&ctx).await, 1);
            let mut end = alert_at("pg-no-error", "resolved", t0, t1);
            end["annotations"]["grafana_state_reason"] = json!("No Error");
            let (status, end) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(version, &[end]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{version}: {end}");
            assert_eq!(end["results"][0]["status"], "withdrawn", "{end}");
            assert_eq!(active_count(&ctx).await, 0);
        }
    }
}

#[tokio::test]
async fn postgres_unmatched_end_closes_earlier_firing_and_replays() {
    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:10:00Z";
    for reports_end in [false, true] {
        for version in ["1", "4"] {
            let ctx = TestContext::new().await;
            {
                let mut corr = ctx.state.correlation_config.write().await;
                corr.sources.insert(
                    "alertmanager".into(),
                    prefixd::correlation::SourceConfig {
                        weight: 1.0,
                        r#type: "telemetry".into(),
                        confidence_mapping: std::collections::HashMap::new(),
                        reports_end: Some(reports_end),
                        ..Default::default()
                    },
                );
            }
            let app = create_test_router(ctx.state.clone());
            let (status, fired) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    version,
                    &[alert_at(
                        "pg-unmatched",
                        "firing",
                        t0,
                        "0001-01-01T00:00:00Z",
                    )],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{fired}");
            assert_eq!(active_count(&ctx).await, 1);

            let (status, end) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(version, &[alert_at("pg-unmatched", "resolved", t1, t1)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{end}");
            assert_eq!(
                end["results"][0]["status"], "withdrawn",
                "v={version} reports_end={reports_end}: {end}"
            );
            assert_eq!(active_count(&ctx).await, 0);

            let (status, late) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    version,
                    &[alert_at(
                        "pg-unmatched",
                        "firing",
                        t1,
                        "0001-01-01T00:00:00Z",
                    )],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{late}");
            assert_eq!(
                late["results"][0]["status"], "attack_already_ended",
                "v={version} reports_end={reports_end}: {late}"
            );
            assert_eq!(active_count(&ctx).await, 0);

            let (status, next) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    version,
                    &[alert_at(
                        "pg-unmatched",
                        "firing",
                        t2,
                        "0001-01-01T00:00:00Z",
                    )],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{next}");
            assert_eq!(active_count(&ctx).await, 1);

            let (status, replay) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(version, &[alert_at("pg-unmatched", "resolved", t1, t1)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{replay}");
            assert_eq!(
                replay["results"][0]["event_id"],
                end["results"][0]["event_id"]
            );
            assert_eq!(active_count(&ctx).await, 1);

            let (status, real) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(version, &[alert_at("pg-unmatched", "resolved", t2, t2)]),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{real}");
            assert_eq!(real["results"][0]["status"], "withdrawn", "{real}");
            assert_eq!(active_count(&ctx).await, 0);
        }
    }
}

#[tokio::test]
async fn postgres_end_time_uses_clamped_ends_at_and_never_precedes_starts_at() {
    let now = jiff::Timestamp::now();
    let stamp = |t: jiff::Timestamp| format!("{t}");
    let (past0, past1) = ("2026-01-16T14:00:00Z", "2026-01-16T14:05:00Z");
    let (t0, later, starts, future) = (
        stamp(now - jiff::SignedDuration::from_secs(600)),
        stamp(now + jiff::SignedDuration::from_secs(600)),
        stamp(now + jiff::SignedDuration::from_secs(1200)),
        stamp(now + jiff::SignedDuration::from_secs(3600)),
    );
    for reports_end in [false, true] {
        let ctx = TestContext::new().await;
        {
            let mut corr = ctx.state.correlation_config.write().await;
            corr.sources.insert(
                "alertmanager".into(),
                prefixd::correlation::SourceConfig {
                    weight: 1.0,
                    r#type: "telemetry".into(),
                    confidence_mapping: std::collections::HashMap::new(),
                    reports_end: Some(reports_end),
                    ..Default::default()
                },
            );
        }
        let app = create_test_router(ctx.state.clone());

        // Version "1": a firing between startsAt and endsAt closes with the resolve.
        for t in [past0, past1] {
            let (status, body) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    "1",
                    &[alert_at("pg-ends-at", "firing", t, "0001-01-01T00:00:00Z")],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "1",
                &[alert_at(
                    "pg-ends-at",
                    "resolved",
                    "2026-01-16T14:00:00Z",
                    "2026-01-16T14:10:00Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{end}");
        assert_eq!(
            end["results"][0]["status"], "withdrawn",
            "v=1 reports_end={reports_end}: {end}"
        );
        assert_eq!(active_count(&ctx).await, 0);

        // Version "1": a future endsAt counts as now, so the later firing stays open.
        for t in [&t0, &later] {
            let (status, body) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    "1",
                    &[alert_at(
                        "pg-future-end",
                        "firing",
                        t,
                        "0001-01-01T00:00:00Z",
                    )],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v("1", &[alert_at("pg-future-end", "resolved", &t0, &future)]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{end}");
        let expected = if reports_end {
            "rule_kept"
        } else {
            "no_active_mitigation"
        };
        assert_eq!(
            end["results"][0]["status"], expected,
            "v=1 reports_end={reports_end}: {end}"
        );
        assert_eq!(active_count(&ctx).await, 1);

        // Version "1": startsAt is a floor: a firing before a future startsAt still closes.
        let (status, end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "1",
                &[alert_at("pg-future-end", "resolved", &starts, &future)],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{end}");
        assert_eq!(end["results"][0]["status"], "withdrawn", "{end}");
        assert_eq!(active_count(&ctx).await, 0);
    }
}

#[tokio::test]
async fn postgres_v4_stale_ends_at_leaves_ongoing_attack_active() {
    for reports_end in [false, true] {
        // Case 1a: two Prometheus servers, one Alertmanager.
        let ctx = TestContext::new().await;
        {
            let mut corr = ctx.state.correlation_config.write().await;
            corr.sources.insert(
                "alertmanager".into(),
                prefixd::correlation::SourceConfig {
                    weight: 1.0,
                    r#type: "telemetry".into(),
                    confidence_mapping: std::collections::HashMap::new(),
                    reports_end: Some(reports_end),
                    ..Default::default()
                },
            );
        }
        let app = create_test_router(ctx.state.clone());

        let (status, _) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "4",
                &[alert_at(
                    "pg-v4-two-prom",
                    "firing",
                    "2026-01-16T14:00:00Z",
                    "0001-01-01T00:00:00Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, end1) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "4",
                &[alert_at(
                    "pg-v4-two-prom",
                    "resolved",
                    "2026-01-16T14:00:00Z",
                    "2026-01-16T14:01:00Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{end1}");
        assert_eq!(end1["results"][0]["status"], "withdrawn", "{end1}");
        assert_eq!(active_count(&ctx).await, 0);

        let (status, fire2) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "4",
                &[alert_at(
                    "pg-v4-two-prom",
                    "firing",
                    "2026-01-16T14:01:05Z",
                    "0001-01-01T00:00:00Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{fire2}");
        assert_eq!(active_count(&ctx).await, 1);

        let (status, stale) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "4",
                &[alert_at(
                    "pg-v4-two-prom",
                    "resolved",
                    "2026-01-16T14:00:10Z",
                    "2026-01-16T14:01:10Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{stale}");
        assert_eq!(
            stale["results"][0]["status"], "no_active_mitigation",
            "case 1a reports_end={reports_end}: {stale}"
        );
        assert_eq!(
            active_count(&ctx).await,
            1,
            "case 1a must keep Attack 2 active"
        );

        let (status, real_end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "4",
                &[alert_at(
                    "pg-v4-two-prom",
                    "resolved",
                    "2026-01-16T14:01:05Z",
                    "2026-01-16T14:02:00Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{real_end}");
        assert_eq!(real_end["results"][0]["status"], "withdrawn", "{real_end}");
        assert_eq!(active_count(&ctx).await, 0);

        // Case 1b: Alertmanager HA pair + resolve_timeout / ValidUntil.
        for t in ["2026-01-16T14:00:00Z", "2026-01-16T14:01:10Z"] {
            let (status, body) = post_json(
                &app,
                "/v1/signals/alertmanager",
                &payload_v(
                    "4",
                    &[alert_at("pg-v4-am-ha", "firing", t, "0001-01-01T00:00:00Z")],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        assert_eq!(active_count(&ctx).await, 1);

        let (status, timeout_end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "4",
                &[alert_at(
                    "pg-v4-am-ha",
                    "resolved",
                    "2026-01-16T14:00:00Z",
                    "2026-01-16T14:05:00Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{timeout_end}");
        let expected = if reports_end {
            "rule_kept"
        } else {
            "no_active_mitigation"
        };
        assert_eq!(
            timeout_end["results"][0]["status"], expected,
            "case 1b reports_end={reports_end}: {timeout_end}"
        );
        assert_eq!(
            active_count(&ctx).await,
            1,
            "case 1b must keep Attack 2 active"
        );

        let (status, real_end) = post_json(
            &app,
            "/v1/signals/alertmanager",
            &payload_v(
                "4",
                &[alert_at(
                    "pg-v4-am-ha",
                    "resolved",
                    "2026-01-16T14:01:10Z",
                    "2026-01-16T14:06:00Z",
                )],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{real_end}");
        assert_eq!(real_end["results"][0]["status"], "withdrawn", "{real_end}");
        assert_eq!(active_count(&ctx).await, 0);
    }
}

#[tokio::test]
async fn postgres_shifted_resolve_ending_kept_rule_blocks_earned_rule_renewal() {
    use prefixd::config::{Playbook, PlaybookAction, PlaybookMatch, PlaybookStep, Playbooks};
    use prefixd::correlation::{PlaybookCorrelationOverride, SourceConfig};
    use prefixd::db::LiveRules;

    let ctx = TestContext::new().await;
    {
        let mut corr = ctx.state.correlation_config.write().await;
        corr.enabled = true;
        corr.min_sources = 1;
        corr.confidence_threshold = 0.5;
        corr.sources.insert(
            "alertmanager".into(),
            SourceConfig {
                weight: 1.0,
                r#type: "telemetry".into(),
                confidence_mapping: std::collections::HashMap::new(),
                reports_end: Some(true),
                ..Default::default()
            },
        );
        corr.sources.insert(
            "detector_b".into(),
            SourceConfig {
                weight: 1.0,
                r#type: "detector".into(),
                confidence_mapping: std::collections::HashMap::new(),
                reports_end: Some(true),
                ..Default::default()
            },
        );
    }
    {
        let mut large_match = PlaybookMatch::new(AttackVector::UdpFlood);
        large_match.min_bps = Some(500_000_000);
        let mut books = ctx.state.playbooks.write().await;
        **books = Playbooks {
            playbooks: vec![
                Playbook {
                    name: "large".into(),
                    mode: None,
                    match_criteria: large_match,
                    correlation: Some(PlaybookCorrelationOverride {
                        min_sources: Some(3),
                        confidence_threshold: None,
                        confidence_decay_half_life_seconds: None,
                    }),
                    unban_hold_seconds: None,
                    steps: vec![PlaybookStep {
                        action: Some(PlaybookAction::Police),
                        rate_bps: Some(1_000_000),
                        ttl_seconds: 120,
                        require_confidence_at_least: None,
                        require_persistence_seconds: None,
                        rules: Vec::new(),
                    }],
                },
                Playbook {
                    name: "small".into(),
                    mode: None,
                    match_criteria: PlaybookMatch::new(AttackVector::UdpFlood),
                    correlation: Some(PlaybookCorrelationOverride {
                        min_sources: Some(1),
                        confidence_threshold: None,
                        confidence_decay_half_life_seconds: None,
                    }),
                    unban_hold_seconds: None,
                    steps: vec![PlaybookStep {
                        action: Some(PlaybookAction::Police),
                        rate_bps: Some(10_000_000),
                        ttl_seconds: 120,
                        require_confidence_at_least: None,
                        require_persistence_seconds: None,
                        rules: Vec::new(),
                    }],
                },
            ],
        };
    }
    let app = create_test_router(ctx.state.clone());

    let t0 = "2026-01-16T14:00:00Z";
    let t1 = "2026-01-16T14:05:00Z";
    let t2 = "2026-01-16T14:06:00Z";

    let (status, fire0) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v(
            "1",
            &[alert_at(
                "pg-renew-fp",
                "firing",
                t0,
                "0001-01-01T00:00:00Z",
            )],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fire0}");
    assert_eq!(fire0["results"][0]["status"], "accepted", "{fire0}");

    let (status, other) = post_json(
        &app,
        "/v1/events",
        &json!({
            "timestamp": t0,
            "source": "detector_b",
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "bps": 100_000_000,
            "pps": 50_000,
            "confidence": 0.9,
            "event_id": "pg-other-open-1",
            "action": "ban"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{other}");

    let (status, fire_b0) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v(
            "1",
            &[alert_at(
                "pg-renew-fp",
                "firing",
                "2026-01-16T14:01:00Z",
                "0001-01-01T00:00:00Z",
            )],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fire_b0}");

    let (status, end) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v("1", &[alert_at("pg-renew-fp", "resolved", t1, t1)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end}");
    assert_eq!(end["results"][0]["status"], "rule_kept", "{end}");

    let resolvable = ctx
        .repo
        .list_live_by_victim_and_source(
            "203.0.113.10",
            &ctx.state.settings.pop,
            "alertmanager",
            LiveRules::Resolvable,
        )
        .await
        .unwrap();
    assert!(
        resolvable.is_empty(),
        "ended firing must not remain resolvable: {resolvable:?}"
    );

    let mut large = alert_at("pg-renew-fp-2", "firing", t2, "0001-01-01T00:00:00Z");
    large["annotations"]["bps"] = json!("900000000");
    let (status, waiting) =
        post_json(&app, "/v1/signals/alertmanager", &payload_v("1", &[large])).await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    assert_eq!(
        waiting["results"][0]["status"], "awaiting_corroboration",
        "must not renew an already-ended earned rule: {waiting}"
    );
}

#[tokio::test]
async fn postgres_unban_selection_matches_legacy_null_pop_fractional_and_filters_neighbors() {
    use prefixd::domain::{
        ActionParams, ActionType, MatchCriteria, Mitigation, MitigationIntent, MitigationStatus,
    };

    let ctx = TestContext::new().await;
    let pop = ctx.state.settings.pop.clone();
    let app = create_test_router(ctx.state.clone());

    let cases: &[(&str, &str, Option<&str>, u16, bool)] = &[
        (
            "deadbeef01234567:2026-01-16T10:00:00.000000000Z",
            "2026-01-16T10:00:00Z",
            None, // legacy pre-026 ban with NULL admission POP
            5001,
            true,
        ),
        (
            "deadbeef01234567:2026-01-16T10:05:00.123456789Z",
            "2026-01-16T10:05:00.123456789Z",
            Some(&pop),
            5002,
            true,
        ),
        (
            "deadbeef01234567:2026-01-16T10:10:00.123456789Z",
            "2026-01-16T10:10:00.123456789Z",
            Some(&pop),
            5003,
            true,
        ),
        (
            "deadbeef01234567:2026-01-16T10:10:00.123456790Z",
            "2026-01-16T10:10:00.123456790Z",
            Some(&pop),
            5004,
            false,
        ),
        (
            "deadbeef012345671:2026-01-16T10:06:00.000000000Z",
            "2026-01-16T10:06:00Z",
            Some(&pop),
            5005,
            false,
        ),
        (
            "deadbeef01234567:2026-01-16T10:07:00.000000000Z:extra",
            "2026-01-16T10:07:00Z",
            Some(&pop),
            5006,
            false,
        ),
        (
            "deadbeef01234567:1234",
            "2026-01-16T10:08:00Z",
            Some(&pop),
            5007,
            false,
        ),
    ];

    let mut expected_kept = std::collections::BTreeSet::new();
    for &(ext_id, ts, admission_pop, port, should_withdraw) in cases {
        let mut event = AttackEvent::from_input(AttackEventInput {
            event_id: Some(ext_id.into()),
            timestamp: ts.parse().unwrap(),
            source: "alertmanager".into(),
            victim_ip: "203.0.113.10".into(),
            vector: AttackVector::UdpFlood,
            bps: None,
            pps: None,
            direction: None,
            outgoing_bps: None,
            outgoing_pps: None,
            top_dst_ports: None,
            top_src_ports: None,
            confidence: Some(0.9),
            action: "ban".into(),
            raw_details: None,
        });
        event.ban_admission_pop = admission_pop.map(str::to_string);
        ctx.repo.insert_event(&event).await.unwrap();

        let criteria = MatchCriteria {
            dst_prefix: "203.0.113.10/32".into(),
            protocol: Some(17),
            dst_ports: vec![port],
            ..Default::default()
        };
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: event.event_id,
                customer_id: Some("cust_integration".into()),
                service_id: Some("svc_web".into()),
                pop: pop.clone(),
                match_criteria: criteria,
                action_type: ActionType::Police,
                action_params: ActionParams {
                    rate_bps: Some(10_000_000),
                    ..Default::default()
                },
                ttl_seconds: 300,
                unban_hold_seconds: 0,
                reason: format!("seed {ext_id}"),
            },
            "203.0.113.10".into(),
            AttackVector::UdpFlood,
        );
        mitigation.status = MitigationStatus::Active;
        ctx.repo.insert_mitigation(&mitigation).await.unwrap();
        if !should_withdraw {
            expected_kept.insert(mitigation.mitigation_id);
        }
    }
    assert_eq!(active_count(&ctx).await, cases.len());

    let (status, end) = post_json(
        &app,
        "/v1/signals/alertmanager",
        &payload_v(
            "4",
            &[alert_at(
                "deadbeef01234567",
                "resolved",
                "2026-01-16T10:10:00.123456789Z",
                "2026-01-16T10:15:00Z",
            )],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{end}");
    assert_eq!(end["results"][0]["status"], "withdrawn", "{end}");

    let remaining: std::collections::BTreeSet<_> = ctx
        .repo
        .active_mitigations_for_pop(&pop)
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.mitigation_id)
        .collect();
    assert_eq!(
        remaining, expected_kept,
        "only legacy NULL-POP, fractional, and exact-bound firings should withdraw"
    );
}
