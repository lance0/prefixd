use super::*;
use crate::observability::metrics::METRICS_TEST_LOCK;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt;

fn loaded(tweak: impl FnOnce(&mut Settings, &mut Playbooks)) -> Fixture {
    fixture(OperationMode::Enforced, |s, books| {
        s.http.auth.mode = crate::config::AuthMode::None;
        s.guardrails.max_ports = 2;
        s.timers.unban_hold_seconds = 30;
        tweak(s, books);
    })
}

async fn post(f: &Fixture, path: &str, body: Value, status: StatusCode) -> Value {
    let response = crate::api::create_test_router(f.state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let actual = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(actual, status, "{path}: {value}");
    value
}

async fn preview(f: &Fixture, event: &Value) -> Value {
    let value = post(
        f,
        "/v1/events/preview",
        json!({"event":event,"policy":{"kind":"loaded"}}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(f.repo.write_attempts(), 0);
    value
}

async fn parity(f: &Fixture, mut event: Value) -> Value {
    let report = preview(f, &event).await;
    let policy = &report["policy"];
    assert_eq!(policy["static_checks"], "passed", "{report}");
    event["timestamp"] = json!(chrono::Utc::now());
    let admitted = post(f, "/v1/events", event, StatusCode::ACCEPTED).await;
    let ids = admitted["mitigation_ids"].as_array().unwrap();
    assert!(!ids.is_empty(), "{admitted}");
    let rules = policy["rules"].as_array().unwrap();
    assert_eq!(rules.len(), ids.len(), "{admitted}");
    for (rule, id) in rules.iter().zip(ids) {
        let row = get(f, serde_json::from_value(id.clone()).unwrap()).await;
        assert_eq!(
            *rule,
            json!({
                "selection":row.policy_record().unwrap().selection,
                "match_criteria":row.match_criteria,
                "action_type":row.action_type,
                "rate_bps":row.action_params.rate_bps,
                "ttl_seconds":(row.expires_at - row.created_at).num_seconds(),
                "unban_hold_seconds":row.unban_hold_until.map_or(0, |until| (until-row.created_at).num_seconds()),
            })
        );
    }
    report
}

fn sample() -> Value {
    json!({"source":"sample", "victim_ip":VICTIM, "vector":"udp_flood"})
}

#[tokio::test]
async fn address_families_prefix_ownership_and_vpn() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    for (victim, prefix) in [
        ("::ffff:203.0.113.10", "203.0.113.10/32"),
        ("2001:db8::1", "2001:db8::1/128"),
        ("203.0.113.0/25", "203.0.113.0/25"),
    ] {
        let f = loaded(|s, b| {
            if victim.contains('/') {
                s.guardrails.allow_detector_prefix = true;
                s.guardrails.detector_prefix_sources = vec!["sample".into()];
                s.guardrails.dst_prefix_minlen = 24;
                b.playbooks[0].match_criteria.scope = crate::config::EventScope::Prefix;
            }
        });
        f.state.inventory.write().await.customers[0]
            .prefixes
            .push("2001:db8::/32".into());
        let mut event = sample();
        event["victim_ip"] = json!(victim);
        let report = parity(&f, event).await;
        assert_eq!(
            report["policy"]["rules"][0]["match_criteria"]["dst_prefix"],
            prefix
        );
        assert_eq!(report["inventory"]["customer_id"], "cust_example");
        if victim.starts_with("::ffff:") {
            assert_eq!(report["inventory"]["service_id"], "svc_dns");
        }
    }
    let f = loaded(|s, _| {
        s.bgp.vpn_scopes = serde_json::from_value(
            json!({"TRANSIT":{"family":"ipv4","rd":"64500:40","route_targets":["64500:777"]}}),
        )
        .unwrap();
        s.bgp.default_scope = "TRANSIT".into();
    });
    let report = parity(&f, sample()).await;
    let scope = f
        .state
        .settings
        .bgp
        .resolve_default_scope()
        .unwrap()
        .unwrap();
    assert_eq!(
        report["policy"]["rules"][0]["match_criteria"]["scope"],
        json!(scope)
    );
}

#[tokio::test]
async fn amplification_and_fallback_order() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    for (with_amp, ports, fallback) in [
        (false, vec![53], Some("no_matching_playbook")),
        (true, vec![1], Some("no_reflector_ports")),
        (true, vec![389, 53, 123], None),
    ] {
        let f = loaded(|_, b| {
            if !with_amp {
                b.playbooks.truncate(1);
            }
        });
        let report = parity(&f, json!({"source":"sample","vector":"udp_amplification","victim_ip":VICTIM,"top_src_ports":ports})).await;
        let p = &report["policy"];
        let attempts = p["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1 + usize::from(fallback.is_some()));
        assert_eq!(attempts.last().unwrap()["fallback_reason"], json!(fallback));
        if with_amp {
            assert_eq!(attempts[0]["selected"], 2);
        }
        if fallback.is_none() {
            assert_eq!(p["rules"][0]["match_criteria"]["src_ports"], json!([389]));
            assert_eq!(p["rules"][1]["match_criteria"]["fragment"], "non_first");
            assert_eq!(
                p["rules"][2]["match_criteria"]["src_ports"],
                json!([53, 123])
            );
        }
    }
}

#[tokio::test]
async fn split_destinations_preserve_rank_and_omissions() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|_, _| {});
    let report = parity(&f, json!({"source":"sample","vector":"udp_flood","victim_ip":"203.0.113.30","top_dst_ports":[8,6,1,3,2,4,7,5,9]})).await;
    let p = &report["policy"];
    assert_eq!(p["omitted_dst_ports"], json!([9]));
    for (i, chunk) in [3, 2, 0, 1].into_iter().enumerate() {
        assert_eq!(p["rules"][i]["selection"]["chunk_index"], chunk);
        assert_eq!(p["rules"][i]["rate_bps"], 1_250_000);
    }
}

#[tokio::test]
async fn first_failure_and_shadowing() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|_, b| {
        *b = crate::config::parse_yaml(
            r#"
playbooks:
  - name: other
    match: {vector: udp_flood, source: other, min_pps: 1}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 120}]
  - name: missing
    match: {vector: udp_flood, min_pps: 0}
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]
  - name: first
    match: {vector: udp_flood, min_bps: 5000}
    correlation: {min_sources: 3}
    steps: [{action: police, rate_bps: 3000000, ttl_seconds: 120}]
  - name: second
    match: {vector: udp_flood, min_bps: 0}
    steps: [{action: police, rate_bps: 4000000, ttl_seconds: 120}]
"#,
        )
        .unwrap();
    });
    let mut event = sample();
    let missing = preview(&f, &event).await;
    assert_eq!(missing["policy"]["status"], "no_match");
    event["bps"] = json!(0);
    assert_eq!(
        preview(&f, &event).await["policy"]["attempts"][0]["selected"],
        4
    );
    event["bps"] = json!(5000);
    let report = parity(&f, event).await;
    let entries = &report["policy"]["attempts"][0]["entries"];
    assert_eq!(entries[0]["failure"], "source");
    assert_eq!(entries[1]["failure"], "missing_pps");
    assert_eq!(entries[2]["playbook"], "first");
    assert_eq!(entries[2]["result"], "selected");
    assert_eq!(entries[3]["shadowed_by"], 3);
    assert_eq!(report["policy"]["thresholds"]["min_sources"], 3);
}

#[tokio::test]
async fn static_refusals_and_prefix_conflict() {
    let f = loaded(|s, _| {
        s.guardrails.allow_detector_prefix = true;
        s.guardrails.detector_prefix_sources = vec!["sample".into()];
        s.guardrails.min_ttl_seconds = Some(180);
    });
    let host = preview(&f, &sample()).await;
    assert_eq!(host["policy"]["status"], "selected");
    assert_eq!(host["policy"]["static_checks"], "refused");
    assert_eq!(host["policy"]["code"], "ttl_out_of_bounds");
    let mut correlation = f.state.correlation_config.write().await;
    correlation
        .sources
        .entry("witness".into())
        .or_default()
        .mode = crate::correlation::SourceMode::Corroborating;
    drop(correlation);
    let mut witness = sample();
    witness["source"] = json!("witness");
    let report = preview(&f, &witness).await;
    assert_eq!(report["policy"]["corroborating_only"], true);
    assert_eq!(report["policy"]["status"], "not_reached");
    assert_eq!(report["policy"]["correlation_enabled"], false);
    let mut event = sample();
    event["victim_ip"] = json!("203.0.113.0/24");
    let mut inv = f.state.inventory.write().await;
    let mut other = inv.customers[0].clone();
    other.customer_id = "second".into();
    other.services.clear();
    other.prefixes = vec!["203.0.113.0/25".into()];
    inv.customers.push(other);
    drop(inv);
    let conflict = preview(&f, &event).await;
    assert_eq!(conflict["inventory"]["status"], "prefix_conflict");
    assert_eq!(conflict["policy"]["code"], "not_owned");
    event["source"] = json!("another");
    assert_eq!(
        preview(&f, &event).await["policy"]["code"],
        "detector_prefix_source_not_allowed"
    );
    let f = loaded(|_, books| {
        *books = crate::config::parse_yaml("playbooks: [{name: block, match: {vector: udp_flood}, steps: [{action: blackhole, ttl_seconds: 60}]}]").unwrap();
    });
    assert_eq!(
        preview(&f, &sample()).await["policy"]["code"],
        "blackhole_source_not_allowed"
    );
}

#[tokio::test]
async fn bounded_input_and_expansion_never_truncate() {
    let f = loaded(|_, _| {});
    let mut event = sample();
    event["top_dst_ports"] = json!(vec![53; 256]);
    assert_eq!(preview(&f, &event).await["policy"]["status"], "selected");
    for (name, value) in [
        ("top_src_ports", json!([53])),
        ("pps", Value::Null),
        ("bps", json!(-1)),
        ("confidence", json!(1.1)),
        ("event_id", json!("x")),
        ("action", json!("unban")),
        ("raw_details", json!({})),
        ("customer_id", json!("other")),
        ("timestamp", json!("now")),
    ] {
        let mut invalid = event.clone();
        invalid[name] = value;
        let error = post(
            &f,
            "/v1/events/preview",
            json!({"event":invalid,"policy":{"kind":"loaded"}}),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(error["code"], "validation_failed");
    }
    let mut amp = sample();
    amp["vector"] = json!("udp_amplification");
    amp["top_src_ports"] = json!([53]);
    let mut books = f.state.playbooks.write().await;
    let rules = &mut books.playbooks[1].steps[0].rules;
    rules.resize(256, rules[0].clone());
    drop(books);
    assert_eq!(
        preview(&f, &amp).await["policy"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        256
    );
    let mut books = f.state.playbooks.write().await;
    let rules = &mut books.playbooks[1].steps[0].rules;
    rules.push(rules[0].clone());
    drop(books);
    post(
        &f,
        "/v1/events/preview",
        json!({"event":amp,"policy":{"kind":"loaded"}}),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let mut books = f.state.playbooks.write().await;
    let first = books.playbooks[0].clone();
    books.playbooks.resize(256, first.clone());
    drop(books);
    assert_eq!(
        preview(&f, &sample()).await["policy"]["attempts"][0]["entries"]
            .as_array()
            .unwrap()
            .len(),
        256
    );
    let mut books = f.state.playbooks.write().await;
    books.playbooks.resize(257, first);
    drop(books);
    post(
        &f,
        "/v1/events/preview",
        json!({"event":sample(),"policy":{"kind":"loaded"}}),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(f.repo.write_attempts(), 0);
}

#[tokio::test]
async fn disjoint_ports_and_no_match_never_widen() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    for (vector, status, http) in [
        ("udp_flood", "refused", StatusCode::UNPROCESSABLE_ENTITY),
        ("icmp_flood", "no_match", StatusCode::ACCEPTED),
    ] {
        let f = loaded(|_, _| {});
        let mut event =
            json!({"source":"sample","vector":vector,"victim_ip":VICTIM,"top_dst_ports":[123]});
        let p = &preview(&f, &event).await["policy"];
        assert_eq!(p["status"], status);
        assert_eq!(p["rules"], json!([]));
        event["timestamp"] = json!(chrono::Utc::now());
        let answer = post(&f, "/v1/events", event, http).await;
        if status == "refused" {
            assert_eq!(p["code"], "no_allowed_ports");
            assert_eq!(answer["code"], p["code"]);
            assert_eq!(p["attempts"][0]["selected"], 1);
        } else {
            assert_eq!(answer["status"], "accepted_no_playbook");
        }
        assert!(rows(&f).await.is_empty());
    }
}
