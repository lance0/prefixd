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

pub(super) async fn post(f: &Fixture, path: &str, body: Value, status: StatusCode) -> Value {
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
    assert_eq!(policy["status"], "selected", "{report}");
    assert_eq!(policy["code"], Value::Null, "{report}");
    event["timestamp"] = json!(jiff::Timestamp::now());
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
                "ttl_seconds":(row.expires_at - row.created_at).as_secs(),
                "unban_hold_seconds":row.effective_unban_hold_until().map_or(0, |until| (until-row.created_at).as_secs()),
                "check":"passed",
                "code":null,
            })
        );
    }
    report
}

fn sample() -> Value {
    json!({"source":"sample", "victim_ip":VICTIM, "vector":"udp_flood"})
}

#[tokio::test]
async fn outgoing_only_preview_and_resend() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|_, _| {});
    let mut e = json!({"source":"sample","victim_ip":VICTIM,"vector":"udp_flood",
        "direction":"outgoing","pps":300,"bps":240000,"outgoing_pps":200000,"outgoing_bps":160000000});
    let draft = json!({"kind":"draft","playbooks":[{"name":"test","match":{"vector":"udp_flood"},
        "steps":[{"action":"police","rate_bps":5000000,"ttl_seconds":120}]}]});
    for policy in [json!({"kind":"loaded"}), draft] {
        let mut body = json!({"event":e,"policy":policy});
        let report = post(&f, "/v1/events/preview", body.clone(), StatusCode::OK).await;
        assert_eq!(report["policy"]["status"], "outgoing_only");
        assert_eq!(report["policy"]["rules"], json!([]));
        body["event"]["raw_details"] = json!({"_prefixd":{"direction":"incoming"}});
        post(&f, "/v1/events/preview", body, StatusCode::BAD_REQUEST).await;
    }
    assert_eq!(f.repo.write_attempts(), 0);
    e["timestamp"] = json!(jiff::Timestamp::now());
    e["event_id"] = json!("outgoing-one");
    let first = post(&f, "/v1/events", e.clone(), StatusCode::ACCEPTED).await;
    assert_eq!(first["status"], "outgoing_only");
    e["direction"] = json!("incoming");
    assert_eq!(post(&f, "/v1/events", e, StatusCode::ACCEPTED).await, first);
    assert!(rows(&f).await.is_empty());
    assert_eq!(f.speaker.announced_count().await, 0);
    let alerts = f.state.alerting.read().await;
    let sent = alerts.lock_notified();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].incident_id.as_deref(), first["event_id"].as_str());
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
async fn ports_the_service_removes_are_listed_only_where_the_step_uses_them() {
    let f = loaded(|_, b| {
        for (vector, step) in [
            (
                "syn_flood",
                json!({"action":"police","rate_bps":8000000,"ttl_seconds":120}),
            ),
            (
                "icmp_flood",
                json!({"action":"police","rate_bps":8000000,"ttl_seconds":120}),
            ),
            ("ack_flood", json!({"action":"blackhole","ttl_seconds":120})),
        ] {
            b.playbooks.push(
                serde_json::from_value(
                    json!({"name":vector,"match":{"vector":vector},"steps":[step]}),
                )
                .unwrap(),
            );
        }
    });
    {
        let mut inventory = f.state.inventory.write().await;
        let mut customers = inventory.customers.clone();
        customers[0].prefixes.push("2001:db8::/32".into());
        let service = &mut customers[0].services[0];
        service.allowed_ports.tcp = (1..=9).collect();
        let mut v6 = service.assets[0].clone();
        v6.ip = "2001:db8::10".into();
        service.assets.push(v6);
        *inventory = Inventory::new(customers);
    }
    const WEB: &str = "203.0.113.20"; // has no UDP list
    for victim in [VICTIM, "2001:db8::10", WEB] {
        for (vector, dst, src, matched, disallowed, omitted) in [
            // UDP 53 is allowed. Repeats are listed once.
            (
                "udp_flood",
                vec![123, 53, 80, 123],
                vec![],
                vec![53],
                vec![80, 123],
                vec![],
            ),
            // TCP has its own list, and the limit of eight is a separate reason.
            (
                "syn_flood",
                vec![53, 1, 2, 3, 4, 5, 6, 7, 8, 9],
                vec![],
                vec![1, 2],
                vec![53],
                vec![9],
            ),
            // A `rules` step matches source ports, so nothing was removed.
            (
                "udp_amplification",
                vec![53, 123],
                vec![389],
                vec![],
                vec![],
                vec![],
            ),
            // Without a reflector port the UDP flood playbook decides.
            (
                "udp_amplification",
                vec![53, 123],
                vec![1],
                vec![53],
                vec![123],
                vec![],
            ),
            // A blackhole and ICMP match no ports.
            ("ack_flood", vec![80], vec![], vec![], vec![], vec![]),
            ("icmp_flood", vec![80], vec![], vec![], vec![], vec![]),
        ] {
            if victim == WEB && vector == "syn_flood" {
                continue;
            }
            let mut event =
                json!({"source":"sample","vector":vector,"victim_ip":victim,"top_dst_ports":dst});
            if !src.is_empty() {
                event["top_src_ports"] = json!(src);
            }
            let report = preview(&f, &event).await;
            let p = &report["policy"];
            assert_eq!(p["status"], "selected", "{report}");
            assert_eq!(p["omitted_dst_ports"], json!(omitted), "{report}");
            let attempts = p["attempts"].as_array().unwrap();
            assert!(
                attempts
                    .iter()
                    .all(|attempt| attempt.get("disallowed").is_none())
            );
            if victim == WEB {
                assert_eq!(p["disallowed_dst_ports"], json!([]), "{report}");
                assert_eq!(p["disallowed_protocol"], Value::Null, "{report}");
                continue;
            }
            let protocol = match vector {
                _ if disallowed.is_empty() => Value::Null,
                "syn_flood" => json!("tcp"),
                _ => json!("udp"),
            };
            assert_eq!(p["disallowed_protocol"], protocol, "{report}");
            assert_eq!(p["disallowed_dst_ports"], json!(disallowed), "{report}");
            assert_eq!(
                p["rules"][0]["match_criteria"]["dst_ports"],
                json!(matched),
                "{report}"
            );
        }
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
        s.timers.min_ttl_seconds = 180;
    });
    let host = preview(&f, &sample()).await;
    assert_eq!(host["policy"]["status"], "selected");
    assert_eq!(host["policy"]["code"], Value::Null);
    assert_eq!(host["policy"]["rules"][0]["check"], "refused");
    assert_eq!(host["policy"]["rules"][0]["code"], "ttl_out_of_bounds");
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
    let mut ban = event.clone();
    ban["timestamp"] = json!(jiff::Timestamp::now());
    let refused = post(&f, "/v1/events", ban, StatusCode::BAD_REQUEST).await;
    assert_eq!(refused["code"], "validation_failed");
    assert_eq!(conflict["policy"]["code"], refused["code"]);
    event["source"] = json!("another");
    let report = post(
        &f,
        "/v1/events/preview",
        json!({"event":event,"policy":{"kind":"loaded"}}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        report["policy"]["code"],
        "detector_prefix_source_not_allowed"
    );
    let f = loaded(|_, books| {
        *books = crate::config::parse_yaml("playbooks: [{name: block, match: {vector: udp_flood}, steps: [{action: blackhole, ttl_seconds: 60}]}]").unwrap();
    });
    assert_eq!(
        preview(&f, &sample()).await["policy"]["rules"][0]["code"],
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
    let template = books.playbooks[1].steps[0].rules[0].clone();
    let rules = &mut books.playbooks[1].steps[0].rules;
    *rules = (2..=257)
        .map(|port| {
            let mut rule = template.clone();
            rule.match_criteria.src_ports =
                Some(crate::config::SrcPortsSpec::Static(vec![1, port]));
            rule
        })
        .collect();
    drop(books);
    assert_eq!(
        preview(&f, &amp).await["policy"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        256
    );
    let mut books = f.state.playbooks.write().await;
    let mut extra = template;
    extra.match_criteria.src_ports = Some(crate::config::SrcPortsSpec::Static(vec![1, 258]));
    books.playbooks[1].steps[0].rules.push(extra);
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
        event["timestamp"] = json!(jiff::Timestamp::now());
        let answer = post(&f, "/v1/events", event, http).await;
        if status == "refused" {
            assert_eq!(p["code"], "no_allowed_ports");
            assert_eq!(answer["code"], p["code"]);
            assert_eq!(p["disallowed_dst_ports"], json!([123]));
            assert_eq!(p["disallowed_protocol"], "udp");
            assert_eq!(p["attempts"][0]["selected"], 1);
        } else {
            assert_eq!(p["disallowed_dst_ports"], json!([]));
            assert_eq!(answer["status"], "accepted_no_playbook");
        }
        assert!(rows(&f).await.is_empty());
    }
}

fn checks(report: &Value) -> Vec<(&str, Option<&str>)> {
    report["policy"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| (rule["check"].as_str().unwrap(), rule["code"].as_str()))
        .collect()
}

async fn ban_route(f: &Fixture, mut event: Value, status: StatusCode) -> Value {
    event["timestamp"] = json!(jiff::Timestamp::now());
    post(f, "/v1/events", event, status).await
}

#[tokio::test]
async fn timer_bounds_apply_to_every_rule_in_preview_and_ingest() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    for ttl in [60, 1200] {
        let f = loaded(|s, books| {
            s.timers.min_ttl_seconds = 90;
            s.timers.max_ttl_seconds = 900;
            books.playbooks[1].steps[0].ttl_seconds = ttl;
        });
        let event = json!({"source":"sample","vector":"udp_amplification","victim_ip":VICTIM,"top_src_ports":[53]});
        let report = preview(&f, &event).await;
        assert_eq!(checks(&report), [("refused", Some("ttl_out_of_bounds")); 2]);
        let answer = ban_route(&f, event, StatusCode::UNPROCESSABLE_ENTITY).await;
        assert_eq!(answer["code"], "ttl_out_of_bounds");
        assert!(rows(&f).await.is_empty());
    }
}

#[tokio::test]
async fn each_host_rule_has_its_own_check_like_ingest() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|s, _| s.guardrails.max_ports = 0);
    let event = json!({"source":"sample","vector":"udp_amplification","victim_ip":VICTIM,"top_src_ports":[53]});
    let report = preview(&f, &event).await;
    assert_eq!(report["policy"]["code"], Value::Null, "{report}");
    assert_eq!(
        checks(&report),
        [("refused", Some("too_many_source_ports")), ("passed", None)]
    );
    let answer = ban_route(&f, event, StatusCode::ACCEPTED).await;
    let rules = answer["rules"].as_array().unwrap();
    assert_eq!(rules[0]["outcome"], "rejected", "{answer}");
    assert_eq!(rules[0]["code"], "too_many_source_ports");
    assert_eq!(rules[1]["outcome"], "created");
    assert_eq!(rows(&f).await.len(), 1);
}

#[tokio::test]
async fn one_refused_prefix_rule_refuses_them_all_like_ingest() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|s, books| {
        s.guardrails.allow_detector_prefix = true;
        s.guardrails.detector_prefix_sources = vec!["sample".into()];
        s.guardrails.dst_prefix_minlen = 24;
        // Load refuses the second rule at max_ports 2; admission still checks it.
        *books = crate::config::parse_yaml(
            r#"
playbooks:
  - name: carpet
    match: {vector: udp_amplification, scope: prefix}
    steps:
      - ttl_seconds: 120
        rules:
          - {match: {src_ports: [53]}, action: police, rate_bps: 1000000}
          - {match: {src_ports: [1, 2, 3]}, action: police, rate_bps: 1000000}
"#,
        )
        .unwrap();
    });
    let event =
        json!({"source":"sample","vector":"udp_amplification","victim_ip":"203.0.113.0/25"});
    let report = preview(&f, &event).await;
    assert_eq!(
        checks(&report),
        [("refused", Some("too_many_source_ports")); 2],
        "{report}"
    );
    let answer = ban_route(&f, event, StatusCode::UNPROCESSABLE_ENTITY).await;
    assert_eq!(answer["code"], "too_many_source_ports");
    assert!(rows(&f).await.is_empty());
}

const BLACKHOLE: &str = "playbooks: [{name: block, match: {vector: udp_flood}, steps: [{action: blackhole, ttl_seconds: 60}]}]";

#[tokio::test]
async fn a_refusal_before_the_rule_checks_leaves_them_not_run() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|s, books| {
        s.bgp.vpn_scopes = serde_json::from_value(
            json!({"TRANSIT":{"family":"ipv4","rd":"64500:40","route_targets":["64500:777"]}}),
        )
        .unwrap();
        s.bgp.default_scope = "TRANSIT".into();
        *books = crate::config::parse_yaml(BLACKHOLE).unwrap();
    });
    let report = preview(&f, &sample()).await;
    assert_eq!(report["policy"]["status"], "refused", "{report}");
    assert_eq!(checks(&report), [("not_run", None)]);
    let answer = ban_route(&f, sample(), StatusCode::BAD_REQUEST).await;
    assert_eq!(report["policy"]["code"], answer["code"]);
}

#[tokio::test]
async fn zero_floor_and_blackhole_match_the_ban_route() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|_, books| books.playbooks[0].match_criteria.min_bps = Some(0));
    let mut event = sample();
    event["bps"] = json!(0);
    parity(&f, event).await;

    let f = loaded(|s, books| {
        s.blackhole.enabled = true;
        s.blackhole.next_hop_ipv4 = Some("192.0.2.1".parse().unwrap());
        s.blackhole.detector_sources = vec!["sample".into()];
        *books = crate::config::parse_yaml(BLACKHOLE).unwrap();
    });
    let report = parity(&f, sample()).await;
    assert_eq!(report["policy"]["rules"][0]["action_type"], "blackhole");
}

#[tokio::test]
async fn adapter_mapping_is_not_checked() {
    let report = preview(&loaded(|_, _| {}), &sample()).await;
    let unchecked = report["not_checked"].as_array().unwrap();
    assert!(unchecked.contains(&json!("adapter_mapping")), "{report}");
}

#[tokio::test]
async fn errors_name_the_problem_without_the_value() {
    let f = loaded(|_, _| {});
    let edit = |field: &str, value: Value| {
        let mut body = json!({"event":sample(),"policy":{"kind":"loaded"}});
        body["event"][field] = value;
        body
    };
    let mut missing = edit("bps", json!(1));
    missing["event"].as_object_mut().unwrap().remove("source");
    let mut draft = edit("bps", json!(1));
    draft["policy"]["kind"] = json!("draft");
    for (body, expected) in [
        (
            edit("vector", json!("secret-7")),
            "event.vector: invalid type or value",
        ),
        (
            edit("bps", json!("secret-7")),
            "event.bps: invalid type or value",
        ),
        (
            edit("customer_id", json!("secret-7")),
            "event.customer_id: unknown field `customer_id`",
        ),
        (missing, "event: missing field `source`"),
        (draft, "policy: missing field `playbooks`"),
        (
            edit("source", json!("secret-7".repeat(200))),
            "source exceeds maximum length of 1024 bytes",
        ),
        (edit("source", json!(" ")), "source must not be blank"),
        (edit("bps", json!(-77)), "bps must not be negative"),
        (edit("pps", json!(-77)), "pps must not be negative"),
        (
            edit("source", json!("secret-7\0")),
            "source must not contain a NUL character",
        ),
        (
            edit("victim_ip", json!("secret-7")),
            "victim_ip: destination must be an IPv4 or IPv6 address or CIDR",
        ),
        (
            edit("victim_ip", json!("203.0.113.77/24")),
            "victim_ip: destination has nonzero host bits",
        ),
        (
            edit("victim_ip", json!("::ffff:203.0.113.0/120")),
            "victim_ip: destination is an IPv4-mapped IPv6 prefix; use the IPv4 prefix",
        ),
        (
            edit("confidence", json!(7.5)),
            "confidence must be finite and between 0 and 1 inclusive",
        ),
        (
            edit("top_src_ports", json!(vec![7; 65])),
            "top_src_ports accepts at most 64 entries",
        ),
        (
            edit("top_dst_ports", json!(vec![7; 257])),
            "a preview accepts at most 256 ports combined",
        ),
    ] {
        let error = post(&f, "/v1/events/preview", body, StatusCode::BAD_REQUEST).await;
        assert_eq!(error["code"], "validation_failed", "{error}");
        assert_eq!(error["details"]["errors"], json!([expected]), "{error}");
        let text = error.to_string();
        assert!(
            !text.contains("secret-7") && !text.contains("203.0.113"),
            "{text}"
        );
    }
    let malformed = post_raw(&f, Some("application/json"), "{").await;
    assert_eq!(malformed.0, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.1["code"], "malformed_json");
    for media in [None, Some("text/plain")] {
        let (status, error) = post_raw(&f, media, "{}").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(error["code"], "unsupported_media_type");
    }
}

async fn post_raw(f: &Fixture, media: Option<&str>, body: &'static str) -> (StatusCode, Value) {
    let mut request = Request::post("/v1/events/preview");
    if let Some(media) = media {
        request = request.header("content-type", media);
    }
    let response = crate::api::create_test_router(f.state.clone())
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn an_inherited_hold_ends_with_the_rule() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let report = parity(&loaded(|s, _| s.timers.unban_hold_seconds = 121), sample()).await;
    assert_eq!(report["policy"]["rules"][0]["ttl_seconds"], 120);
}

#[tokio::test]
async fn unclear_direction_and_outgoing_sizes_are_missing() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    let f = loaded(|_, _| {});
    for (direction, pps, bps, expected) in [
        (
            json!("inbound"),
            json!(200000),
            json!(160000000),
            "selected",
        ),
        (json!(7), json!(200000), json!(160000000), "selected"),
        (
            json!("Incoming"),
            json!(200000),
            json!(160000000),
            "selected",
        ),
        (
            json!("Outgoing"),
            json!(200000),
            json!(160000000),
            "outgoing_only",
        ),
        (
            json!("outgoing"),
            json!("bad"),
            json!(160000000),
            "selected",
        ),
        (json!("outgoing"), json!(-1), json!(160000000), "selected"),
        (json!("outgoing"), json!(200000), json!(true), "selected"),
        (json!("outgoing"), json!(200000), json!(-1), "selected"),
    ] {
        let mut event = sample();
        event["pps"] = json!(300);
        event["bps"] = json!(240000);
        event["direction"] = direction;
        event["outgoing_pps"] = pps;
        event["outgoing_bps"] = bps;
        let report = preview(&f, &event).await;
        assert_eq!(report["policy"]["status"], expected, "{event}: {report}");
    }
}

#[tokio::test]
async fn preview_uses_the_longest_prefix_owner_that_a_real_ban_records() {
    let _guard = METRICS_TEST_LOCK.lock().await;
    for (victim, broad_prefix, narrow_prefix) in [
        ("203.0.113.200", "203.0.113.0/24", "203.0.113.128/25"),
        ("2001:db8:8000::1", "2001:db8::/32", "2001:db8:8000::/48"),
    ] {
        for narrow_first in [false, true] {
            let f = loaded(|_, _| {});
            let customers = {
                let mut customers = f.state.inventory.read().await.customers.clone();
                let mut broad = customers.remove(0);
                broad.prefixes = vec![broad_prefix.into()];
                let narrow = crate::config::Customer {
                    customer_id: "narrow".into(),
                    name: "Narrow".into(),
                    prefixes: vec![narrow_prefix.into()],
                    services: vec![],
                };
                if narrow_first {
                    vec![narrow, broad]
                } else {
                    vec![broad, narrow]
                }
            };
            *f.state.inventory.write().await = Inventory::new(customers);
            let report = parity(
                &f,
                json!({"source":"sample","vector":"udp_flood","victim_ip":victim}),
            )
            .await;
            assert_eq!(
                report["inventory"]["customer_id"], "narrow",
                "{victim}: {report}"
            );
            let rules = rows(&f).await;
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].customer_id.as_deref(), Some("narrow"));
        }
    }
}
