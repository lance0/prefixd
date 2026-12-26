//! ADR 029, transit providers of a manual blackhole: what creates one, and that no
//! detector report changes it.
use super::renewal::{only, past, send};
use super::renewal_lease::leased_with;
use super::*;
use crate::config::{Customer, UpstreamConfig};
use crate::domain::{ActionType, Mitigation, WithdrawalRequest};
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scheduler::renewal::renew_due;
use crate::test_support::{CapturedLogs, capture};

/// The local part of the first marker. No other text contains it.
const SEEDED: &str = "4142001";
pub(super) const HOST: &str = "203.0.113.40";
pub(super) const CREATE: &str = "/v1/mitigations";
pub(super) const HOLE: &str = "
playbooks:
  - name: hole
    match: {vector: udp_flood}
    steps: [{action: blackhole, ttl_seconds: 900}]
";
const TRIAL: &str = "
playbooks:
  - name: trial
    mode: observe
    match: {vector: udp_flood}
    steps: [{action: blackhole, ttl_seconds: 900}]
";

pub(super) fn upstream(name: &str, local: u32, prefixes: &[&str]) -> UpstreamConfig {
    UpstreamConfig {
        name: name.into(),
        marker: format!("64500:{local}:1"),
        prefixes: prefixes.iter().map(|p| p.parse().unwrap()).collect(),
        edge_routers: vec!["198.51.100.9".parse().unwrap()],
        tested_ipv4: Some("2026-12-01".parse().unwrap()),
        tested_ipv6: None,
    }
}

/// `transit-b` was tested only for IPv6 and accepts a smaller IPv4 network.
pub(super) fn providers(settings: &mut Settings) {
    alerting(settings);
    settings.blackhole.enabled = true;
    settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
    settings.blackhole.next_hop_ipv6 = Some("2001:db8:ffff::66".parse().unwrap());
    settings.blackhole.large_communities = vec!["64500:7:7".into()];
    settings.blackhole.detector_sources = vec![FNM.into(), "alertmanager".into()];
    let mut b = upstream("transit-b", 7000, &["203.0.113.0/25", "2001:db8::/32"]);
    (b.tested_ipv4, b.tested_ipv6) = (None, b.tested_ipv4);
    let a = upstream("transit-a", 4_142_001, &["203.0.113.0/24", "2001:db8::/32"]);
    settings.blackhole.upstreams = vec![b, a];
}

pub(super) fn hole(victim: &str, upstreams: &[&str]) -> Value {
    json!({"action": "blackhole", "victim_ip": victim, "confirm_victim_ip": victim,
        "ttl_seconds": 600, "reason": "attack", "upstreams": upstreams})
}

pub(super) async fn create(w: &World) -> Mitigation {
    let (status, answer) = w.call("POST", CREATE, hole(HOST, &["transit-a"])).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    only(w).await
}

/// The lines without `state` and `warning`.
fn names_of(answer: &Value) -> Value {
    let mut lines = answer["upstreams"].clone();
    for line in lines.as_array_mut().unwrap() {
        let line = line.as_object_mut().unwrap();
        line.retain(|key, _| key == "name" || key == "selected");
    }
    lines
}

pub(super) fn at_host(id: &str, action: &str) -> Value {
    let mut report = report(id, action);
    report["victim_ip"] = json!(HOST);
    report
}

pub(super) async fn withdraw(w: &World, rule: &Mitigation) -> StatusCode {
    let path = format!("/v1/mitigations/{}/withdraw", rule.mitigation_id);
    w.call("POST", &path, json!({"reason": "done"})).await.0
}

pub(super) fn reconciler(w: &World) -> crate::scheduler::ReconciliationLoop {
    crate::scheduler::ReconciliationLoop::new(
        w.state.repo.clone(),
        w.state.announcer.clone(),
        30,
        w.state.is_dry_run(),
        w.state.fence.clone(),
    )
    .with_app_state(w.state.clone())
    .with_ws_broadcast(w.state.ws_broadcast.clone())
}

/// The selection and its markers are frozen in the row and on the route. No
/// answer, audit entry, alert, message or log line shows a marker.
async fn a_marker_stays_inside(db: Db) {
    let w = World::with_playbooks(&db, HOLE, providers);
    let mut feed = w.state.ws_broadcast.subscribe();
    let logs = CapturedLogs::default();
    let _guard = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish(),
    );
    let mut request = hole(HOST, &["transit-b", "transit-a"]);
    request["confirm_untested_providers"] = json!(["transit-b"]);
    let (status, created) = w.call("POST", CREATE, request).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let both =
        json!([{"name": "transit-a", "selected": true}, {"name": "transit-b", "selected": true}]);
    assert_eq!(names_of(&created), both);
    assert_eq!(
        created["blackhole"]["large_communities"],
        json!(["64500:7:7"])
    );

    let rule = only(&w).await;
    let markers = [[64500, 7, 7], [64500, 7000, 1], [64500, 4_142_001, 1]];
    let frozen = rule.action_params.blackhole.as_ref().unwrap();
    assert_eq!(frozen.large_communities, markers);
    let stored = rule.upstreams.as_ref().unwrap();
    let names: Vec<_> = stored.providers.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["transit-a", "transit-b"]);
    let sent: Vec<_> = w.speaker.routes().await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].large_communities(), markers);

    // A second one, with one provider left out.
    let other = "203.0.113.41";
    let (status, second) = w.call("POST", CREATE, hole(other, &["transit-a"])).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let one =
        json!([{"name": "transit-a", "selected": true}, {"name": "transit-b", "selected": false}]);
    assert_eq!(names_of(&second), one);
    // A local one has no list.
    let (status, local) = w.call("POST", CREATE, hole("203.0.113.42", &[])).await;
    assert_eq!(status, StatusCode::CREATED, "{local}");
    assert!(local.get("upstreams").is_none(), "{local}");

    let ban = send(&w, at_host("b1", "ban")).await;
    let unban = send(&w, at_host("b1", "unban")).await;
    assert_eq!(unban["status"], "rule_kept", "{unban}");
    w.settle().await;
    reconciler(&w).reconcile().await.unwrap();
    let id = rule.mitigation_id;
    let extend = w
        .call(
            "POST",
            &format!("{CREATE}/{id}/extend"),
            json!({"ttl_seconds": 900, "reason": "more"}),
        )
        .await
        .1;
    w.call("POST", &format!("{CREATE}/{id}/acknowledge"), json!({}))
        .await;
    let refused = w.call("POST", CREATE, hole(HOST, &["transit-a"])).await;
    assert_eq!(refused.0, StatusCode::CONFLICT);
    let mut said = vec![created, second, local, ban, unban, extend, refused.1];
    w.speaker.withdraw_fault.store(1, SeqCst);
    assert_eq!(withdraw(&w, &rule).await, StatusCode::ACCEPTED);
    for path in [
        CREATE.to_string(),
        format!("{CREATE}/{id}"),
        "/v1/audit?limit=100".into(),
        format!("/v1/ip/{HOST}/history"),
        "/v1/events".into(),
        format!("/v1/events/{}", w.attack("b1").await.unwrap().event_id),
        "/v1/config/settings".into(),
        "/v1/health/detail".into(),
        "/v1/stats".into(),
    ] {
        let (status, answer) = w.call("GET", &path, Value::Null).await;
        println!("{path}: {status}, {} bytes", answer.to_string().len());
        if path == format!("{CREATE}/{id}") {
            assert_eq!(names_of(&answer), both, "{answer}");
        }
        if path == "/v1/config/settings" {
            assert_eq!(
                answer["settings"]["blackhole"],
                json!({"enabled": true, "leased": false, "max_ttl_seconds": 3600, "upstreams": [
                    {"name": "transit-b", "tested_ipv4": null, "tested_ipv6": "2026-12-01"},
                    {"name": "transit-a", "tested_ipv4": "2026-12-01", "tested_ipv6": null}
                ]})
            );
        }
        if path.starts_with("/v1/audit?") {
            let entries = answer["entries"].as_array().unwrap();
            let entry = (entries.iter())
                .find(|entry| entry["action"] == "create" && entry["target_id"] == json!(id))
                .unwrap();
            assert_eq!(
                entry["details"]["upstreams"],
                json!(["transit-a", "transit-b"])
            );
            assert_eq!(
                entry["details"]["action_params"]["blackhole"]["large_communities"],
                json!([[64500, 7, 7]])
            );
        }
        said.push(answer);
    }
    w.speaker.withdraw_fault.store(0, SeqCst);
    reconciler(&w).reconcile().await.unwrap();
    let ended = w.state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert!(!ended.is_active());

    let messages: Vec<_> = std::iter::from_fn(|| feed.try_recv().ok())
        .map(|message| serde_json::to_value(message).unwrap())
        .collect();
    assert!(messages.iter().any(|m| m["type"] == "mitigation_created"));
    assert!(messages.iter().any(|m| m["type"] == "mitigation_withdrawn"));
    said.extend(messages);
    let alerts = std::mem::take(&mut *w.state.alerting.read().await.lock_notified());
    assert!(alerts.len() >= 3, "{alerts:?}");
    said.extend(
        alerts
            .iter()
            .map(|alert| serde_json::to_value(alert).unwrap()),
    );
    for text in &said {
        assert!(!text.to_string().contains(SEEDED), "{text}");
    }
    let logs = logs.text();
    assert!(logs.contains("created manual blackhole"));
    let leaked: Vec<_> = logs.lines().filter(|line| line.contains(SEEDED)).collect();
    assert!(leaked.is_empty(), "{leaked:#?}");
}

/// Every refusal comes before a row, an audit entry or a speaker call.
async fn a_request_with_providers_is_exact(db: Db) {
    let w = World::new(&db, |settings| {
        providers(settings);
        settings.blackhole.max_ttl_seconds = 7200;
    });
    let mut owner = Customer {
        customer_id: "owner".into(),
        name: "Owner".into(),
        prefixes: vec!["203.0.113.0/24".into(), "2001:db8:1::/48".into()],
        services: vec![],
    };
    *w.state.inventory.write().await = Inventory::new(vec![owner.clone()]);

    let v6 = "2001:db8:1::5";
    let with = |mut body: Value, name: &str, value: Value| {
        body[name] = value;
        body
    };
    let confirm = |body, names: &[&str]| with(body, "confirm_untested_providers", json!(names));
    let a = &["transit-a"][..];
    let both = &["transit-a", "transit-b"][..];
    let flowspec = json!({"action": "discard", "victim_ip": HOST, "protocol": "udp",
        "dst_ports": [53], "ttl_seconds": 600, "reason": "attack"});
    let bad = "validation_failed";
    let untested = "untested_provider_confirmation_required";
    let cases = [
        (
            "typo",
            with(hole(HOST, &[]), "upstream", json!(a)),
            400,
            bad,
            "\"upstream\"",
        ),
        (
            "unknown",
            hole(HOST, &["transit-c"]),
            400,
            bad,
            "\"transit-c\"",
        ),
        (
            "twice",
            hole(HOST, &["transit-a", "transit-a"]),
            400,
            bad,
            "twice",
        ),
        (
            "discard",
            with(flowspec.clone(), "upstreams", json!(a)),
            400,
            bad,
            "blackhole",
        ),
        (
            "discard, confirmed",
            confirm(flowspec.clone(), a),
            400,
            bad,
            "blackhole",
        ),
        ("untested", hole(HOST, both), 400, untested, "transit-b"),
        (
            "tested ones confirmed",
            confirm(hole(HOST, both), both),
            400,
            untested,
            "",
        ),
        (
            "nothing to confirm",
            confirm(hole(HOST, a), a),
            400,
            untested,
            "",
        ),
        (
            "no provider",
            confirm(hole(HOST, &[]), &["transit-b"]),
            400,
            untested,
            "",
        ),
        (
            "untested for IPv6",
            hole(v6, both),
            400,
            untested,
            "transit-a",
        ),
        (
            "longer than an hour",
            with(hole(HOST, a), "ttl_seconds", json!(3601)),
            422,
            "ttl_out_of_bounds",
            "3600",
        ),
        ("not owned", hole("198.51.100.1", a), 422, "not_owned", ""),
        (
            "not in every network",
            confirm(hole("203.0.113.200", both), &["transit-b"]),
            422,
            "invalid_blackhole",
            "transit-b",
        ),
    ];
    for (case, body, status, code, text) in cases {
        let (answered, answer) = w.call("POST", CREATE, body).await;
        assert_eq!(answered.as_u16(), status, "{case}: {answer}");
        assert_eq!(answer["code"], code, "{case}: {answer}");
        assert!(
            answer["error"].as_str().unwrap().contains(text),
            "{case}: {answer}"
        );
        if code == untested {
            let expected = match case {
                "untested for IPv6" => json!(["transit-a"]),
                "nothing to confirm" | "no provider" => json!([]),
                _ => json!(["transit-b"]),
            };
            assert_eq!(answer["details"]["providers"], expected, "{case}: {answer}");
        }
    }
    // The network moved to nobody with a reload: what the page showed is over.
    owner.prefixes.remove(0);
    *w.state.inventory.write().await = Inventory::new(vec![owner.clone()]);
    let (status, answer) = w.call("POST", CREATE, hole(HOST, a)).await;
    assert_eq!(answer["code"], "not_owned", "{status} {answer}");

    assert!(w.rules().await.is_empty());
    let audit = w.call("GET", "/v1/audit", Value::Null).await.1;
    assert_eq!(audit["entries"], json!([]), "{audit}");
    assert_eq!(w.speaker.inner.mutation_calls(), 0);

    // Controls: an hour is allowed, a local one can be longer, IPv6 needs its own name.
    owner.prefixes.push("203.0.113.0/24".into());
    *w.state.inventory.write().await = Inventory::new(vec![owner]);
    for body in [
        with(hole(HOST, a), "ttl_seconds", json!(3600)),
        with(hole("203.0.113.41", &[]), "ttl_seconds", json!(3601)),
        confirm(hole(v6, both), a),
        with(flowspec, "note", json!("other actions ignore it")),
    ] {
        let (status, answer) = w.call("POST", CREATE, body).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
    }
}

/// The ban is linked to the rule and its attack is covered. The rule, its end
/// and the lease bound stay as the Admin set them.
async fn a_ban_that_is_covered_changes_no_rule(db: Db) {
    let w = leased_with(&db, past(700), HOLE, |settings| {
        providers(settings);
        settings.blackhole.leased = true;
    });
    let bound = || w.state.lease.as_ref().unwrap().health().renew_until;
    let rule = create(&w).await;
    let until = bound();
    assert_eq!(until, Some(rule.expires_at));
    let calls = w.speaker.inner.mutation_calls();
    w.advance(60);
    let answer = send(&w, at_host("b1", "ban")).await;
    assert_eq!(answer["status"], "covered", "{answer}");
    assert_eq!(answer["reason"], "already covered", "{answer}");
    assert_eq!(answer["mitigation_ids"], json!([rule.mitigation_id]));
    assert_eq!(answer["rules"][0]["outcome"], "covered", "{answer}");
    let (status, again) = w.event(at_host("b1", "ban")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["event_outcome"]["outcome"], "covered", "{again}");
    assert_eq!(
        w.listed("?outcome=covered").await,
        [("b1".into(), "open/all".into())]
    );

    let mut window = AttackWindow::default();
    w.pass(&mut window).await;
    w.advance(500);
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 0);
    w.pass(&mut window).await;
    assert_eq!(only(&w).await, rule);
    assert_eq!(bound(), until);
    assert_eq!(w.speaker.inner.mutation_calls(), calls);
    let alerts = w.alerts().await;
    assert!(alerts.is_empty(), "{alerts:?}");

    // Past its end it covers nothing. The refusal is retryable, and after the
    // expiry check a ban gets the detector's own local rule.
    w.advance(41);
    let (status, late) = w.event(at_host("b2", "ban")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{late}");
    assert_eq!(w.rules().await, std::slice::from_ref(&rule));
    w.sweep().await;
    w.pass(&mut window).await;
    assert_eq!(w.alerts().await.len(), 1);
    let answer = send(&w, at_host("b2", "ban")).await;
    assert_eq!(answer["status"], "accepted", "{answer}");
    let rules = w.rules().await;
    assert_eq!(rules.len(), 2);
    assert!(rules[1].is_active() && rules[1].upstreams.is_none());
}

/// A hand-made rule names no attack, so the ban is the only sign that one goes on. It
/// is listed until its source ends it or the rule is gone, however old it is and
/// also with `reports_end` off.
async fn a_covered_attack_stays_listed_as_long_as_the_rule(db: Db) {
    let from_other = |id: &str, action: &str| {
        let mut report = at_host(id, action);
        report["source"] = json!("alertmanager");
        report
    };
    for on in [&[FNM, "alertmanager"][..], &[]] {
        let db = db.fresh().await;
        let w = World::with_playbooks(&db, HOLE, |settings| {
            providers(settings);
            settings.correlation = correlation(on);
        });
        let covered = async || {
            let listed = w.listed("?attack=none,unknown,covered").await;
            listed.into_iter().map(|(id, _)| id).collect::<Vec<_>>()
        };
        let mut request = hole(HOST, &["transit-a"]);
        request["ttl_seconds"] = json!(3000);
        let (status, answer) = w.call("POST", CREATE, request).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        assert!(covered().await.is_empty());
        let mut incoming = at_host("b2", "ban");
        incoming["direction"] = json!("incoming");
        for report in [at_host("b1", "ban"), incoming, from_other("x1", "ban")] {
            w.advance(1);
            assert_eq!(send(&w, report).await["status"], "covered", "{on:?}");
        }
        // Longer than a report counts by itself.
        w.advance(1200);
        assert_eq!(w.listed("?attack=none,unknown").await, []);
        assert_eq!(covered().await, ["b2", "x1"], "{on:?}: the latest of each");
        assert_eq!(
            w.listed("?attack=covered&source=alertmanager").await.len(),
            1
        );
        let mut other = at_host("b3", "unban");
        other["vector"] = json!("syn_flood");
        send(&w, other).await;
        assert_eq!(
            covered().await,
            ["b2", "x1"],
            "{on:?}: another kind of attack"
        );
        let mut other = at_host("b4", "unban");
        other["direction"] = json!("outgoing");
        send(&w, other).await;
        assert_eq!(covered().await, ["b2", "x1"], "{on:?}: another direction");
        w.advance(1);
        send(&w, at_host("b2", "unban")).await;
        assert_eq!(covered().await, ["x1"], "{on:?}: its source ended it");
        assert_eq!(withdraw(&w, &only(&w).await).await, StatusCode::OK);
        let gone = w.listed("?attack=covered").await;
        assert!(gone.is_empty(), "{on:?}: {gone:?}");
    }
}

/// Whatever the source and vector, and also with `reports_end` off.
async fn no_unban_ends_a_rule_with_providers(db: Db) {
    let from_other = |id: &str, vector: &str| {
        let mut report = at_host(id, "unban");
        report["source"] = json!("alertmanager");
        report["vector"] = json!(vector);
        report
    };
    for on in [&[FNM, "alertmanager"][..], &[]] {
        let db = db.fresh().await;
        let w = World::with_playbooks(&db, HOLE, |settings| {
            providers(settings);
            settings.correlation = correlation(on);
        });
        let rule = create(&w).await;
        assert_eq!(send(&w, at_host("b1", "ban")).await["status"], "covered");
        let mut answers = Vec::new();
        for unban in [
            at_host("b1", "unban"),
            // It never reported anything here.
            from_other("x1", "udp_flood"),
            from_other("x2", "syn_flood"),
        ] {
            let answer = send(&w, unban.clone()).await;
            assert_eq!(answer["status"], "rule_kept", "{on:?}: {answer}");
            assert_eq!(answer["mitigation_ids"], json!([]), "{answer}");
            assert_eq!(answer["kept_mitigation_ids"], json!([rule.mitigation_id]));
            answers.push((unban, answer));
        }
        assert_eq!(only(&w).await, rule);
        assert_eq!(w.speaker.all_deletes(), 0);
        let ended = w.attack("b1").await.map(|attack| attack.ended_by.is_some());
        assert_eq!(ended, (!on.is_empty()).then_some(true));

        // The stored decision, not today's rules, answers a resend.
        assert_eq!(withdraw(&w, &rule).await, StatusCode::OK);
        for (unban, answer) in answers {
            assert_eq!(send(&w, unban).await, answer, "{on:?}");
        }
        // With no such rule, an unban without `reports_end` is stored as before.
        let answer = send(&w, from_other("x3", "udp_flood")).await;
        assert_eq!(answer["status"], "no_active_mitigation", "{answer}");
        let pop = &w.state.settings.pop;
        let stored = w
            .state
            .repo
            .find_unban_replay(pop, "alertmanager", "x3")
            .await;
        let kept = stored.unwrap().unwrap().kept_ids;
        assert_eq!(kept.is_some(), !on.is_empty(), "{kept:?}");
    }
}

/// One unban withdraws the detector's own rule and keeps the provider row.
async fn an_unban_ends_its_own_rule_and_keeps_the_providers(db: Db) {
    for on in [&[FNM][..], &[]] {
        let db = db.fresh().await;
        let w = World::new(&db, |settings| {
            providers(settings);
            settings.correlation = correlation(on);
        });
        let provider = create(&w).await;
        w.advance(1);
        // `flood` polices: another scope, so the ban makes its own rule.
        assert_eq!(send(&w, at_host("b1", "ban")).await["status"], "accepted");
        let own = w.rules().await.pop().unwrap();
        assert_eq!(own.action_type, ActionType::Police);
        w.advance(1);
        let answer = send(&w, at_host("b1", "unban")).await;
        assert_eq!(answer["status"], "withdrawn", "{on:?}: {answer}");
        assert_eq!(answer["mitigation_ids"], json!([own.mitigation_id]));
        assert_eq!(
            answer["kept_mitigation_ids"],
            json!([provider.mitigation_id])
        );
        let rules = w.rules().await;
        assert_eq!(rules[0], provider);
        assert!(!rules[1].is_active());
        assert_eq!(withdraw(&w, &provider).await, StatusCode::OK);
        assert_eq!(send(&w, at_host("b1", "unban")).await, answer, "{on:?}");
    }
}

/// An Admin's withdrawal that waits for the speaker is never called kept.
async fn a_pending_withdrawal_wins_over_an_unban(db: Db) {
    for on in [&[FNM][..], &[]] {
        let db = db.fresh().await;
        let w = World::with_playbooks(&db, HOLE, |settings| {
            providers(settings);
            settings.correlation = correlation(on);
        });
        let rule = create(&w).await;
        w.speaker.withdraw_fault.store(1, SeqCst);
        assert_eq!(withdraw(&w, &rule).await, StatusCode::ACCEPTED);
        let pending = w.state.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), 1);
        let answer = send(&w, at_host("x1", "unban")).await;
        assert_eq!(answer["status"], "no_active_mitigation", "{on:?}: {answer}");
        assert!(
            answer["kept_mitigation_ids"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{answer}"
        );
        let after = w.state.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(after[0].operation_id, pending[0].operation_id);
        assert_eq!((after.len(), &after[0].actor), (1, &pending[0].actor));
    }
}

/// The safelist, a restart and a takeover treat it as any other blackhole.
async fn the_controller_repairs_the_frozen_route_and_obeys_the_safelist(db: Db) {
    let w = World::new(&db, providers);
    let rule = create(&w).await;
    let markers = [[64500, 7, 7], [64500, 4_142_001, 1]];
    // Another process, an empty speaker and another configured marker.
    let next = World::at(&db, w.clock.clone(), |settings| {
        providers(settings);
        settings.blackhole.upstreams[1].marker = "64500:9:9".into();
        settings.blackhole.large_communities.clear();
    });
    assert!(next.speaker.routes().await.is_empty());
    reconciler(&next).reconcile().await.unwrap();
    let routes = next.speaker.routes().await;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].large_communities(), markers);
    assert_eq!(only(&next).await, rule);

    db.exempt(&format!("{HOST}/32"), true).await;
    reconciler(&next).reconcile().await.unwrap();
    assert!(next.speaker.routes().await.is_empty());
    assert!(!only(&next).await.is_active());
}

/// The answer to a create that the speaker did not confirm is 202. A dry run
/// stores the selection and sends nothing.
async fn an_unconfirmed_or_simulated_create_says_so(db: Db) {
    let w = World::new(&db, providers);
    w.speaker.fail_adds.store(true, SeqCst);
    let (status, answer) = w.call("POST", CREATE, hole(HOST, &["transit-a"])).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["announcement_outcome"], "unconfirmed");
    assert!(only(&w).await.is_active());

    let db = db.fresh().await;
    let w = World::new(&db, |settings| {
        providers(settings);
        settings.mode = OperationMode::DryRun;
    });
    let rule = create(&w).await;
    assert!(rule.is_dry_run_origin());
    assert_eq!(rule.upstreams.unwrap().providers.len(), 1);
    assert_eq!(w.speaker.inner.mutation_calls(), 0);
}

/// A pending withdrawal with a damaged route stops new rules. No answer, log line
/// or startup error quotes the part that serde does not accept.
async fn a_damaged_withdrawal_shows_no_marker(db: Db) {
    let w = World::with_playbooks(&db, HOLE, providers);
    let rule = create(&w).await;
    let logs = CapturedLogs::default();
    let _guard = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish(),
    );
    let reason = "done".to_string();
    let mut request =
        WithdrawalRequest::new(&rule, false, "operator", "alice", reason, true).unwrap();
    let damaged = (request.rule_json).replace("[64500,4142001,1]", "\"64500:4142001:1\"");
    assert_ne!(request.rule_json, damaged);
    request.rule_json = damaged;
    w.state.repo.begin_withdrawal(&request, None).await.unwrap();

    let mut said = vec![request.ownership_key().unwrap_err().to_string()];
    let path = format!("/v1/mitigations/{}/withdraw", rule.mitigation_id);
    for (path, body, expected) in [
        (CREATE, hole("203.0.113.41", &["transit-a"]), 500),
        (path.as_str(), json!({"reason": "done"}), 202),
        ("/v1/events", report("d1", "ban"), 500),
    ] {
        let (status, answer) = w.call("POST", path, body).await;
        assert_eq!(status, expected, "{path}: {answer}");
        said.push(answer.to_string());
    }
    let _ = reconciler(&w).reconcile().await;
    let mut settings = w.state.settings.clone();
    settings.bgp.rustbgpd = Some(Default::default());
    let owner = &rule.action_params.injection_owner;
    let started = crate::guardrails::check_lease_startup(
        &settings,
        w.state.announcer.as_ref(),
        w.state.repo.as_ref(),
        owner,
    );
    let started = started.await.unwrap_err().to_string();
    assert!(started.contains("unreadable recorded rule"), "{started}");
    said.push(started);
    for text in &said {
        assert!(!text.contains(SEEDED), "{text}");
    }
    let operation = request.operation_id.to_string();
    assert!(said[0].contains(&operation), "{}", said[0]);
    let logs = logs.text();
    assert!(logs.contains("invalid rule_json"), "{logs}");
    let leaked: Vec<_> = logs.lines().filter(|line| line.contains(SEEDED)).collect();
    assert!(leaked.is_empty(), "{leaked:#?}");
}

/// Which providers a rule left out is known only while it lives, and only at its POP.
async fn only_a_live_rule_of_this_pop_lists_what_it_left_out(db: Db) {
    let w = World::new(&db, providers);
    let rule = create(&w).await;
    let other = World::at(&db, w.clock.clone(), |settings| {
        providers(settings);
        settings.pop = "ams1".into();
    });
    let path = format!("{CREATE}/{}", rule.mitigation_id);
    let selected = json!({"name": "transit-a", "selected": true});
    let text = "Not checked yet. The next check starts within 30 seconds.";
    let checked = json!([
        {"name": "transit-a", "selected": true, "state": "unknown", "warning": text},
        {"name": "transit-b", "selected": false, "state": "not_selected",
            "warning": "The attack can still fill this link."},
    ]);
    for (world, lines) in [(&w, checked), (&other, json!([selected]))] {
        let (status, answer) = world.call("GET", &path, Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["upstreams"], lines, "{}", world.state.settings.pop);
    }
    assert_eq!(withdraw(&w, &rule).await, StatusCode::OK);
    let answer = w.call("GET", &path, Value::Null).await.1;
    assert_eq!(names_of(&answer), json!([selected]));
}

/// A trial of a blackhole never selects a provider, and reads as covered where an
/// Admin has one.
async fn a_trial_reads_as_covered_and_creates_nothing(db: Db) {
    let w = World::with_playbooks(&db, TRIAL, providers);
    send(&w, at_host("t0", "ban")).await;
    // It is compared with the rules of the moment it is handled.
    crate::api::handlers::drain_observations(&w.state).await;
    assert!(w.rules().await.is_empty());
    let rule = create(&w).await;
    w.advance(1);
    send(&w, at_host("t1", "ban")).await;
    assert_eq!(only(&w).await, rule);
    crate::api::handlers::drain_observations(&w.state).await;
    let path = "/v1/playbooks/observations/rules?playbook=trial";
    let (status, answer) = w.call("GET", path, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let effects: Vec<_> = (answer["observations"].as_array().unwrap().iter())
        .map(|row| (row["result"].clone(), row["effect"].clone()))
        .collect();
    assert_eq!(
        effects,
        [
            (json!("would_apply"), json!("covered")),
            (json!("would_apply"), json!("create"))
        ],
        "{answer}"
    );
    assert!(!answer.to_string().contains(SEEDED));
}

super::crossings::stores!(
    a_marker_stays_inside,
    a_request_with_providers_is_exact,
    a_ban_that_is_covered_changes_no_rule,
    a_covered_attack_stays_listed_as_long_as_the_rule,
    no_unban_ends_a_rule_with_providers,
    an_unban_ends_its_own_rule_and_keeps_the_providers,
    a_pending_withdrawal_wins_over_an_unban,
    the_controller_repairs_the_frozen_route_and_obeys_the_safelist,
    an_unconfirmed_or_simulated_create_says_so,
    a_damaged_withdrawal_shows_no_marker,
    only_a_live_rule_of_this_pop_lists_what_it_left_out,
    a_trial_reads_as_covered_and_creates_nothing,
);
