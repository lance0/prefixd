//! An observing playbook never takes part in a real decision (ADR 044).
use super::*;
use crate::config::PlaybookMode;
use crate::correlation::{MatchDimension, SourceConfig, SourceMode};
use crate::db::MockPause;
use crate::domain::EventOutcome;
use crate::observability::metrics::METRICS_TEST_LOCK;

mod record;

fn loaded(books: &str) -> Fixture {
    fixture(OperationMode::Enforced, |settings, playbooks| {
        correlated(3)(settings, playbooks);
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.correlation.confidence_decay_half_life_seconds = 60;
        settings.correlation.sources.insert(
            "telemetry".into(),
            SourceConfig {
                weight: 1.0,
                r#type: "telemetry".into(),
                confidence_mapping: Default::default(),
                mode: SourceMode::Corroborating,
                match_dimensions: vec![MatchDimension::Pop],
                reports_end: None,
                heartbeat_interval_seconds: None,
                heartbeat_traffic: None,
            },
        );
        *playbooks = Playbooks::from_yaml(books).unwrap();
    })
}

async fn set_mode(f: &Fixture, name: &str, mode: PlaybookMode) {
    let mut guard = f.state.playbooks.write().await;
    let book = guard.value.playbooks.iter_mut().find(|b| b.name == name);
    book.unwrap().mode = Some(mode);
}

async fn group(f: &Fixture) -> crate::correlation::SignalGroup {
    let mut groups = f.repo.list_open_signal_groups().await.unwrap();
    assert_eq!(groups.len(), 1);
    groups.remove(0)
}

const SIZED: &str = "
playbooks:
  - name: large
    match: {vector: udp_flood, min_bps: 1000}
    correlation: {min_sources: 3}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 900}]
  - name: tuned
    mode: observe
    match: {vector: udp_flood, min_bps: 1}
    correlation: {min_sources: 1}
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 600}]
  - name: small
    match: {vector: udp_flood, min_bps: 1}
    correlation: {min_sources: 1}
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]
";

/// While `large` waits, the enforced `small` renews its rule on its own timers
/// although an observing copy sits above it. Once `small` observes too, no
/// playbook renews the rule.
#[tokio::test]
async fn renewal_sees_enforced_playbooks_only() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(SIZED);
    let earned = ban(&f, sized_event("s1", "a", Some(5))).await.unwrap();
    let id = earned.mitigation_ids[0];
    let record = get(&f, id).await.policy_record().unwrap().clone();
    assert_eq!(record.selection.playbook, "small");

    let renewed = ban(&f, sized_event("l1", "a", Some(5000))).await.unwrap();
    assert_eq!(renewed.status, "extended", "{renewed:?}");
    assert!(renewed.reason.unwrap().ends_with("under playbook small."));

    set_mode(&f, "small", PlaybookMode::Observe).await;
    let before = rows(&f).await;
    let waiting = ban(&f, sized_event("l2", "a", Some(5000))).await.unwrap();
    assert_eq!(waiting.status, "awaiting_corroboration", "{waiting:?}");
    assert_eq!(rows(&f).await, before);
}

const GATED: &str = "
playbooks:
  - name: tuned
    mode: observe
    match: {vector: udp_flood}
    correlation: {min_sources: 1, confidence_decay_half_life_seconds: 0}
    steps: [{action: police, rate_bps: 1000000, ttl_seconds: 600}]
  - name: plain
    match: {vector: udp_flood}
    correlation: {min_sources: 2, confidence_decay_half_life_seconds: 0}
    steps: [{action: police, rate_bps: 2000000, ttl_seconds: 120}]
";

/// A lenient gate on an observing playbook neither passes nor names a group,
/// also when it is the only playbook that matches.
#[tokio::test]
async fn an_observing_playbook_never_names_or_passes_a_group() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for enforced in [true, false] {
        let f = loaded(GATED);
        if !enforced {
            set_mode(&f, "plain", PlaybookMode::Observe).await;
        }
        let response = ban(&f, sized_event("e1", "a", None)).await.unwrap();
        // With no enforced match, the global gate of three sources waits.
        assert_eq!(response.status, "awaiting_corroboration", "{response:?}");
        assert!(rows(&f).await.is_empty());
        assert_eq!(f.speaker.mutation_calls(), 0);
        let group = group(&f).await;
        assert_eq!(group.playbook_name.as_deref(), enforced.then_some("plain"));
        assert!(!group.corroboration_met);
    }
}

async fn corroborate(f: &Fixture) {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let signal = serde_json::json!({
        "source": "telemetry", "pop": f.state.settings.pop, "vector": "udp_flood",
        "confidence": 0.9,
    });
    let response = crate::api::create_test_router(f.state.clone())
        .oneshot(
            Request::post("/v1/signals/corroborator")
                .header("content-type", "application/json")
                .body(Body::from(signal.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}

/// The group stores the name of the playbook that waited. A corroborating
/// signal passes it only while that playbook enforces.
#[tokio::test]
async fn a_corroborating_signal_never_passes_a_group_for_an_observing_playbook() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for mode in [PlaybookMode::Enforce, PlaybookMode::Observe] {
        let f = loaded(GATED);
        ban(&f, sized_event("e1", "a", None)).await.unwrap();
        set_mode(&f, "plain", mode).await;
        corroborate(&f).await;
        let group = group(&f).await;
        assert_eq!(group.source_count, 2);
        assert_eq!(group.corroboration_met, mode == PlaybookMode::Enforce);
        if mode == PlaybookMode::Enforce {
            let book = f.state.playbooks.read().await.value.playbooks[1].clone();
            let key = crate::correlation::pass_fingerprint(
                &f.state.correlation_config.read().await.value,
                Some(&book),
            );
            assert!(group.passed_under(&key));
            f.state
                .correlation_config
                .write()
                .await
                .confidence_threshold = 0.7;
            let new_key = crate::correlation::pass_fingerprint(
                &f.state.correlation_config.read().await.value,
                Some(&book),
            );
            let pop = &f.state.settings.pop;
            for paused in [true, false] {
                f.repo
                    .set_automation(pop, paused, "admin", Some("maintenance"), None, None)
                    .await
                    .unwrap();
                corroborate(&f).await;
                let stored = f
                    .repo
                    .get_signal_group(group.group_id)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(stored.passed_under(if paused { &key } else { &new_key }));
                assert!(rows(&f).await.is_empty());
            }
        }
    }
}

/// Reconciliation decays a group by its playbook's own half-life, here none,
/// and falls back to the global one when that playbook only observes.
#[tokio::test]
async fn reconciliation_ignores_an_observing_playbooks_gate() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for mode in [PlaybookMode::Enforce, PlaybookMode::Observe] {
        let f = loaded(GATED);
        ban(&f, sized_event("e1", "a", None)).await.unwrap();
        // A second report of the same group, five half-lives old.
        let mut old = crate::domain::AttackEvent::from_input(sized_event("e0", "b", None));
        old.confidence = Some(0.1);
        old.ingested_at -= jiff::SignedDuration::from_secs(300);
        f.repo.insert_event(&old).await.unwrap();
        let mut seeded = group(&f).await;
        f.repo
            .add_event_to_group(seeded.group_id, old.event_id, 1.0, None)
            .await
            .unwrap();
        seeded.derived_confidence = 0.5;
        f.repo
            .update_signal_group(&seeded, crate::db::GroupRefresh::Members(0), None)
            .await
            .unwrap();

        set_mode(&f, "plain", mode).await;
        crate::scheduler::ReconciliationLoop::new(
            f.state.repo.clone(),
            f.state.announcer.clone(),
            30,
            false,
            f.state.fence.clone(),
        )
        .with_app_state(f.state.clone())
        .reconcile()
        .await
        .unwrap();
        let after = group(&f).await;
        let decayed = after.derived_confidence > 0.8;
        assert_eq!(decayed, mode == PlaybookMode::Observe, "{after:?}");
        assert!(!after.corroboration_met);
    }
}

/// A ban that already read its playbooks finishes under them. The next one
/// sees the switch, in either direction.
#[tokio::test]
async fn a_switch_during_a_ban_applies_to_the_next_event() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for enforcing_first in [true, false] {
        let f = fixture(OperationMode::Enforced, |_, _| {});
        let mode = |enforce| match enforce {
            true => PlaybookMode::Enforce,
            false => PlaybookMode::Observe,
        };
        set_mode(&f, "udp_flood_police", mode(enforcing_first)).await;
        let pause = Arc::new(MockPause::default());
        *f.repo.after_event_insert.lock().unwrap() = Some(pause.clone());
        let switch = async {
            tokio::time::timeout(std::time::Duration::from_secs(5), pause.entered.notified())
                .await
                .expect("the ban stored its event");
            assert!(rows(&f).await.is_empty());
            set_mode(&f, "udp_flood_police", mode(!enforcing_first)).await;
            pause.release.notify_one();
        };
        let (first, ()) = tokio::join!(ban(&f, event("first", "udp_flood", None)), switch);
        let first = first.unwrap();
        assert_eq!(first.mitigation_ids.len(), usize::from(enforcing_first));
        // The snapshot that gives the enforced list also gives the observing one.
        let recorded = record::seen(&f).await.len();
        assert_eq!(recorded, usize::from(!enforcing_first));

        let mut next = event("next", "udp_flood", None);
        next.victim_ip = "203.0.113.11".into();
        let next = ban(&f, next).await.unwrap();
        assert_eq!(next.mitigation_ids.len(), usize::from(!enforcing_first));
        assert_eq!(record::seen(&f).await.len(), 1);
        let stored = |id| f.repo.find_ban_event_by_external_id("amp-test", id);
        for (id, enforced) in [("first", enforcing_first), ("next", !enforcing_first)] {
            let expected = match enforced {
                true => EventOutcome::Mitigated,
                false => EventOutcome::NoPlaybook,
            };
            assert_eq!(stored(id).await.unwrap().unwrap().outcome.outcome, expected);
        }
        assert_eq!(rows(&f).await.len(), 1);
        assert_eq!(f.speaker.announced_count().await, 1);
    }
}

/// Preview and ingest agree on the real choice, and preview explains what the
/// observing playbook would send if it alone were switched to enforce.
#[tokio::test]
async fn preview_lists_an_observing_playbook_apart_from_the_real_choice() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(GATED);
    let sample = serde_json::json!({
        "event": {"source": "a", "victim_ip": VICTIM, "vector": "udp_flood"},
        "policy": {"kind": "loaded"},
    });
    let report = preview(&f, &sample).await;
    let policy = &report["policy"];
    assert_eq!(policy["rules"][0]["selection"]["playbook"], "plain");
    assert_eq!(policy["thresholds"]["min_sources"], 2);
    let observed = policy["observed"].as_array().unwrap();
    assert_eq!(observed.len(), 1, "{report}");
    assert_eq!(observed[0]["playbook"], "tuned");
    assert_eq!(observed[0]["status"], "selected");
    assert_eq!(observed[0]["thresholds"]["min_sources"], 1);
    assert_eq!(observed[0]["rules"][0]["rate_bps"], 1_000_000);
    assert_eq!(f.repo.write_attempts(), 0);
}

async fn preview(f: &Fixture, sample: &serde_json::Value) -> serde_json::Value {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let response = crate::api::create_test_router(f.state.clone())
        .oneshot(
            Request::post("/v1/events/preview")
                .header("content-type", "application/json")
                .body(Body::from(sample.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await;
    serde_json::from_slice(&bytes.unwrap()).unwrap()
}

/// 256 rules is the limit of the whole answer. A trial over it is marked and
/// never hides the real result, whether it is too large alone or with another.
#[tokio::test]
async fn an_observing_trial_over_the_preview_limit_is_marked() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let rule = |n: u32| {
        let rate = n * 1_000_000;
        format!(
            "{{match: {{src_ports: [1, {}]}}, action: police, rate_bps: {rate}}}",
            n + 1
        )
    };
    let book = |name: &str, rules: u32| {
        let rules: Vec<_> = (1..=rules).map(rule).collect();
        format!(
            "  - {{name: {name}, mode: observe, match: {{vector: udp_amplification}}, steps: [{{ttl_seconds: 60, rules: [{}]}}]}}\n",
            rules.join(", ")
        )
    };
    let books = format!(
        "playbooks:\n{}{}{}{}  - {{name: real, match: {{vector: udp_flood}}, steps: [{{action: police, rate_bps: 1000000, ttl_seconds: 60}}]}}\n",
        book("alone", 257),
        book("first", 130),
        book("second", 130),
        book("small", 2)
    );
    let f = loaded(&books);
    let sample = serde_json::json!({
        "event": {
            "source": "a", "victim_ip": VICTIM, "vector": "udp_amplification",
            "top_src_ports": [53],
        },
        "policy": {"kind": "loaded"},
    });
    let report = preview(&f, &sample).await;
    let policy = &report["policy"];
    assert_eq!(
        policy["rules"][0]["selection"]["playbook"], "real",
        "{report}"
    );
    let observed: Vec<_> = policy["observed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            (
                o["playbook"].as_str().unwrap(),
                o["status"].as_str().unwrap(),
                o["rules"].as_array().unwrap().len(),
            )
        })
        .collect();
    let expected = [
        ("alone", "too_large", 0),
        ("first", "selected", 130),
        ("second", "too_large", 0),
        ("small", "selected", 2),
    ];
    assert_eq!(observed, expected);
}

/// Only the rule limit makes a trial `too_large`. A trial that policy refuses,
/// here an IPv6 sample under an IPv4-only VPN default, keeps its code.
#[tokio::test]
async fn a_refused_trial_is_not_called_too_large() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = fixture(OperationMode::Enforced, |settings, playbooks| {
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.bgp = crate::config::parse_yaml(
            "mode: mock\nlocal_asn: 64500\nrouter_id: 192.0.2.1\ndefault_scope: TRANSIT\nvpn_scopes:\n  TRANSIT: {family: ipv4, rd: '64500:40', route_targets: ['64500:777']}\n",
        )
        .unwrap();
        *playbooks = Playbooks::from_yaml(GATED).unwrap();
    });
    let victim = "2001:db8::10";
    f.state.inventory.write().await.customers[0].prefixes = vec!["2001:db8::/32".into()];
    let sample = serde_json::json!({
        "event": {"source": "a", "victim_ip": victim, "vector": "udp_flood"},
        "policy": {"kind": "loaded"},
    });
    let report = preview(&f, &sample).await;
    let policy = &report["policy"];
    assert_eq!(policy["status"], "refused", "{report}");
    let observed = &policy["observed"][0];
    assert_eq!(observed["status"], "refused", "{report}");
    assert_eq!(observed["code"], "validation_failed", "{report}");
    assert_eq!(observed["code"], policy["code"], "{report}");
}

/// Simulations are not live rules. A rule that no record attributes is counted
/// apart unless it is a manual one.
#[tokio::test]
async fn a_switch_report_leaves_out_simulations_and_counts_unattributed_rules() {
    use crate::domain::StoredPolicyDecision;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = fixture(OperationMode::Enforced, |_, _| {});
    let made = ban(&f, event("e", "udp_flood", None)).await.unwrap();
    let real = get(&f, made.mitigation_ids[0]).await;
    let mut simulated = real.clone();
    simulated.origin_mode = Some(OperationMode::DryRun);
    let mut unreadable = real.clone();
    unreadable.policy_decision = Some(StoredPolicyDecision::Unreadable(serde_json::json!({})));
    let mut manual = real.clone();
    manual.policy_decision = None;
    manual.vector = AttackVector::Unknown;
    manual.reason = "operator request".into();
    // Admitted before records existed, also by an `unknown` playbook.
    let mut older = real.clone();
    older.policy_decision = None;
    let mut older_unknown = older.clone();
    older_unknown.vector = AttackVector::Unknown;
    let running = f.state.playbooks.read().await.value.clone();
    set_mode(&f, "udp_flood_police", PlaybookMode::Observe).await;
    let new = f.state.playbooks.read().await.value.clone();
    let switches = running.observe_switches(&new, &running.mode_changes(&new));
    let report = |live: Option<&[Mitigation]>| {
        let reports = crate::api::handlers::observe::report_switches(switches.clone(), &[], live);
        serde_json::to_value(&reports[0]).unwrap()
    };
    let found = report(Some(&[
        real,
        simulated,
        unreadable,
        manual,
        older,
        older_unknown,
    ]));
    assert_eq!(found["live_rule_count"], 1);
    assert_eq!(found["unattributed_rule_count"], 3);
    let unread = report(None);
    for field in ["live_rules", "live_rule_count", "unattributed_rule_count"] {
        assert!(unread[field].is_null(), "{field}");
    }
}

/// A check answers with the list, revision and load time of one moment, also
/// when another save lands while it reads the live rules.
#[tokio::test]
async fn a_check_answers_from_one_snapshot() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(GATED);
    let app = crate::api::create_test_router(f.state.clone());
    let loaded_at = *f.state.playbooks_loaded_at.read().await;
    let (mut books, revision) = {
        let guard = f.state.playbooks.read().await;
        let books = guard.value.clone().with_explicit_modes();
        (books, guard.revision.clone())
    };
    books.playbooks[1].mode = Some(PlaybookMode::Observe);
    let body = serde_json::json!({
        "playbooks": books.playbooks, "revision": revision, "check_only": true,
    });
    let pause = Arc::new(MockPause::default());
    *f.repo.after_active_read.lock().unwrap() = Some(pause.clone());
    let save = async {
        pause.entered.notified().await;
        let mut guard = f.state.playbooks.write().await;
        guard.value.playbooks.clear();
        guard.revision = "later".into();
        *f.state.playbooks_loaded_at.write().await =
            loaded_at + jiff::SignedDuration::from_hours(1);
        pause.release.notify_one();
    };
    let request = Request::put("/v1/config/playbooks")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let both = async { tokio::join!(app.oneshot(request), save) };
    let (response, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), both)
        .await
        .expect("the live read is held and released");
    let bytes = axum::body::to_bytes(response.unwrap().into_body(), 1 << 20).await;
    let answer: serde_json::Value = serde_json::from_slice(&bytes.unwrap()).unwrap();
    assert_eq!(answer["revision"], revision, "{answer}");
    assert_eq!(answer["total_playbooks"], 2, "{answer}");
    assert_eq!(
        answer["loaded_at"],
        crate::time::rfc3339(loaded_at),
        "{answer}"
    );
}
