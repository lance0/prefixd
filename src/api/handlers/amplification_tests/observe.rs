//! An observing playbook never takes part in a real decision (ADR 044).
use super::*;
use crate::config::PlaybookMode;
use crate::correlation::{MatchDimension, SourceConfig, SourceMode};
use crate::db::MockPause;
use crate::domain::EventOutcome;
use crate::observability::metrics::METRICS_TEST_LOCK;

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
        old.ingested_at -= chrono::Duration::seconds(300);
        f.repo.insert_event(&old).await.unwrap();
        let mut seeded = group(&f).await;
        f.repo
            .add_event_to_group(seeded.group_id, old.event_id, 1.0, None)
            .await
            .unwrap();
        seeded.derived_confidence = 0.5;
        f.repo.update_signal_group(&seeded, None).await.unwrap();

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
        assert_eq!(
            first.unwrap().mitigation_ids.len(),
            usize::from(enforcing_first)
        );

        let mut next = event("next", "udp_flood", None);
        next.victim_ip = "203.0.113.11".into();
        let next = ban(&f, next).await.unwrap();
        assert_eq!(next.mitigation_ids.len(), usize::from(!enforcing_first));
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
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(GATED);
    let sample = serde_json::json!({
        "event": {"source": "a", "victim_ip": VICTIM, "vector": "udp_flood"},
        "policy": {"kind": "loaded"},
    });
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
    let report: serde_json::Value = serde_json::from_slice(&bytes.unwrap()).unwrap();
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
