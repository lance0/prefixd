use super::*;
use crate::config::PlaybookMode;
use crate::correlation::{CorrelationEngine, MatchDimension, SourceConfig, SourceMode};
use crate::observability::metrics::METRICS_TEST_LOCK;

mod queued;

fn webhook_event(c: &crate::correlation::CorrelationConfig, id: &str) -> AttackEventInput {
    let adapter = &c.webhook_adapters[0];
    let compiled = crate::correlation::CompiledAdapter::compile(adapter).unwrap();
    let payload = serde_json::json!({
        "ip": VICTIM, "id": id, "bps": 5, "score": 30, "ratio": 0.3,
        "nested": {"ip": VICTIM, "id": id, "bps": 5, "score": 0.3}
    });
    crate::correlation::map_payload(adapter, &compiled, &payload)
        .pop()
        .unwrap()
        .unwrap()
}

async fn refused() -> Fixture {
    let f = sized(2, 1);
    {
        let mut c = f.state.correlation_config.write().await;
        c.confidence_decay_half_life_seconds = 10;
        c.sources.insert(
            "a".into(),
            SourceConfig {
                confidence_mapping: [("ban".into(), 0.9), ("alert".into(), 0.2)].into(),
                ..Default::default()
            },
        );
        c.sources.insert("b".into(), SourceConfig::default());
        c.webhook_adapters = serde_json::from_value(serde_json::json!([{
            "name": "a", "auth": {"type": "bearer"}, "default_vector": "udp_flood",
            "fields": {"victim_ip": "$.ip", "source_id": "$.id", "bps": "$.bps",
                       "confidence": "$.score"}
        }]))
        .unwrap();
    }
    let prefix = format!("{VICTIM}/32");
    f.repo.insert_safelist(&prefix, "test", None).await.unwrap();
    let first = webhook_event(&f.state.correlation_config.read().await.value, "first");
    assert_eq!(first.confidence, Some(1.0));
    ban(&f, first).await.unwrap_err();
    f.repo.remove_safelist(&prefix).await.unwrap();
    assert!(open_group(&f, "udp_flood").await.pass_stamp.is_some());
    f.repo.age_events(60);
    f
}

fn weak() -> AttackEventInput {
    let mut next = sized_event("next", "a", Some(5));
    next.confidence = Some(0.3); // With equal weights this would pass without decay.
    next
}

#[tokio::test]
async fn decay_keeps_the_pass_after_equivalent_save_restart_and_mode_round_trip() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = refused().await;
    let id = open_group(&f, "udp_flood").await.group_id;
    let mut books = f.state.playbooks.read().await.value.clone();
    f.state.playbooks.write().await.value.playbooks[1].mode = Some(PlaybookMode::Observe);
    books.playbooks[1].mode = Some(PlaybookMode::Enforce);
    books.playbooks[1]
        .correlation
        .as_mut()
        .unwrap()
        .confidence_threshold = Some(0.5);
    // An open group keeps its deadline. Authentication does not score events.
    {
        let mut c = f.state.correlation_config.write().await;
        c.window_seconds += 1;
        c.webhook_adapters[0].auth = crate::correlation::WebhookAuth::None;
    }
    let config = serde_json::to_vec(&f.state.correlation_config.read().await.value).unwrap();
    let restarted = fixture_on(
        f.repo.clone(),
        f.speaker.clone(),
        OperationMode::Enforced,
        |s, p| {
            s.correlation = serde_json::from_slice(&config).unwrap();
            *p = books;
        },
    );
    let result = ban(&restarted, weak()).await.unwrap();
    assert_eq!(result.status, "accepted");
    let group = f.repo.get_signal_group(id).await.unwrap().unwrap();
    assert!(group.derived_confidence < 0.5);
}

#[tokio::test]
async fn equivalent_save_keeps_the_pass_for_reordered_static_ports() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = fixture(OperationMode::Enforced, |settings, books| {
        correlated(1)(settings, books);
        settings.correlation.confidence_decay_half_life_seconds = 10;
        *books = Playbooks::from_yaml(&PLAYBOOKS.replace("from_event", "[53, 123]")).unwrap();
    });
    let prefix = format!("{VICTIM}/32");
    f.repo.insert_safelist(&prefix, "test", None).await.unwrap();
    ban(&f, event("first", "udp_amplification", None))
        .await
        .unwrap_err();
    f.repo.remove_safelist(&prefix).await.unwrap();
    let group = open_group(&f, "udp_amplification").await;
    assert!(group.corroboration_met);
    f.repo.age_events(60);

    let mut next = event("changed", "udp_amplification", None);
    next.confidence = Some(0.3);
    f.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("from_event", "[123, 54]")).unwrap();
    assert_eq!(
        ban(&f, next.clone()).await.unwrap().status,
        "awaiting_corroboration"
    );

    f.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("from_event", "[123, 53, 53]")).unwrap();
    next.event_id = Some("equivalent".into());
    assert_eq!(ban(&f, next).await.unwrap().status, "accepted");
}

#[tokio::test]
async fn changed_settings_recheck_an_earned_pass() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for change in [
        "scale",
        "field",
        "transform",
        "root",
        "default weight",
        "match",
        "hold",
        "action",
        "threshold",
        "half-life",
        "weight",
        "role",
        "mapping",
    ] {
        let f = refused().await;
        let before = open_group(&f, "udp_flood").await;
        {
            let mut books = f.state.playbooks.write().await;
            let mut c = f.state.correlation_config.write().await;
            match change {
                "scale" => c.webhook_adapters[0].confidence_scale = Some(100.0),
                "field" => c.webhook_adapters[0].fields.confidence = Some("$.ratio".into()),
                "transform" => {
                    c.webhook_adapters[0].transforms.insert(
                        "confidence".into(),
                        crate::correlation::WebhookTransform::UnitConversion { multiplier: 0.01 },
                    );
                }
                "root" => c.webhook_adapters[0].root_path = Some("$.nested".into()),
                "default weight" => c.default_weight = 0.4,
                "match" => books.value.playbooks[1].match_criteria.min_bps = Some(2),
                "hold" => books.value.playbooks[1].unban_hold_seconds = Some(30),
                "action" => books.value.playbooks[1].steps[0].rate_bps = Some(5000000),
                "threshold" => c.confidence_threshold = 0.6,
                "half-life" => c.confidence_decay_half_life_seconds = 5,
                "weight" => c.sources.get_mut("a").unwrap().weight = 2.0,
                "role" => {
                    let b = c.sources.get_mut("b").unwrap();
                    b.mode = SourceMode::Corroborating;
                    b.match_dimensions = vec![MatchDimension::Pop];
                }
                "mapping" => {
                    *c.sources
                        .get_mut("a")
                        .unwrap()
                        .confidence_mapping
                        .get_mut("ban")
                        .unwrap() = 0.7
                }
                _ => unreachable!(),
            }
        }
        let next = match change {
            "scale" | "field" | "transform" | "root" => {
                webhook_event(&f.state.correlation_config.read().await.value, "next")
            }
            _ => weak(),
        };
        assert_eq!(next.confidence, Some(0.3), "{change}");
        let result = ban(&f, next).await.unwrap();
        assert_eq!(result.status, "awaiting_corroboration", "{change}");
        let after = open_group(&f, "udp_flood").await;
        assert!(after.corroboration_met);
        assert_eq!(before.pass_stamp, after.pass_stamp);
        assert!(rows(&f).await.is_empty());
    }
}

#[tokio::test]
async fn loosening_allows_the_next_report_and_replaces_the_pass() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = refused().await;
    let old = open_group(&f, "udp_flood").await;
    f.state
        .correlation_config
        .write()
        .await
        .confidence_threshold = 0.8;
    assert_eq!(
        ban(&f, weak()).await.unwrap().status,
        "awaiting_corroboration"
    );
    f.state
        .correlation_config
        .write()
        .await
        .confidence_threshold = 0.2;
    let mut next = weak();
    next.event_id = Some("third".into());
    assert_eq!(ban(&f, next).await.unwrap().status, "accepted");
    let stored = f
        .repo
        .get_signal_group(old.group_id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(stored.pass_stamp, old.pass_stamp);
    assert!(stored.pass_stamp.is_some());
}

#[tokio::test]
async fn historical_true_without_a_stamp_must_pass_again() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = sized(2, 1);
    let mut group = CorrelationEngine::create_group(VICTIM, "udp_flood", 300);
    group.playbook_name = Some("small".into());
    group.corroboration_met = true;
    f.repo.insert_signal_group(&group, None).await.unwrap();
    assert_eq!(
        ban(&f, weak()).await.unwrap().status,
        "awaiting_corroboration"
    );
    let stored = open_group(&f, "udp_flood").await;
    assert!(stored.corroboration_met && stored.pass_stamp.is_none());
}
