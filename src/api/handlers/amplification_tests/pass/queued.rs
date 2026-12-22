use super::*;
use axum::{body::Body, http::Request};
use futures_util::{FutureExt, poll};
use serde_json::{Value, json};
use tower::ServiceExt;

#[tokio::test]
async fn queued_webhook_score() {
    check_mapping("scores").await;
}

#[tokio::test]
async fn queued_fastnetmon_host_score() {
    check_mapping("fastnetmon").await;
}

#[tokio::test]
async fn queued_fastnetmon_hostgroup_score() {
    check_mapping("fastnetmon-hostgroup").await;
}

async fn check_mapping(source: &str) {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let prefix = source == "fastnetmon-hostgroup";
    let webhook = source == "scores";
    let victim = if prefix { "203.0.113.0/24" } else { VICTIM };
    // FastNetMon normalizes partial_block to ban after scoring it.
    let action = if prefix { "ban" } else { "partial_block" };
    for change in [true, false] {
        let f = fixture(OperationMode::Enforced, |s, books| {
            correlated(1)(s, books);
            s.http.auth.mode = crate::config::AuthMode::None;
            s.quotas.max_active_per_pop = 1;
            s.correlation.confidence_threshold = 0.8;
            if prefix {
                s.guardrails.allow_detector_prefix = true;
                s.guardrails.detector_prefix_sources = vec![source.into()];
                s.guardrails.dst_prefix_minlen = 24;
                books.playbooks[0].match_criteria.scope = crate::config::EventScope::Prefix;
            }
        });
        {
            let mut c = f.state.correlation_config.write().await;
            if webhook {
                c.webhook_adapters = serde_json::from_value(json!([{
                    "name":source, "auth":{"type":"none"}, "default_vector":"udp_flood",
                    "fields":{"victim_ip":"$.ip", "source_id":"$.id", "confidence":"$.score"}
                }]))
                .unwrap();
            } else {
                c.sources.insert(
                    source.into(),
                    SourceConfig {
                        confidence_mapping: [(action.into(), 1.0)].into(),
                        ..Default::default()
                    },
                );
            }
        }
        // Prefix bans check the safelist before correlation. Fill the quota only
        // at final admission so all three routes leave a scored group open.
        let probe = fixture(OperationMode::Enforced, |_, _| {});
        let mut other = event("other", "udp_flood", None);
        other.victim_ip = "203.0.113.11".into();
        ban(&probe, other).await.unwrap();
        let mut occupied = rows(&probe).await.pop().unwrap();
        let row = occupied.clone();
        let repo = f.repo.clone();
        *f.repo.before_admission.lock().unwrap() = Some(Box::new(move || {
            repo.insert_mitigation(&row)
                .now_or_never()
                .unwrap()
                .unwrap();
        }));

        let app = crate::api::create_test_router(f.state.clone());
        let post = |id: &str| {
            let (path, body) = if webhook {
                (
                    "/v1/signals/webhook/scores",
                    json!({"ip":victim,"id":id,"score":30}),
                )
            } else {
                (
                    "/v1/signals/fastnetmon",
                    json!({"ip":victim, "action":action,
                    "alert_scope":if prefix { "hostgroup" } else { "host" },
                    "hostgroup_networks":[victim], "attack_details":{
                        "attack_uuid":id, "incoming_udp_pps":5000, "incoming_tcp_pps":0,
                        "incoming_syn_tcp_pps":0, "incoming_icmp_pps":0
                    }}),
                )
            };
            let request = Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = app.clone().oneshot(request);
            async move {
                let body = response.await.unwrap().into_body();
                let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
                let mut value: Value = serde_json::from_slice(&bytes).unwrap();
                if webhook {
                    value["results"][0].take()
                } else {
                    value
                }
            }
        };
        let guard = f.state.mitigation_lock.lock().await;
        let mut first = std::pin::pin!(post("first"));
        assert!(poll!(&mut first).is_pending());
        if change {
            let mut c = f.state.correlation_config.try_write().unwrap();
            if webhook {
                c.webhook_adapters[0].confidence_scale = Some(100.0);
            } else {
                c.sources
                    .get_mut(source)
                    .unwrap()
                    .confidence_mapping
                    .insert(action.into(), 0.3);
            }
        }
        drop(guard);
        let refused = first.await;
        assert!(refused.to_string().contains("quota"), "{refused}");
        let group = f
            .repo
            .find_open_group(victim, "udp_flood")
            .await
            .unwrap()
            .unwrap();
        let members = f
            .repo
            .list_signal_group_events(group.group_id)
            .await
            .unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].confidence, Some(1.0));
        if webhook && !change {
            // A low report mapped during a temporary edit must not consume or
            // replace the pass when the original settings win the lock again.
            let guard = f.state.mitigation_lock.lock().await;
            let config = &f.state.correlation_config;
            config.write().await.webhook_adapters[0].confidence_scale = Some(100.0);
            let mut queued = std::pin::pin!(post("temporary"));
            assert!(poll!(&mut queued).is_pending());
            config.try_write().unwrap().webhook_adapters[0].confidence_scale = None;
            drop(guard);
            let refused = queued.await;
            assert!(refused.to_string().contains("quota"), "{refused}");
            let stored = open_group(&f, "udp_flood").await;
            assert_eq!(stored.pass_stamp, group.pass_stamp);
        }
        occupied.status = MitigationStatus::Withdrawn;
        f.repo.update_mitigation(&occupied).await.unwrap();
        if change {
            let second = post("second").await;
            assert_eq!(second["status"], "awaiting_corroboration", "{source}");
            let members = f
                .repo
                .list_signal_group_events(group.group_id)
                .await
                .unwrap();
            assert_eq!(members.len(), 2);
            assert!(members.iter().any(|m| m.confidence == Some(0.3)));
            assert!(group.pass_stamp.is_none());
        } else {
            assert!(group.pass_stamp.is_some());
            let mut low = event("second", "udp_flood", None);
            low.source = source.into();
            low.victim_ip = victim.into();
            low.confidence = Some(0.3);
            assert_eq!(ban(&f, low).await.unwrap().status, "accepted");
        }
    }
}
