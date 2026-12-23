//! Keep the 0.30.0 wire match while admitting a distinct-equivalent event.
use super::{authority, common, contract};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    bgp::FlowSpecAnnouncer,
    config::{BgpConfig, OperationMode},
    db::{Repository, RepositoryTrait, init_postgres_pool},
    domain::{
        ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
        MitigationStatus, SpeakerTarget, mitigation_rule, request_withdrawal,
    },
    observability::metrics,
    scheduler::ReconciliationLoop,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

async fn post(state: &Arc<AppState>, path: &str, body: Value, expected: StatusCode) -> Value {
    let response = prefixd::api::create_test_router(state.clone())
        .oneshot(
            Request::post(path)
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
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, expected, "{result}");
    result
}

pub async fn run(bgp: BgpConfig, speaker: Arc<dyn FlowSpecAnnouncer>) {
    let (_postgres, url) = common::start_postgres_own().await;
    let mut settings = common::test_settings();
    settings.bgp = bgp;
    settings.mode = OperationMode::Enforced;
    settings.guardrails.max_ports = 5;
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    let pool = init_postgres_pool(&url).await.unwrap();
    let repo = Arc::new(Repository::new(pool.clone()));
    let binding = repo
        .register_speaker_target(&settings.pop, &target, false)
        .await
        .unwrap();
    let state = AppState::new(
        settings.clone(),
        common::test_inventory(),
        common::test_playbooks(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding.clone())
    .unwrap();
    let adds = metrics::ANNOUNCEMENTS_TOTAL
        .with_label_values(&[metrics::backend_label(speaker.backend()), "announced"]);
    let event = |ip: &str, ports: &[u16]| {
        json!({"source":"fastnetmon", "timestamp":jiff::Timestamp::now(),
        "victim_ip":ip, "vector":"udp_flood", "top_dst_ports":ports, "confidence":0.99})
    };
    let victim = "203.0.113.14";
    let created = post(
        &state,
        "/v1/events",
        event(victim, &[1, 2, 3, 4, 5, 6]),
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(created["status"], "accepted", "{created}");
    let ids: Vec<uuid::Uuid> = serde_json::from_value(created["mitigation_ids"].clone()).unwrap();
    assert_eq!(ids.len(), 2, "{created}");
    assert_eq!(
        created["rules"][0]["scope"]["dst_ports"],
        json!([1, 2, 3, 4, 5])
    );
    assert_eq!(created["rules"][1]["scope"]["dst_ports"], json!([6]));
    assert_eq!(created["rules"][0]["rate_bps"], json!(5_000_000));
    assert_eq!(created["rules"][1]["rate_bps"], json!(5_000_000));
    let first = repo.get_mitigation(ids[0]).await.unwrap().unwrap();
    let second = repo.get_mitigation(ids[1]).await.unwrap().unwrap();
    assert_eq!(first.match_criteria.dst_ports, [1, 2, 3, 4, 5]);
    assert_eq!(second.match_criteria.dst_ports, [6]);
    assert_eq!(first.action_params.rate_bps, Some(5_000_000));
    assert_eq!(second.action_params.rate_bps, Some(5_000_000));
    let expected = [
        mitigation_rule(&first).unwrap(),
        mitigation_rule(&second).unwrap(),
    ];
    contract::wait_inventory(speaker.as_ref(), &expected)
        .await
        .unwrap();
    let before_repeat = adds.get();
    let repeated = post(
        &state,
        "/v1/events",
        event(victim, &[6, 5, 3, 1, 2, 4, 1]),
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(repeated["status"], "extended", "{repeated}");
    let repeated_ids: Vec<uuid::Uuid> =
        serde_json::from_value(repeated["mitigation_ids"].clone()).unwrap();
    let mut sorted_original = ids.clone();
    let mut sorted_repeated = repeated_ids;
    sorted_original.sort();
    sorted_repeated.sort();
    assert_eq!(sorted_repeated, sorted_original);
    let repeated_event_id = repeated["event_id"].as_str().unwrap().to_string();
    let repeated_event_uuid: uuid::Uuid = repeated_event_id.parse().unwrap();
    let first_event_id = created["event_id"].as_str().unwrap();
    let first_event_uuid: uuid::Uuid = first_event_id.parse().unwrap();
    for (id, ports) in ids.iter().zip([&[1, 2, 3, 4, 5][..], &[6][..]]) {
        let row = repo.get_mitigation(*id).await.unwrap().unwrap();
        assert_eq!(row.match_criteria.dst_ports, ports);
        assert_eq!(row.triggering_event_id.to_string(), first_event_id);
        assert_eq!(row.last_event_id.to_string(), repeated_event_id);
    }
    let first_reported: String =
        sqlx::query_scalar("SELECT top_dst_ports_json FROM events WHERE event_id = $1")
            .bind(first_event_uuid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(first_reported, "[1,2,3,4,5,6]");
    let repeated_reported: String =
        sqlx::query_scalar("SELECT top_dst_ports_json FROM events WHERE event_id = $1")
            .bind(repeated_event_uuid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(repeated_reported, "[6,5,3,1,2,4,1]");
    contract::wait_inventory(speaker.as_ref(), &expected)
        .await
        .unwrap();
    assert_eq!(adds.get(), before_repeat);
    for id in &ids {
        post(
            &state,
            &format!("/v1/mitigations/{id}/withdraw"),
            json!({"reason":"retire new route"}),
            StatusCode::OK,
        )
        .await;
    }
    contract::wait_inventory(speaker.as_ref(), &[])
        .await
        .unwrap();

    let legacy = [9003, 9001, 9002, 9001];
    for (ip, restart) in [("203.0.113.12", false), ("203.0.113.13", true)] {
        // Seed outside new admission: v0.30.0 hashed the set but persisted every term.
        let mut owner = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: Some("cust_integration".into()),
                service_id: None,
                pop: settings.pop.clone(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{ip}/32"),
                    protocol: Some(17),
                    dst_ports: legacy.to_vec(),
                    ..Default::default()
                },
                action_type: ActionType::Police,
                action_params: ActionParams {
                    rate_bps: Some(10_000_000),
                    ..Default::default()
                },
                ttl_seconds: 60,
                unban_hold_seconds: 0,
                reason: "legacy detector".into(),
            },
            ip.into(),
            AttackVector::UdpFlood,
        );
        owner.activate();
        owner.origin_mode = Some(OperationMode::Enforced);
        let id = owner.mitigation_id;
        repo.insert_mitigation(&owner).await.unwrap();
        let original = mitigation_rule(&owner).unwrap();
        assert_eq!(original.nlri.dst_ports, legacy);
        speaker
            .announce(&original, authority::auth())
            .await
            .unwrap();
        let expected = std::slice::from_ref(&original);
        contract::wait_inventory(speaker.as_ref(), expected)
            .await
            .unwrap();
        let before = adds.get();
        let reconciler =
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, authority::fence())
                .with_app_state(state.clone());
        reconciler.reconcile().await.unwrap();
        let response = post(
            &state,
            "/v1/events",
            event(ip, &[9002, 9003, 9001]),
            StatusCode::ACCEPTED,
        )
        .await;
        assert_eq!(response["status"], "extended", "{response}");
        assert_eq!(response["mitigation_ids"], json!([id]));
        let extended = repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(extended.match_criteria.dst_ports, legacy);
        assert!(extended.expires_at > owner.expires_at);
        assert_eq!(json!(extended.last_event_id), response["event_id"]);
        reconciler.reconcile().await.unwrap();
        contract::wait_inventory(speaker.as_ref(), expected)
            .await
            .unwrap();
        assert_eq!(adds.get(), before);
        if !restart {
            post(
                &state,
                &format!("/v1/mitigations/{id}/withdraw"),
                json!({"reason":"retire legacy route"}),
                StatusCode::OK,
            )
            .await;
            contract::wait_inventory(speaker.as_ref(), &[])
                .await
                .unwrap();
            continue;
        }
        let pending = request_withdrawal(
            repo.as_ref(),
            &extended,
            false,
            "operator",
            "upgrade",
            "retire after restart".into(),
            true,
            Some(&binding),
        )
        .await
        .unwrap();
        assert_eq!(pending.flowspec_rule().unwrap().nlri.dst_ports, legacy);
        drop(reconciler);
        drop(state);
        drop(repo);
        pool.close().await;
        let fresh = Arc::new(Repository::new(init_postgres_pool(&url).await.unwrap()));
        let rebound = fresh
            .register_speaker_target(&settings.pop, &target, false)
            .await
            .unwrap();
        let saved = fresh
            .pending_withdrawals(Some(&settings.pop))
            .await
            .unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].operation_id, pending.operation_id);
        assert_eq!(saved[0].rule_json, pending.rule_json);
        ReconciliationLoop::new(
            fresh.clone(),
            speaker.clone(),
            30,
            false,
            authority::fence(),
        )
        .with_speaker_binding(rebound)
        .reconcile()
        .await
        .unwrap();
        contract::wait_inventory(speaker.as_ref(), &[])
            .await
            .unwrap();
        assert_eq!(
            fresh.get_mitigation(id).await.unwrap().unwrap().status,
            MitigationStatus::Withdrawn
        );
        assert!(fresh.pending_withdrawals(None).await.unwrap().is_empty());
        assert_eq!(adds.get(), before);
        return;
    }
}
