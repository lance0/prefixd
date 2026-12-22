mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{
    AppState,
    api::create_test_router,
    bgp::{FlowSpecReader, MockAnnouncer},
    config::{Customer, Inventory, OperationMode, PolicyProfile},
    db::{MockRepository, RepositoryTrait},
    domain::AttackVector,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

fn state(
    vector: AttackVector,
    relaxed_v6: bool,
) -> (Arc<AppState>, Arc<MockRepository>, Arc<MockAnnouncer>) {
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    if relaxed_v6 {
        settings.guardrails.dst_prefix_minlen_v6 = Some(32);
    }
    let inventory = Inventory::new(vec![Customer {
        customer_id: "family-test".into(),
        name: "Address family test".into(),
        prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
        policy_profile: PolicyProfile::Normal,
        services: vec![],
    }]);
    let mut playbooks = common::test_playbooks();
    playbooks.playbooks[0].match_criteria.vector = vector;
    let state = AppState::new(
        settings,
        inventory,
        playbooks,
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    (state, repo, speaker)
}

fn prefix_state(
    allow_detector_prefix: bool,
    sources: Vec<&str>,
    prefixes: Vec<&str>,
) -> (Arc<AppState>, Arc<MockRepository>, Arc<MockAnnouncer>) {
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(MockAnnouncer::new());
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.guardrails.allow_detector_prefix = allow_detector_prefix;
    settings.guardrails.detector_prefix_sources = sources.into_iter().map(str::to_string).collect();
    settings.guardrails.dst_prefix_minlen = 24;
    settings.guardrails.dst_prefix_maxlen = 32;
    settings.guardrails.dst_prefix_minlen_v6 = Some(48);
    settings.guardrails.dst_prefix_maxlen_v6 = Some(128);
    let inventory = Inventory::new(vec![Customer {
        customer_id: "family-test".into(),
        name: "Address family test".into(),
        prefixes: prefixes.into_iter().map(str::to_string).collect(),
        policy_profile: PolicyProfile::Normal,
        services: vec![],
    }]);
    let mut playbooks = common::test_playbooks();
    playbooks.playbooks.push(prefixd::config::Playbook {
        name: "carpet_udp".into(),
        match_criteria: prefixd::config::PlaybookMatch {
            vector: AttackVector::UdpFlood,
            require_top_ports: true,
            scope: prefixd::config::EventScope::Prefix,
            ..prefixd::config::PlaybookMatch::new(AttackVector::UdpFlood)
        },
        mode: None,
        correlation: None,
        steps: vec![prefixd::config::PlaybookStep {
            action: Some(prefixd::config::PlaybookAction::Discard),
            rate_bps: None,
            ttl_seconds: 120,
            require_confidence_at_least: None,
            require_persistence_seconds: None,
            rules: Vec::new(),
        }],
        unban_hold_seconds: None,
    });
    let state = AppState::new(
        settings,
        inventory,
        playbooks,
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    (state, repo, speaker)
}

async fn ingest_with_ports(
    state: Arc<AppState>,
    ip: &str,
    vector: AttackVector,
    event_id: &str,
    ports: &[u16],
) -> (StatusCode, Value) {
    let response = create_test_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "event_id": event_id,
                        "timestamp": "2026-10-17T00:00:00Z",
                        "source": "family-test",
                        "victim_ip": ip,
                        "vector": vector,
                        "confidence": 0.99,
                        "top_dst_ports": ports,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn ingest(
    state: Arc<AppState>,
    ip: &str,
    vector: AttackVector,
    event_id: &str,
) -> (StatusCode, Value) {
    let response = create_test_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "event_id": event_id,
                        "timestamp": "2026-10-17T00:00:00Z",
                        "source": "family-test",
                        "victim_ip": ip,
                        "vector": vector,
                        "confidence": 0.99,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn assert_automatic_host_rules(addresses: &[(&str, &str)], ipv6: bool) {
    for (vector, v4_protocol, v6_protocol) in [
        (AttackVector::UdpFlood, 17, 17),
        (AttackVector::SynFlood, 6, 6),
        (AttackVector::AckFlood, 6, 6),
        (AttackVector::IcmpFlood, 1, 58),
    ] {
        let protocol = if ipv6 { v6_protocol } else { v4_protocol };
        for &(ip, prefix) in addresses {
            let (state, repo, speaker) = state(vector, false);
            let (status, body) = ingest(state, ip, vector, "host").await;
            assert_eq!(status, StatusCode::ACCEPTED, "{vector} {ip}: {body}");
            let id: Uuid = body["mitigation_id"]
                .as_str()
                .expect("created mitigation")
                .parse()
                .unwrap();
            let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
            assert_eq!(mitigation.match_criteria.dst_prefix, prefix);
            assert_eq!(mitigation.match_criteria.protocol, Some(protocol));
            let event = repo
                .find_ban_event_by_external_id("family-test", "host")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(event.protocol, Some(i32::from(protocol)));
            let rules = speaker.list_active().await.unwrap();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].nlri.dst_prefix, prefix);
            assert_eq!(rules[0].nlri.protocol, Some(protocol));
        }
    }
}

#[tokio::test]
async fn automatic_ipv4_controls_remain_host_scoped() {
    assert_automatic_host_rules(&[("203.0.113.10", "203.0.113.10/32")], false).await;
}

#[tokio::test]
async fn portless_manual_and_detector_police_have_the_same_match() {
    use prefixd::config::{AllowedPorts, Asset, Service};

    for (vector, protocol) in [
        (AttackVector::UdpFlood, "udp"),
        (AttackVector::SynFlood, "tcp"),
        (AttackVector::AckFlood, "tcp"),
    ] {
        for victim in ["203.0.113.10", "2001:db8::10"] {
            let mut matches = Vec::new();
            for manual in [false, true] {
                let (state, repo, speaker) = state(vector, false);
                *state.inventory.write().await = Inventory::new(vec![Customer {
                    customer_id: "family-test".into(),
                    name: "Address family test".into(),
                    prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
                    policy_profile: PolicyProfile::Normal,
                    services: vec![Service {
                        service_id: "dns-ntp".into(),
                        name: "DNS and NTP".into(),
                        assets: vec![Asset {
                            ip: victim.into(),
                            role: None,
                            interface: None,
                        }],
                        allowed_ports: AllowedPorts {
                            udp: vec![53, 123],
                            tcp: vec![53, 123],
                        },
                    }],
                }]);
                let (status, body) = if manual {
                    post(
                        state.clone(),
                        "/v1/mitigations",
                        json!({
                            "victim_ip": victim, "protocol": protocol, "action": "police",
                            "rate_bps": 10_000_000, "ttl_seconds": 120, "reason": "portless police",
                        }),
                    )
                    .await
                } else {
                    ingest_with_ports(state, victim, vector, "portless-police", &[]).await
                };
                assert!(status.is_success(), "{status}: {body}");
                let id = body["mitigation_id"].as_str().unwrap().parse().unwrap();
                let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
                if !manual {
                    assert_eq!(mitigation.service_id.as_deref(), Some("dns-ntp"));
                }
                let routes = speaker.list_active().await.unwrap();
                assert_eq!(routes.len(), 1);
                let nlri = &routes[0].nlri;
                assert_eq!(nlri.protocol, vector.to_protocol());
                assert!(
                    nlri.dst_ports.is_empty(),
                    "must cover the flood's port 80: {nlri:?}"
                );
                matches.push(nlri.clone());
            }
            assert_eq!(
                serde_json::to_value(&matches[0]).unwrap(),
                serde_json::to_value(&matches[1]).unwrap()
            );
        }
    }
}

#[tokio::test]
async fn portless_detector_discard_is_refused_before_storage_or_announcement() {
    for vector in [
        AttackVector::UdpFlood,
        AttackVector::SynFlood,
        AttackVector::AckFlood,
    ] {
        for victim in ["203.0.113.10", "2001:db8::10"] {
            let (state, repo, speaker) = state(vector, false);
            {
                let mut playbooks = state.playbooks.write().await;
                playbooks.playbooks[0].steps[0].action =
                    Some(prefixd::config::PlaybookAction::Discard);
                playbooks.playbooks[0].steps[0].rate_bps = None;
            }
            let (status, body) =
                ingest_with_ports(state, victim, vector, "portless-discard", &[]).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(
                body["error"]
                    .as_str()
                    .unwrap()
                    .contains("detector discard requires destination ports"),
                "{body}"
            );
            assert!(
                repo.find_ban_event_by_external_id("family-test", "portless-discard")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(speaker.list_active().await.unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn portless_detector_police_never_extends_a_manual_discard() {
    for (vector, protocol) in [
        (AttackVector::UdpFlood, "udp"),
        (AttackVector::SynFlood, "tcp"),
        (AttackVector::AckFlood, "tcp"),
    ] {
        for victim in ["203.0.113.10", "2001:db8::10"] {
            let (state, repo, speaker) = state(vector, false);
            let (status, manual) = post(
                state.clone(),
                "/v1/mitigations",
                json!({
                    "victim_ip": victim, "protocol": protocol, "action": "discard",
                    "ttl_seconds": 60, "reason": "explicit manual discard",
                }),
            )
            .await;
            assert!(status.is_success(), "{status}: {manual}");
            let id = manual["mitigation_id"].as_str().unwrap().parse().unwrap();
            let before = repo.get_mitigation(id).await.unwrap().unwrap();
            let routes = speaker.list_active().await.unwrap();
            let (status, body) =
                ingest_with_ports(state, victim, vector, "portless-police", &[]).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(
                body["error"]
                    .as_str()
                    .unwrap()
                    .contains("detector discard requires destination ports"),
                "{body}"
            );
            let after = repo.get_mitigation(id).await.unwrap().unwrap();
            assert_eq!(before.expires_at, after.expires_at);
            assert_eq!(before.last_event_id, after.last_event_id);
            assert!(
                repo.find_ban_event_by_external_id("family-test", "portless-police")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                serde_json::to_value(routes).unwrap(),
                serde_json::to_value(speaker.list_active().await.unwrap()).unwrap()
            );
        }
    }
}

#[tokio::test]
async fn automatic_ipv6_events_announce_only_family_correct_hosts() {
    assert_automatic_host_rules(
        &[
            ("2001:db8::10", "2001:db8::10/128"),
            (
                "2001:0DB8:0000:0000:0000:0000:0000:0010",
                "2001:db8::10/128",
            ),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn expanded_ipv6_extends_one_host_even_with_relaxed_prefix_guardrails() {
    let (state, repo, speaker) = state(AttackVector::IcmpFlood, true);
    let (first_status, first) = ingest(
        state.clone(),
        "2001:db8::10",
        AttackVector::IcmpFlood,
        "first",
    )
    .await;
    assert_eq!(first_status, StatusCode::ACCEPTED);
    let (second_status, second) = ingest(
        state,
        "2001:0DB8:0000:0000:0000:0000:0000:0010",
        AttackVector::IcmpFlood,
        "second",
    )
    .await;
    assert_eq!(second_status, StatusCode::ACCEPTED);
    assert_eq!(second["status"], "extended");
    assert_eq!(first["mitigation_id"], second["mitigation_id"]);
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].nlri.dst_prefix, "2001:db8::10/128");
    assert_eq!(rules[0].nlri.protocol, Some(58));
}

#[tokio::test]
async fn invalid_destinations_are_rejected_before_event_or_speaker_mutation() {
    let (state, repo, speaker) = state(AttackVector::UdpFlood, false);
    for ip in [
        "invalid",
        "203.0.113.10/24",
        "2001:db8::10/32",
        "fe80::1%eth0",
    ] {
        let (status, _) = ingest(state.clone(), ip, AttackVector::UdpFlood, ip).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{ip}");
        assert!(
            repo.find_ban_event_by_external_id("family-test", ip)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(repo.count_active_global().await.unwrap(), 0);
    assert!(speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn guarded_detector_prefix_announces_one_covering_rule() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let (status, body) = ingest_with_ports(
        state,
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "carpet",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id: Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(mitigation.victim_ip, "203.0.113.0/24");
    assert_eq!(mitigation.match_criteria.dst_prefix, "203.0.113.0/24");
    assert_eq!(mitigation.match_criteria.protocol, Some(17));
    assert_eq!(mitigation.match_criteria.dst_ports, vec![53]);
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].nlri.dst_prefix, "203.0.113.0/24");
    assert_eq!(rules[0].nlri.dst_ports, vec![53]);
}

#[tokio::test]
async fn detector_prefix_requires_flag_and_matching_source_before_persistence() {
    for (allowed, sources) in [(false, vec!["family-test"]), (true, vec!["other-detector"])] {
        let (state, repo, speaker) = prefix_state(allowed, sources, vec!["203.0.113.0/24"]);
        let (status, _) = ingest_with_ports(
            state,
            "203.0.113.0/24",
            AttackVector::UdpFlood,
            "carpet",
            &[53],
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            repo.find_ban_event_by_external_id("family-test", "carpet")
                .await
                .unwrap()
                .is_none()
        );
        assert!(speaker.list_active().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn detector_prefix_refuses_safelist_overlap_and_ambiguous_ownership() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    repo.insert_safelist("203.0.113.10/32", "test", None)
        .await
        .unwrap();
    let (status, _) = ingest_with_ports(
        state.clone(),
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "safelisted",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(speaker.list_active().await.unwrap().is_empty());

    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let mut inventory = state.inventory.write().await;
    let mut second = inventory.customers[0].clone();
    second.customer_id = "other".into();
    second.prefixes = vec!["203.0.113.0/25".into()];
    inventory.customers.push(second);
    drop(inventory);
    let (status, _) = ingest_with_ports(
        state,
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "ambiguous",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(repo.count_active_global().await.unwrap(), 0);
    assert!(speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn detector_prefix_has_a_separate_customer_budget() {
    let (mut state, repo, speaker) = prefix_state(
        true,
        vec!["family-test"],
        vec!["203.0.113.0/24", "198.51.100.0/24"],
    );
    Arc::get_mut(&mut state)
        .unwrap()
        .settings
        .quotas
        .max_active_prefix_per_customer = 1;
    let (first, first_body) = ingest_with_ports(
        state.clone(),
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "first-prefix",
        &[53],
    )
    .await;
    assert_eq!(first, StatusCode::ACCEPTED, "{first_body}");
    let (second, second_body) = ingest_with_ports(
        state,
        "198.51.100.0/24",
        AttackVector::UdpFlood,
        "second-prefix",
        &[53],
    )
    .await;
    assert_eq!(second, StatusCode::UNPROCESSABLE_ENTITY, "{second_body}");
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
}

#[tokio::test]
async fn detector_prefix_police_can_run_without_a_port() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    {
        let mut playbooks = state.playbooks.write().await;
        let prefix = playbooks
            .playbooks
            .iter_mut()
            .find(|playbook| playbook.name == "carpet_udp")
            .unwrap();
        prefix.match_criteria.require_top_ports = false;
        prefix.steps[0].action = Some(prefixd::config::PlaybookAction::Police);
        prefix.steps[0].rate_bps = Some(50_000_000);
    }
    let (status, body) = ingest_with_ports(
        state,
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "prefix-police",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id: Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(mitigation.match_criteria.dst_prefix, "203.0.113.0/24");
    assert_eq!(mitigation.match_criteria.protocol, Some(17));
    assert!(mitigation.match_criteria.dst_ports.is_empty());
    assert_eq!(mitigation.action_type, prefixd::domain::ActionType::Police);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
}

#[tokio::test]
async fn detector_prefix_discard_without_a_port_is_refused() {
    let (state, _repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let (status, body) = ingest_with_ports(
        state,
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "prefix-no-port",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["status"], "accepted_no_playbook");
    assert!(speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn host_length_cidrs_are_normalized_before_inventory_lookup() {
    for (input, expected) in [
        ("203.0.113.10/32", "203.0.113.10"),
        ("2001:db8::10/128", "2001:db8::10"),
    ] {
        let (state, repo, speaker) = state(AttackVector::UdpFlood, false);
        let (status, body) = ingest(state, input, AttackVector::UdpFlood, input).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{input}: {body}");
        let id: Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
        let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(mitigation.victim_ip, expected);
        assert_eq!(
            mitigation.match_criteria.dst_prefix,
            format!(
                "{expected}/{}",
                if expected.contains(':') { 128 } else { 32 }
            )
        );
        assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn prefix_safelist_rejection_does_not_consume_the_event_or_block_extension_checks() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let (status, body) = ingest_with_ports(
        state.clone(),
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "first",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let original = repo
        .get_mitigation(body["mitigation_id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    repo.insert_safelist("203.0.113.0/24", "test", None)
        .await
        .unwrap();
    let (status, body) = ingest_with_ports(
        state.clone(),
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "would-be-extension",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    let saved = repo
        .get_mitigation(original.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.expires_at, original.expires_at);

    repo.remove_safelist("203.0.113.0/24").await.unwrap();
    let (status, body) = ingest_with_ports(
        state,
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "would-be-extension",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
}

#[tokio::test]
async fn prefix_customer_transfer_is_rejected_before_extension() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let (status, body) = ingest_with_ports(
        state.clone(),
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "owner-a",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let original = repo
        .get_mitigation(body["mitigation_id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    {
        let mut inventory = state.inventory.write().await;
        inventory.customers[0].customer_id = "new-owner".into();
    }
    let (status, body) = ingest_with_ports(
        state,
        "203.0.113.0/24",
        AttackVector::UdpFlood,
        "owner-b",
        &[53],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
    let saved = repo
        .get_mitigation(original.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.customer_id.as_deref(), Some("family-test"));
    assert_eq!(saved.expires_at, original.expires_at);
}

async fn post(state: Arc<AppState>, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = create_test_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn prefix_event(event_id: &str, victim: &str, ports: &[u16]) -> Value {
    json!({
        "event_id": event_id,
        "timestamp": "2026-10-17T00:00:00Z",
        "source": "family-test",
        "victim_ip": victim,
        "vector": "udp_flood",
        "confidence": 0.99,
        "top_dst_ports": ports,
    })
}

async fn ban_prefix(state: &Arc<AppState>, event_id: &str) -> Uuid {
    let (status, body) = post(
        state.clone(),
        "/v1/events",
        prefix_event(event_id, "203.0.113.0/24", &[53]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    body["mitigation_id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test]
async fn ipv6_detector_prefix_announces_one_covering_rule() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["2001:db8:100::/48"]);
    let (status, body) = post(
        state,
        "/v1/events",
        prefix_event("carpet-v6", "2001:db8:100::/48", &[53]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id: Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(mitigation.match_criteria.dst_prefix, "2001:db8:100::/48");
    assert_eq!(mitigation.match_criteria.protocol, Some(17));
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].nlri.dst_prefix, "2001:db8:100::/48");
    assert_eq!(rules[0].nlri.dst_ports, vec![53]);
}

#[tokio::test]
async fn detector_prefix_outside_the_length_bounds_is_refused_before_persistence() {
    // The minimum is /24, so an owned /22 is still too broad.
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.112.0/22"]);
    let (status, body) = post(
        state,
        "/v1/events",
        prefix_event("too-wide", "203.0.112.0/22", &[53]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        repo.find_ban_event_by_external_id("family-test", "too-wide")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(repo.count_active_global().await.unwrap(), 0);
    assert!(speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn detector_prefix_unban_by_event_id_withdraws_the_prefix_rule() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let id = ban_prefix(&state, "carpet").await;
    // Withdrawal does not depend on current admission: a later ownership
    // change that would refuse a new ban does not block the unban.
    state.inventory.write().await.customers[0].customer_id = "new-owner".into();
    let mut unban = prefix_event("carpet", "203.0.113.0/24", &[53]);
    unban["action"] = json!("unban");
    let (status, body) = post(state.clone(), "/v1/events", unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(!repo.get_mitigation(id).await.unwrap().unwrap().is_active());
    assert!(speaker.list_active().await.unwrap().is_empty());

    // Nothing live is left for the prefix: the definitive answer.
    let mut again = prefix_event("never-sent", "203.0.113.0/24", &[53]);
    again["action"] = json!("unban");
    let (status, body) = post(state, "/v1/events", again).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "no_active_mitigation");
}

#[tokio::test]
async fn resent_detector_prefix_with_a_new_event_id_extends_the_same_rule() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let id = ban_prefix(&state, "first").await;
    let (status, body) = post(
        state,
        "/v1/events",
        prefix_event("second", "203.0.113.0/24", &[53]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "extended", "{body}");
    assert_eq!(body["mitigation_id"], id.to_string());
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
}

#[tokio::test]
async fn batch_ingestion_admits_a_detector_prefix_event() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let (status, body) = post(
        state,
        "/v1/events/batch",
        json!({ "events": [prefix_event("batched", "203.0.113.0/24", &[53])] }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["accepted"], 1, "{body}");
    let id: Uuid = body["results"][0]["mitigation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(mitigation.match_criteria.dst_prefix, "203.0.113.0/24");
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
}

#[tokio::test]
async fn host_event_inside_an_active_prefix_creates_its_own_host_rule() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let prefix = ban_prefix(&state, "carpet").await;
    let (status, body) = post(
        state,
        "/v1/events",
        prefix_event("one-host", "203.0.113.10", &[53]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let host: Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    assert_ne!(host, prefix);
    let host = repo.get_mitigation(host).await.unwrap().unwrap();
    assert_eq!(host.match_criteria.dst_prefix, "203.0.113.10/32");
    assert!(
        repo.get_mitigation(prefix)
            .await
            .unwrap()
            .unwrap()
            .is_active()
    );
    assert_eq!(speaker.list_active().await.unwrap().len(), 2);
}

#[tokio::test]
async fn safelisting_a_host_inside_a_detector_prefix_withdraws_the_prefix_rule() {
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    let id = ban_prefix(&state, "carpet").await;
    let (status, body) = post(
        state,
        "/v1/safelist",
        json!({ "operator_id": "test", "prefix": "203.0.113.10/32", "reason": "sanctuary" }),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    assert!(!repo.get_mitigation(id).await.unwrap().unwrap().is_active());
    assert!(speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn detector_prefix_police_never_renews_a_saved_portless_discard() {
    use prefixd::domain::{ActionParams, ActionType, MatchCriteria, Mitigation, MitigationIntent};
    let (state, repo, speaker) = prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    {
        let mut playbooks = state.playbooks.write().await;
        let prefix = playbooks
            .playbooks
            .iter_mut()
            .find(|playbook| playbook.name == "carpet_udp")
            .unwrap();
        prefix.match_criteria.require_top_ports = false;
        prefix.steps[0].action = Some(prefixd::config::PlaybookAction::Police);
        prefix.steps[0].rate_bps = Some(50_000_000);
    }
    // A manual protocol-only discard owns the same match: ownership is keyed
    // by match, not action.
    let mut manual = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("family-test".into()),
            service_id: None,
            pop: state.settings.pop.clone(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.0/24".into(),
                protocol: Some(17),
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 120,
            reason: "manual portless discard".into(),

            unban_hold_seconds: 0,
        },
        "203.0.113.0/24".into(),
        AttackVector::UdpFlood,
    );
    manual.activate();
    repo.admit_mitigation(
        &manual,
        &state.settings.quotas,
        &state.settings.blackhole,
        &prefixd::observability::CreationActor::Operator("admin".into()),
        None,
    )
    .await
    .unwrap();
    let (status, body) = post(
        state,
        "/v1/events",
        prefix_event("police", "203.0.113.0/24", &[]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let saved = repo
        .get_mitigation(manual.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.expires_at, manual.expires_at);
    assert!(
        repo.find_ban_event_by_external_id("family-test", "police")
            .await
            .unwrap()
            .is_none()
    );
    assert!(speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
async fn manual_cidrs_do_not_consume_or_check_the_detector_prefix_budget() {
    let (mut state, repo, _speaker) = prefix_state(
        true,
        vec!["family-test"],
        vec!["203.0.113.0/24", "198.51.100.0/24"],
    );
    Arc::get_mut(&mut state)
        .unwrap()
        .settings
        .quotas
        .max_active_prefix_per_customer = 1;
    let manual = |victim: &str, port: u16| {
        json!({
            "victim_ip": victim,
            "protocol": "udp",
            "dst_ports": [port],
            "action": "discard",
            "ttl_seconds": 300,
            "reason": "manual carpet response",
        })
    };
    for (victim, port) in [("203.0.113.0/24", 123), ("198.51.100.0/24", 123)] {
        let (status, body) = post(state.clone(), "/v1/mitigations", manual(victim, port)).await;
        assert!(status.is_success(), "{victim}: {status} {body}");
    }
    assert_eq!(
        repo.count_active_detector_prefix_by_customer("family-test")
            .await
            .unwrap(),
        0
    );
    // The detector still has its whole budget.
    ban_prefix(&state, "carpet").await;
    let (status, body) = post(
        state,
        "/v1/events",
        prefix_event("over-budget", "198.51.100.0/24", &[53]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["error"]
            .as_str()
            .map(|e| e.contains("prefix_customer")),
        Some(true),
        "{body}"
    );
}

/// The same prefix event refuses identically in dry-run and enforced mode, and
/// dry run never reaches the speaker.
#[tokio::test]
async fn detector_prefix_refusals_match_in_dry_run_and_enforced_mode() {
    async fn outcomes(mode: OperationMode) -> (Vec<StatusCode>, usize) {
        let (mut state, repo, speaker) = prefix_state(
            true,
            vec!["family-test"],
            vec!["203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24"],
        );
        {
            let state = Arc::get_mut(&mut state).unwrap();
            state.settings.mode = mode;
            state.settings.quotas.max_active_prefix_per_customer = 1;
        }
        repo.insert_safelist("192.0.2.10/32", "test", None)
            .await
            .unwrap();
        let mut statuses = Vec::new();
        for (id, victim, ports) in [
            ("admitted", "203.0.113.0/24", &[53][..]),
            ("safelisted", "192.0.2.0/24", &[53][..]),
            ("over-quota", "198.51.100.0/24", &[53][..]),
            ("no-port-discard", "198.51.100.0/24", &[][..]),
        ] {
            let (status, body) =
                post(state.clone(), "/v1/events", prefix_event(id, victim, ports)).await;
            statuses.push(status);
            if id == "no-port-discard" {
                assert_eq!(body["status"], "accepted_no_playbook", "{mode:?}: {body}");
            }
        }
        (statuses, speaker.list_active().await.unwrap().len())
    }
    let (enforced, enforced_rules) = outcomes(OperationMode::Enforced).await;
    let (dry_run, dry_run_rules) = outcomes(OperationMode::DryRun).await;
    assert_eq!(
        enforced,
        vec![
            StatusCode::ACCEPTED,
            StatusCode::UNPROCESSABLE_ENTITY,
            StatusCode::UNPROCESSABLE_ENTITY,
            StatusCode::ACCEPTED,
        ]
    );
    assert_eq!(dry_run, enforced);
    assert_eq!(enforced_rules, 1);
    assert_eq!(dry_run_rules, 0, "dry run must not call the speaker");
}

/// `prefix_state` plus a `udp_amplification` prefix playbook of source-port
/// police rules (ADR 033 source-port amendment).
fn amplification_state(
    mode: OperationMode,
    prefix_budget: u32,
    max_ports: usize,
) -> (Arc<AppState>, Arc<MockRepository>, Arc<MockAnnouncer>) {
    let (mut state, repo, speaker) =
        prefix_state(true, vec!["family-test"], vec!["203.0.113.0/24"]);
    {
        let state = Arc::get_mut(&mut state).unwrap();
        state.settings.mode = mode;
        state.settings.quotas.max_active_prefix_per_customer = prefix_budget;
        state.settings.guardrails.max_ports = max_ports;
    }
    let reflection = prefixd::config::Playbooks::from_yaml(
        "playbooks:\n  - name: carpet_reflection\n    match: {vector: udp_amplification, scope: prefix}\n    steps:\n      - ttl_seconds: 300\n        rules:\n          - match: {src_ports: from_event}\n            action: police\n            rate_bps: 20000000\n",
    )
    .unwrap();
    state
        .playbooks
        .try_write()
        .unwrap()
        .playbooks
        .extend(reflection.playbooks);
    (state, repo, speaker)
}

fn reflection_event(event_id: &str, src_ports: &[u16]) -> Value {
    json!({
        "event_id": event_id,
        "timestamp": "2026-10-17T00:00:00Z",
        "source": "family-test",
        "victim_ip": "203.0.113.0/24",
        "vector": "udp_amplification",
        "confidence": 0.99,
        "top_dst_ports": [40123],
        "top_src_ports": src_ports,
    })
}

fn rule_outcomes(body: &Value) -> Vec<(String, Value, Option<String>)> {
    body["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| {
            (
                rule["outcome"].as_str().unwrap().to_string(),
                rule["scope"]["src_ports"].clone(),
                rule["quota_type"].as_str().map(str::to_string),
            )
        })
        .collect()
}

#[tokio::test]
async fn detector_prefix_amplification_polices_reflector_source_ports() {
    let (state, repo, speaker) = amplification_state(OperationMode::Enforced, 5, 5);
    let (status, body) = post(
        state.clone(),
        "/v1/events",
        reflection_event("reflect", &[123, 53, 389, 1900, 11211, 19, 17]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    // Every touched default-library group, whole, in rank order.
    let ranked: Vec<_> = rule_outcomes(&body).into_iter().map(|o| o.1).collect();
    assert_eq!(
        ranked,
        [
            json!([17, 19, 53, 111, 123]),
            json!([137, 161, 389, 427, 520]),
            json!([1434, 1900, 3283, 3702, 5353]),
            json!([5683, 10001, 11211, 33848, 37810]),
        ]
    );
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 4);
    for rule in &rules {
        assert_eq!(rule.nlri.dst_prefix, "203.0.113.0/24");
        assert_eq!(rule.nlri.protocol, Some(17));
        assert!(rule.nlri.dst_ports.is_empty(), "spoofed destination ports");
        assert_eq!(
            rule.actions[0].action_type,
            prefixd::domain::ActionType::Police
        );
    }
    for id in body["mitigation_ids"].as_array().unwrap() {
        let id: Uuid = id.as_str().unwrap().parse().unwrap();
        let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
        assert_eq!(mitigation.vector, AttackVector::UdpAmplification);
        // The extended identity separates it from a protocol-only prefix rule.
        let protocol_only = prefixd::domain::MatchCriteria {
            src_ports: Vec::new(),
            ..mitigation.match_criteria.clone()
        };
        assert_ne!(
            mitigation.scope_hash,
            protocol_only.scope_hash_for(mitigation.action_type)
        );
    }

    // A re-sent report extends the same identities.
    let (status, body) = post(
        state.clone(),
        "/v1/events",
        reflection_event("reflect-again", &[11211, 1900, 17, 19, 53, 123, 389]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let outcomes: Vec<_> = rule_outcomes(&body).into_iter().map(|o| o.0).collect();
    assert_eq!(outcomes, ["extended"; 4], "{body}");
    assert_eq!(repo.count_active_global().await.unwrap(), 4);

    // Unban by the original event ID withdraws every sibling rule.
    let mut unban = reflection_event("reflect", &[]);
    unban["action"] = json!("unban");
    let (status, body) = post(state, "/v1/events", unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(speaker.list_active().await.unwrap().is_empty());
}

/// Each group takes one prefix-budget slot; the group holding the top-ranked
/// port is admitted first and the rest are refused one by one, in rank order,
/// identically in dry run.
#[tokio::test]
async fn destination_prefix_budget_admits_the_ranked_chunk_in_both_modes() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        let (state, repo, speaker) = amplification_state(mode, 1, 5);
        let (status, body) = post(
            state,
            "/v1/events",
            prefix_event("split", "203.0.113.0/24", &[6, 1, 2, 3, 4, 5]),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["rules"][0]["scope"]["dst_ports"], json!([6]));
        assert_eq!(body["rules"][0]["outcome"], "created");
        assert_eq!(
            body["rules"][1]["scope"]["dst_ports"],
            json!([1, 2, 3, 4, 5])
        );
        assert_eq!(body["rules"][1]["quota_type"], "prefix_customer");
        assert!(
            body["warning"]
                .as_str()
                .unwrap()
                .contains("refused [1, 2, 3, 4, 5]")
        );
        assert_eq!(repo.count_active_global().await.unwrap(), 1);
        assert_eq!(
            speaker.list_active().await.unwrap().len(),
            usize::from(mode == OperationMode::Enforced)
        );
    }
}

#[tokio::test]
async fn detector_prefix_amplification_budget_admits_the_dominant_chunk_in_both_modes() {
    async fn run(mode: OperationMode) -> (StatusCode, Vec<(String, Value, Option<String>)>, usize) {
        let (state, repo, speaker) = amplification_state(mode, 1, 5);
        let (status, body) = post(
            state,
            "/v1/events",
            reflection_event("reflect", &[11211, 17, 19, 53, 123, 389]),
        )
        .await;
        assert_eq!(repo.count_active_global().await.unwrap(), 1, "{body}");
        let audits = repo
            .list_audit(&prefixd::db::ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            audits.iter().filter(|a| a.action == "reject_rule").count(),
            2,
            "{audits:?}"
        );
        (
            status,
            rule_outcomes(&body),
            speaker.list_active().await.unwrap().len(),
        )
    }
    let (enforced, enforced_rules, announced) = run(OperationMode::Enforced).await;
    assert_eq!(enforced, StatusCode::ACCEPTED);
    assert_eq!(
        enforced_rules,
        [
            // Sorted order is not rank order: the group holding 11211 goes first.
            (
                "created".into(),
                json!([5683, 10001, 11211, 33848, 37810]),
                None
            ),
            (
                "rejected".into(),
                json!([17, 19, 53, 111, 123]),
                Some("prefix_customer".into())
            ),
            (
                "rejected".into(),
                json!([137, 161, 389, 427, 520]),
                Some("prefix_customer".into())
            ),
        ]
    );
    assert_eq!(announced, 1);
    let (dry_run, dry_run_rules, dry_announced) = run(OperationMode::DryRun).await;
    assert_eq!((dry_run, dry_run_rules), (enforced, enforced_rules));
    assert_eq!(dry_announced, 0, "dry run must not call the speaker");
}

/// With the prefix budget full, a re-sent report still extends its saved chunk
/// while its new chunk is refused. The negative control is the whole-event
/// pre-persistence quota check, which refused this event with 422.
#[tokio::test]
async fn full_prefix_budget_refuses_a_new_chunk_without_blocking_an_extension() {
    let (state, repo, speaker) = amplification_state(OperationMode::Enforced, 1, 1);
    let (status, body) = post(
        state.clone(),
        "/v1/events",
        reflection_event("first", &[11211]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, body) = post(
        state,
        "/v1/events",
        reflection_event("second", &[11211, 123]),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let mut outcomes = rule_outcomes(&body);
    outcomes.sort_by_key(|o| o.0.clone());
    assert_eq!(
        outcomes,
        [
            ("extended".into(), json!([11211]), None),
            (
                "rejected".into(),
                json!([123]),
                Some("prefix_customer".into())
            ),
        ]
    );
    assert_eq!(repo.count_active_global().await.unwrap(), 1);
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
}

#[tokio::test]
async fn detector_prefix_amplification_without_library_ports_falls_back_to_udp_flood() {
    let (state, repo, speaker) = amplification_state(OperationMode::Enforced, 5, 5);
    let mut event = reflection_event("unlisted", &[9999]);
    event["top_dst_ports"] = json!([53]);
    let (status, body) = post(state, "/v1/events", event).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id: Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let mitigation = repo.get_mitigation(id).await.unwrap().unwrap();
    // The operator's carpet_udp discard, with its destination port, not a new rule.
    assert_eq!(mitigation.vector, AttackVector::UdpFlood);
    assert_eq!(mitigation.match_criteria.dst_ports, vec![53]);
    assert!(mitigation.match_criteria.src_ports.is_empty());
    assert!(mitigation.reason.contains("udp_amplification fallback"));
    assert_eq!(speaker.list_active().await.unwrap().len(), 1);
}

#[tokio::test]
async fn batch_ingestion_admits_detector_prefix_reflection_rules() {
    let (state, _, speaker) = amplification_state(OperationMode::Enforced, 5, 5);
    let (status, body) = post(
        state,
        "/v1/events/batch",
        json!({ "events": [reflection_event("batched", &[123, 53])] }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["accepted"], 1, "{body}");
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].nlri.src_ports, vec![17, 19, 53, 111, 123]);
}

/// Shifting or decoy reflector ports extend a fixed library group instead of
/// filling the prefix budget, so the real attack after them is still admitted
/// within the default budget of five. With one identity per reported subset,
/// the five decoys fill the budget and the real attack is refused.
#[tokio::test]
async fn churned_reflector_ports_cannot_starve_the_prefix_budget() {
    let (state, repo, speaker) = amplification_state(OperationMode::Enforced, 5, 5);
    let mut statuses = Vec::new();
    for port in [17, 19, 111, 123, 137] {
        let id = format!("decoy-{port}");
        let (status, body) =
            post(state.clone(), "/v1/events", reflection_event(&id, &[port])).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        statuses.push(body["status"].as_str().unwrap().to_string());
    }
    assert_eq!(
        statuses,
        ["accepted", "extended", "extended", "extended", "accepted"]
    );
    assert_eq!(repo.count_active_global().await.unwrap(), 2);
    let (status, body) = post(state, "/v1/events", reflection_event("real", &[11211])).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        rule_outcomes(&body),
        [(
            "created".into(),
            json!([5683, 10001, 11211, 33848, 37810]),
            None
        )]
    );
    assert_eq!(speaker.list_active().await.unwrap().len(), 3);
}
