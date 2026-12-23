mod common;
#[cfg(all(feature = "bgp-rustbgpd", feature = "test-utils", target_os = "linux"))]
#[path = "common/rustbgpd.rs"]
mod speaker_fixture;
use jiff::Timestamp;
use prefixd::{
    bgp::{GuardedRule, GuardedStamp},
    config::OperationMode,
    domain::*,
    scrubber::*,
};
use uuid::Uuid;

fn profile() -> ScrubberProfile {
    ScrubberProfile {
        id: "fixture".into(),
        revision: "v1".into(),
        scope: "global".into(),
        ipv4_target: Some("192.0.2.99".parse().unwrap()),
        ipv6_target: None,
        redirect_route_target: None,
        destinations: vec!["203.0.113.0/24".parse().unwrap()],
        router_peers: vec!["192.0.2.2".into()],
        policy_binding: "fixture-policy".into(),
        qualification_receipt: "isolated persistence fixture".into(),
        readiness_url: "https://127.0.0.1:1/readiness".into(),
        readiness_token_env: "PATH".into(),
        max_ttl_seconds: 300,
        max_active: 10,
        max_new_per_minute: 20,
        reserved_targets: vec![],
        return_leg: None,
    }
}
fn diversion(pop: &str, host: u8) -> Diversion {
    Diversion {
        id: Uuid::new_v4(),
        controller_incarnation: Uuid::new_v4(),
        controller_epoch: 0,
        pop: pop.into(),
        customer_id: "cust_integration".into(),
        profile: profile().snapshot(),
        rule: GuardedRule {
            route_targets: vec![],
            nlri: FlowSpecNlri {
                dst_prefix: format!("203.0.113.{host}/32"),
                protocol: Some(6),
                dst_ports: vec![443],
                ..Default::default()
            },
            target: Some("192.0.2.99".parse().unwrap()),
            redirect_route_target: None,
            owner: "prefixd.scrubber.fixture".into(),
            revision: 1,
            export_community: None,
        },
        created_at: Timestamp::now(),
        expires_at: Timestamp::now() + jiff::SignedDuration::from_secs(60),
        actor: "fixture-admin".into(),
        reason: "isolated persistence control".into(),
        dry_run: false,
        status: DiversionStatus::Pending,
        withdrawal_reason: None,
        withdrawal_actor: None,
        windows: vec![],
        generation: None,
        last_error: None,
        export_observation: None,
        return_rule: None,
        return_export_observation: None,
    }
}
fn ordinary(pop: &str, prefix: &str) -> Mitigation {
    let mut row = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("cust_integration".into()),
            service_id: None,
            pop: pop.into(),
            match_criteria: MatchCriteria {
                dst_prefix: prefix.into(),
                protocol: Some(6),
                dst_ports: vec![443],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 60,
            reason: "ordinary control".into(),

            unban_hold_seconds: 0,
        },
        prefix.into(),
        AttackVector::Unknown,
    );
    row.origin_mode = Some(OperationMode::Enforced);
    row.activate();
    row
}

/// With no CA certificates, the real controller can start without disabled
/// scrubbers' readiness client. It must still refuse while a diversion is saved.
#[tokio::test]
async fn saved_diversions_still_refuse_startup_with_scrubbers_disabled() {
    let context = common::TestContext::new().await;
    let settings = &context.state.settings;
    assert!(!settings.scrubber.enabled);
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    context
        .repo
        .register_speaker_target(&settings.pop, &target, false)
        .await
        .unwrap();
    let saved = diversion(&settings.pop, 41);
    context
        .repo
        .admit_diversion(&saved, &profile(), &settings.quotas, None)
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    for (name, yaml) in [
        ("prefixd.yaml", serde_saphyr::to_string(settings).unwrap()),
        (
            "inventory.yaml",
            serde_saphyr::to_string(&common::test_inventory()).unwrap(),
        ),
        (
            "playbooks.yaml",
            serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
        ),
        ("empty.pem", String::new()),
    ] {
        common::write_yaml(directory.path(), name, &yaml);
    }
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"));
    command
        .arg("--config")
        .arg(directory.path())
        .env("DATABASE_URL", &settings.storage.connection_string)
        .env("SSL_CERT_FILE", directory.path().join("empty.pem"))
        .env_remove("SSL_CERT_DIR")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(20), command.output())
        .await
        .expect("startup refuses promptly")
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("drain enforced diversions"), "{text}");
    let kept = context.repo.get_diversion(saved.id).await.unwrap().unwrap();
    assert_eq!(kept.status, DiversionStatus::Pending);
}

#[tokio::test]
async fn postgres_serializes_diversion_conflicts_and_preserves_immutable_snapshots() {
    let context = common::TestContext::new().await;
    let pop = &context.state.settings.pop;
    let target = SpeakerTarget::from_config(&context.state.settings.bgp).unwrap();
    context
        .repo
        .register_speaker_target(pop, &target, false)
        .await
        .unwrap();
    let intent = diversion(pop, 40);
    let normal = ordinary(pop, "203.0.113.40/32");
    let profile = profile();
    let quotas = &context.state.settings.quotas;
    let actor = prefixd::observability::CreationActor::Operator("fixture-admin".into());
    let (redirect, normal_result) = tokio::join!(
        context
            .repo
            .admit_diversion(&intent, &profile, quotas, None),
        context.repo.admit_mitigation(
            &normal,
            quotas,
            &context.state.settings.blackhole,
            &actor,
            None
        )
    );
    assert_ne!(
        redirect.is_ok(),
        normal_result.is_ok(),
        "exactly one concurrent victim owner"
    );
    if let Err(error) = redirect {
        assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
    }
    if let Err(error) = normal_result {
        assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
    }
    let mut row = context
        .repo
        .admit_diversion(&diversion(pop, 41), &profile, quotas, None)
        .await
        .unwrap();
    assert!(row.rule.revision > 0);
    let mut changed = row.clone();
    changed.rule.target = Some("192.0.2.98".parse().unwrap());
    assert!(
        context
            .repo
            .save_diversion(&changed, "invalid_retarget", None)
            .await
            .is_err()
    );
    let retained = context.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(retained.rule.target, row.rule.target);
    row.windows.push(GuardedStamp {
        incarnation: 1,
        sequence: 1,
    });
    row.status = DiversionStatus::Withdrawing;
    row.withdrawal_reason = Some("fixture withdrawal".into());
    context
        .repo
        .save_diversion(&row, "scrubber_withdraw_requested", None)
        .await
        .unwrap();
    let restored = context.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(restored.windows, row.windows);
    assert_eq!(restored.status, DiversionStatus::Withdrawing);
    // The SQL guard, not only the controller, keeps withdrawal moving forward
    // and its first reason and requester immutable.
    let mut requester = row.clone();
    requester.withdrawal_actor = Some("first-requester".into());
    context
        .repo
        .save_diversion(&requester, "scrubber_withdraw_requested", None)
        .await
        .unwrap();
    let mut backwards = requester.clone();
    backwards.status = DiversionStatus::Active;
    let mut reason = requester.clone();
    reason.withdrawal_reason = Some("rewritten".into());
    let mut other_requester = requester.clone();
    other_requester.withdrawal_actor = Some("fixture-admin".into());
    for refused in [&backwards, &reason, &other_requester] {
        assert_eq!(
            context
                .repo
                .save_diversion(refused, "invalid", None)
                .await
                .unwrap_err()
                .status_code(),
            axum::http::StatusCode::CONFLICT
        );
    }
    let restored = context.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(restored.status, DiversionStatus::Withdrawing);
    assert_eq!(
        restored.withdrawal_reason.as_deref(),
        Some("fixture withdrawal")
    );
    assert_eq!(
        restored.withdrawal_actor.as_deref(),
        Some("first-requester")
    );
    let row = restored;
    let cidr = ordinary(pop, "203.0.113.0/24");
    let error = context
        .repo
        .admit_mitigation(
            &cidr,
            quotas,
            &context.state.settings.blackhole,
            &actor,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.status_code(),
        axum::http::StatusCode::CONFLICT,
        "CIDR cannot overlap pending diversion"
    );
    prefixd::db::init_postgres_pool(&context.state.settings.storage.connection_string)
        .await
        .unwrap()
        .close()
        .await;
    let restored = context.repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(restored.rule.revision, row.rule.revision);
    assert_eq!(restored.windows, row.windows);
    let audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE target_id=$1 AND action='scrubber_admit'",
    )
    .bind(row.id.to_string())
    .fetch_one(&context.pool)
    .await
    .unwrap();
    assert_eq!(audits, 1, "admission and audit commit together");
}

#[cfg(all(feature = "bgp-rustbgpd", feature = "test-utils", target_os = "linux"))]
#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn released_controller_lifecycle_uses_https_postgres_and_independent_guarded_leases() {
    use axum::{
        Router,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
    };
    use prefixd::{
        AppState,
        bgp::GuardedFlowSpecSpeaker,
        fence::{ControllerFence, FencedAnnouncer},
    };
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering::SeqCst},
        },
        time::Duration,
    };

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let database = common::TestContext::new().await;
    let fixture = speaker_fixture::Speaker::start().await;
    let speaker = Arc::new(fixture.connect().await);
    let healthy_a = Arc::new(AtomicBool::new(true));
    let readiness_a = healthy_a.clone();
    let expected_token = std::env::var("PREFIXD_RUSTBGPD_TEST_TOKEN").unwrap();
    let monitor = Router::new().route("/{profile}", get(move |axum::extract::Path(id): axum::extract::Path<String>, headers: HeaderMap| {
        let healthy = readiness_a.clone();
        let token = expected_token.clone();
        async move {
            if headers.get("authorization").and_then(|h| h.to_str().ok()) != Some(format!("Bearer {token}").as_str()) {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            let mut report = serde_json::json!({"profile":id,"revision":"v1","policy_binding":"fixture-policy","observed_at":Timestamp::now(),"valid_until":Timestamp::now()+jiff::SignedDuration::from_secs(8),"process_ready":id!="a" || healthy.load(SeqCst),"filters_ready":true,"target_reachable":true,"capacity_available":true,"canary_passed":true,"export_isolated":true});
            // Profile a has a return leg, so its report carries that object.
            if id == "a" {
                report["return_leg"] = serde_json::json!({"policy_binding":"client-side-v1","export_isolated":true,"canary_passed":true});
            }
            axum::Json(report).into_response()
        }
    }));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        include_bytes!("../src/bgp/testdata/transport-server-cert.pem").to_vec(),
        include_bytes!("../src/bgp/testdata/transport-server-key.pem").to_vec(),
    )
    .await
    .unwrap();
    let handle = axum_server::Handle::new();
    let server = tokio::spawn(
        axum_server::from_tcp_rustls(listener, tls)
            .unwrap()
            .handle(handle.clone())
            .serve(monitor.into_make_service()),
    );
    let mut settings = database.state.settings.clone();
    settings.mode = OperationMode::Enforced;
    settings.bgp.mode = prefixd::config::BgpMode::Rustbgpd;
    settings.bgp.rustbgpd = Some(fixture.config.clone());
    settings.scrubber = ScrubberConfig {
        enabled: true,
        readiness_ca_cert: Some(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("src/bgp/testdata/transport-ca.pem"),
        ),
        profiles: ["a", "b"]
            .into_iter()
            .map(|id| {
                let mut profile = profile();
                profile.id = id.into();
                profile.readiness_url = format!("https://{address}/{id}");
                profile.readiness_token_env = "PREFIXD_RUSTBGPD_TEST_TOKEN".into();
                if id == "a" {
                    profile.return_leg = Some(ReturnLeg {
                        router_peers: vec!["192.0.2.3".into()],
                        policy_binding: "client-side-v1".into(),
                        export_community: "64496:100".into(),
                        tcp_flags: Some(ReturnTcpFlags::SynAck),
                    });
                }
                profile
            })
            .collect(),
    };
    let binding = database
        .repo
        .register_speaker_target(
            &settings.pop,
            &SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    let fence = Arc::new(ControllerFence::new(true));
    let announcer = Arc::new(FencedAnnouncer::new(speaker.clone(), fence.clone()));
    let state = AppState::new(
        settings.clone(),
        common::test_inventory(),
        common::test_playbooks(),
        database.repo.clone(),
        announcer.clone(),
        std::path::PathBuf::new(),
    )
    .unwrap()
    .with_speaker_binding(binding.clone())
    .unwrap()
    .with_fence(fence.clone())
    .unwrap();
    ScrubberController::check_startup(&state).await.unwrap();
    state.scrubber.tick(&state).await.unwrap();
    assert!(
        !state.scrubber.profiles().await["a"].armed,
        "startup never arms"
    );
    for id in ["a", "b"] {
        state
            .scrubber
            .arm(&state, id, "v1", "fixture-admin")
            .await
            .unwrap();
    }
    let mut admissions = Vec::new();
    for (id, host) in [("a", 50), ("b", 51)] {
        let mut request = prefixd::scrubber::api::CreateDiversion {
            profile: id.into(),
            scope: FlowSpecNlri {
                dst_prefix: format!("203.0.113.{host}/32"),
                protocol: Some(6),
                dst_ports: vec![443],
                ..Default::default()
            },
            ttl_seconds: 180,
            reason: "isolated control-plane lifecycle".into(),
            confirmation: None,
        };
        let preview = state
            .scrubber
            .prepare(
                &state,
                &request,
                "fixture-admin",
                &state.fence.begin_turn().unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            speaker.guarded_inventory().await.unwrap().len(),
            admissions
                .iter()
                .map(|row: &Diversion| row.legs().count())
                .sum::<usize>(),
            "preview sends no mutation"
        );
        request.confirmation = Some(ScrubberController::confirmation(&preview).unwrap());
        let row = state
            .scrubber
            .create(&state, &request, "fixture-admin")
            .await
            .unwrap();
        assert_eq!(
            row.status,
            DiversionStatus::Active,
            "real released speaker read-back"
        );
        assert!(row.export_observation.is_some());
        assert!(!row.windows.is_empty());
        // Profile a admits a pair: one read-back confirmed both legs.
        assert_eq!(row.return_rule.is_some(), id == "a");
        assert_eq!(row.return_export_observation.is_some(), id == "a");
        let inventory = speaker.guarded_inventory().await.unwrap();
        assert!(row.legs().all(|leg| inventory.iter().any(
            |entry| entry.rule.same_admission(leg) && Some(entry.generation) == row.generation
        )));
        admissions.push(row);
    }
    assert_ne!(admissions[0].rule.owner, admissions[1].rule.owner);
    healthy_a.store(false, SeqCst);
    state.scrubber.tick(&state).await.unwrap();
    assert!(!state.scrubber.profiles().await["a"].armed);
    assert!(state.scrubber.profiles().await["b"].armed);
    assert_eq!(
        database
            .repo
            .get_diversion(admissions[0].id)
            .await
            .unwrap()
            .unwrap()
            .status,
        DiversionStatus::Withdrawing
    );
    assert!(
        state
            .scrubber
            .arm(&state, "a", "v1", "fixture-admin")
            .await
            .is_err(),
        "pending absence is insufficient for re-arm"
    );
    for _ in 0..16 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        state.scrubber.tick(&state).await.unwrap();
    }
    let inventory = speaker.guarded_inventory().await.unwrap();
    assert!(
        admissions[0]
            .legs()
            .all(|leg| !inventory.has_key(&leg.nlri)),
        "readiness loss drains both legs of the pair"
    );
    assert!(
        inventory
            .iter()
            .any(|entry| entry.rule.same_admission(&admissions[1].rule)),
        "healthy profile continues after failed profile drains"
    );
    assert_eq!(
        database
            .repo
            .get_diversion(admissions[0].id)
            .await
            .unwrap()
            .unwrap()
            .status,
        DiversionStatus::Withdrawn
    );
    drop(state);
    // Stop every controller mutation. The released daemon must expire the
    // remaining profile's local rule without losing its durable obligation.
    tokio::time::sleep(Duration::from_secs(32)).await;
    assert!(
        speaker.guarded_inventory().await.unwrap().is_empty(),
        "controller-stop lease expiry is independent of reconciliation"
    );
    assert_eq!(
        database
            .repo
            .list_diversions(&settings.pop)
            .await
            .unwrap()
            .len(),
        1,
        "local expiry alone cannot release durable victim exclusion"
    );
    let restarted = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        database.repo.clone(),
        announcer,
        std::path::PathBuf::new(),
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap()
    .with_fence(fence)
    .unwrap();
    ScrubberController::check_startup(&restarted).await.unwrap();
    restarted.scrubber.tick(&restarted).await.unwrap();
    assert!(
        !restarted.scrubber.profiles().await["b"].armed,
        "restart drains rather than replaying retained intent"
    );
    // The restarted controller cannot know the windows its predecessor issued,
    // so it keeps victim exclusion for rustbgpd's 120-second window cap.
    let drain_started = std::time::Instant::now();
    for _ in 0..16 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        restarted.scrubber.tick(&restarted).await.unwrap();
    }
    assert_eq!(
        database
            .repo
            .list_diversions(&restarted.settings.pop)
            .await
            .unwrap()
            .len(),
        1,
        "a restart cannot finalize within this controller's own window lifetime"
    );
    while database
        .repo
        .list_diversions(&restarted.settings.pop)
        .await
        .unwrap()
        .len()
        == 1
        && drain_started.elapsed() < Duration::from_secs(135)
    {
        tokio::time::sleep(Duration::from_secs(2)).await;
        restarted.scrubber.tick(&restarted).await.unwrap();
    }
    assert!(drain_started.elapsed() >= Duration::from_secs(120));
    assert!(speaker.guarded_inventory().await.unwrap().is_empty());
    assert!(
        database
            .repo
            .list_diversions(&restarted.settings.pop)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        !restarted.scrubber.profiles().await["b"].armed,
        "health recovery cannot re-arm"
    );
    handle.graceful_shutdown(Some(Duration::from_secs(1)));
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    fixture.container.rm().await.unwrap();
}

async fn exercise_source_only_diversion_exclusion(
    repo: std::sync::Arc<dyn prefixd::db::RepositoryTrait>,
    pop: &str,
) {
    let settings = common::test_settings();
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    repo.register_speaker_target(pop, &target, false)
        .await
        .unwrap();
    let mut source = ordinary(pop, "203.0.113.0/24");
    source.match_criteria.dst_prefix = String::new();
    source.match_criteria.src_prefix = Some("2001:db9::/64".into());
    source.match_criteria.scope = Some(
        VpnScopeSnapshot::new(
            "TRANSIT6",
            VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv6, "64500:60").unwrap(),
            &["64500:777".into()],
        )
        .unwrap(),
    );
    source.scope_hash = source.match_criteria.compute_scope_hash();
    source.victim_ip = "any".into();
    source.activate();
    repo.insert_mitigation(&source).await.unwrap();
    // A VPNv6 source-only rule must not block or break IPv4 diversion admission.
    let allowed = diversion(pop, 40);
    let allowed = repo
        .admit_diversion(&allowed, &profile(), &settings.quotas, None)
        .await
        .unwrap();
    // Retire the unrelated positive control before exercising the conflicting row.
    let mut retired = allowed;
    retired.status = DiversionStatus::Withdrawing;
    retired.withdrawal_reason = Some("source-only exclusion control".into());
    retired.withdrawal_actor = Some("fixture-admin".into());
    repo.save_diversion(&retired, "scrubber_withdraw", None)
        .await
        .unwrap();
    retired.status = DiversionStatus::Withdrawn;
    repo.save_diversion(&retired, "scrubber_withdrawn", None)
        .await
        .unwrap();
    let mut v4_source = source;
    v4_source.mitigation_id = Uuid::new_v4();
    v4_source.match_criteria.src_prefix = Some("198.51.100.0/24".into());
    v4_source.match_criteria.scope = Some(
        VpnScopeSnapshot::new(
            "TRANSIT",
            VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:40").unwrap(),
            &["64500:777".into()],
        )
        .unwrap(),
    );
    v4_source.scope_hash = v4_source.match_criteria.compute_scope_hash();
    repo.insert_mitigation(&v4_source).await.unwrap();
    let blocked = diversion(pop, 41);
    let error = repo
        .admit_diversion(&blocked, &profile(), &settings.quotas, None)
        .await
        .unwrap_err();
    assert_eq!(
        error.status_code(),
        axum::http::StatusCode::CONFLICT,
        "{error}"
    );
}

/// ADR 030 R3 to R5 in storage: a pair counts two rules, both admission paths
/// refuse a source containing a pair's victim, and only lifecycle fields of a
/// pair snapshot may change.
async fn exercise_return_leg_pair_store(
    repo: std::sync::Arc<dyn prefixd::db::RepositoryTrait>,
    pop: &str,
) {
    let settings = common::test_settings();
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    repo.register_speaker_target(pop, &target, false)
        .await
        .unwrap();
    let actor = prefixd::observability::CreationActor::Operator("fixture-admin".into());
    let mut paired = profile();
    paired.max_active = 4;
    paired.return_leg = Some(ReturnLeg {
        router_peers: vec!["192.0.2.3".into()],
        policy_binding: "client-side-v1".into(),
        export_community: "64496:100".into(),
        tcp_flags: Some(ReturnTcpFlags::SynAck),
    });
    let pair = |host| {
        let mut row = diversion(pop, host);
        row.profile = paired.snapshot();
        row.return_rule = derive_return(&row.rule, paired.return_leg.as_ref()).unwrap();
        row
    };
    let sourced = |destination: &str, source: &str| {
        let mut row = ordinary(pop, destination);
        row.match_criteria.src_prefix = Some(source.into());
        row
    };
    fn status<T>(result: prefixd::error::Result<T>) -> axum::http::StatusCode {
        result.err().expect("refused").status_code()
    }

    // Diversion path: a live rule sourced from the victim refuses the pair.
    repo.admit_mitigation(
        &sourced("198.51.100.1/32", "203.0.113.50/32"),
        &settings.quotas,
        &settings.blackhole,
        &actor,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        status(
            repo.admit_diversion(&pair(50), &paired, &settings.quotas, None)
                .await
        ),
        axum::http::StatusCode::CONFLICT
    );
    // Negative control: the same victim without a return leg is admitted.
    let single = repo
        .admit_diversion(&diversion(pop, 50), &paired, &settings.quotas, None)
        .await
        .unwrap();
    assert!(single.return_rule.is_none());

    // One admission revision for both legs, and two rules against the cap.
    let mut first = repo
        .admit_diversion(&pair(60), &paired, &settings.quotas, None)
        .await
        .unwrap();
    let leg = first.return_rule.clone().unwrap();
    assert_eq!(leg.revision, first.rule.revision);
    first.validate().unwrap();
    let error = repo
        .admit_diversion(&pair(61), &paired, &settings.quotas, None)
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            prefixd::error::PrefixdError::GuardrailViolation(prefixd::error::GuardrailError::QuotaExceeded { quota_type, current: 3, max: 4 }) if quota_type == "scrubber_profile"
        ),
        "{error}"
    );
    repo.admit_diversion(&diversion(pop, 62), &paired, &settings.quotas, None)
        .await
        .unwrap();
    // Ordinary admission counts the pair twice: one mitigation and four
    // diversion rules fill a POP cap of five, where three rows would not.
    let mut quotas = settings.quotas.clone();
    quotas.max_active_per_pop = 5;
    let error = repo
        .admit_mitigation(
            &ordinary(pop, "198.51.100.9/32"),
            &quotas,
            &settings.blackhole,
            &actor,
            None,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("pop"), "{error}");
    quotas.max_active_per_pop = 6;
    repo.admit_mitigation(
        &ordinary(pop, "198.51.100.9/32"),
        &quotas,
        &settings.blackhole,
        &actor,
        None,
    )
    .await
    .unwrap();

    // Mitigation path: the outstanding pair refuses a rule sourced from its victim.
    assert_eq!(
        status(
            repo.admit_mitigation(
                &sourced("198.51.100.2/32", "203.0.113.0/24"),
                &settings.quotas,
                &settings.blackhole,
                &actor,
                None
            )
            .await
        ),
        axum::http::StatusCode::CONFLICT
    );
    // Negative control: a source holding only inbound-only victims is admitted.
    repo.admit_mitigation(
        &sourced("198.51.100.3/32", "203.0.113.62/32"),
        &settings.quotas,
        &settings.blackhole,
        &actor,
        None,
    )
    .await
    .unwrap();
    // A diversion sourced from the pair's victim is refused too.
    let mut diverted_source = diversion(pop, 70);
    diverted_source.rule.nlri.src_prefix = Some("203.0.113.60/32".into());
    assert_eq!(
        status(
            repo.admit_diversion(&diverted_source, &profile(), &settings.quotas, None)
                .await
        ),
        axum::http::StatusCode::CONFLICT
    );

    // Return-leg evidence is mutable; the return rule is part of the snapshot.
    first.return_export_observation = Some(DiversionExportObservation {
        observed_at: Timestamp::now(),
        peers: vec![],
        error: Some("scrubber export observation timed out".into()),
    });
    repo.save_diversion(&first, "scrubber_export_observed", None)
        .await
        .unwrap();
    let restored = repo.get_diversion(first.id).await.unwrap().unwrap();
    assert_eq!(
        restored.return_export_observation,
        first.return_export_observation
    );
    let mut changed = first.clone();
    changed.return_rule.as_mut().unwrap().nlri.src_ports = vec![80];
    assert_eq!(
        status(repo.save_diversion(&changed, "invalid", None).await),
        axum::http::StatusCode::CONFLICT
    );
    let mut backwards = first.clone();
    backwards.status = DiversionStatus::Withdrawing;
    backwards.withdrawal_reason = Some("pair withdrawal".into());
    repo.save_diversion(&backwards, "scrubber_withdraw_requested", None)
        .await
        .unwrap();
    backwards.status = DiversionStatus::Active;
    assert_eq!(
        status(repo.save_diversion(&backwards, "invalid", None).await),
        axum::http::StatusCode::CONFLICT
    );
}

/// Each save compares the stored snapshot with the one that it writes, as JSON
/// text. A time written with other digits would refuse every later save, so the
/// rows of an earlier release could neither renew nor withdraw.
#[tokio::test]
async fn saved_diversions_keep_the_text_of_their_times() {
    let context = common::TestContext::new().await;
    let settings = &context.state.settings;
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    context
        .repo
        .register_speaker_target(&settings.pop, &target, false)
        .await
        .unwrap();
    for (host, created, expires) in [
        (41, "2026-12-22T10:00:00Z", "2026-12-22T10:01:00.120Z"),
        (
            42,
            "2026-12-22T10:00:00.123400Z",
            "2026-12-22T10:01:00.123456700Z",
        ),
        (
            43,
            "2026-12-22T10:00:00.100Z",
            "2026-12-22T10:01:00.123456789Z",
        ),
    ] {
        let mut intent = diversion(&settings.pop, host);
        intent.created_at = serde_json::from_value(created.into()).unwrap();
        intent.expires_at = serde_json::from_value(expires.into()).unwrap();
        let mut row = context
            .repo
            .admit_diversion(&intent, &profile(), &settings.quotas, None)
            .await
            .unwrap();
        // Exactly what a released controller stored, whatever this one writes.
        sqlx::query(
            "UPDATE scrubber_diversions SET snapshot_json = (snapshot_json::jsonb
             || jsonb_build_object('created_at', $2::text, 'expires_at', $3::text))::text
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(created)
        .bind(expires)
        .execute(&context.pool)
        .await
        .unwrap();
        row.status = DiversionStatus::Withdrawing;
        row.withdrawal_reason = Some("fixture withdrawal".into());
        context
            .repo
            .save_diversion(&row, "scrubber_withdraw_requested", None)
            .await
            .unwrap();
        let stored: (String, String) = sqlx::query_as(
            "SELECT snapshot_json::jsonb->>'created_at', snapshot_json::jsonb->>'expires_at'
             FROM scrubber_diversions WHERE id = $1",
        )
        .bind(row.id)
        .fetch_one(&context.pool)
        .await
        .unwrap();
        assert_eq!(stored, (created.into(), expires.into()));
    }
}

#[tokio::test]
async fn postgres_return_leg_pairs_count_twice_and_refuse_victim_sources() {
    let context = common::TestContext::new().await;
    exercise_return_leg_pair_store(context.repo.clone(), &context.state.settings.pop).await;
}

#[tokio::test]
async fn mock_return_leg_pairs_count_twice_and_refuse_victim_sources() {
    exercise_return_leg_pair_store(
        std::sync::Arc::new(prefixd::db::MockRepository::new()),
        "test-pop",
    )
    .await;
}

/// The quota gauges' one-statement read agrees with admission's FlowSpec and
/// blackhole counts on real stored rows: two POPs, customer and customer-less
/// mitigations, every status, and diversions with and without a return leg.
#[tokio::test]
async fn postgres_active_quota_usage_matches_admission_counts() {
    let context = common::TestContext::new().await;
    let settings = &context.state.settings;
    let repo = &context.repo;
    let pop_a = settings.pop.as_str();
    let pop_b = "quota-pop-b";
    let mut bgp_b = settings.bgp.clone();
    bgp_b.mode = prefixd::config::BgpMode::Gobgp;
    bgp_b.gobgp_grpc = "http://quota-b.example:50051".into();
    for (pop, bgp) in [(pop_a, &settings.bgp), (pop_b, &bgp_b)] {
        repo.register_speaker_target(pop, &SpeakerTarget::from_config(bgp).unwrap(), false)
            .await
            .unwrap();
    }

    let mut quotas = settings.quotas.clone();
    quotas.max_active_per_pop = 100;
    quotas.max_active_global = 100;
    quotas.max_active_per_customer = 100;
    let mut paired = profile();
    paired.return_leg = Some(ReturnLeg {
        router_peers: vec!["192.0.2.3".into()],
        policy_binding: "client-side-v1".into(),
        export_community: "64496:100".into(),
        tcp_flags: Some(ReturnTcpFlags::SynAck),
    });
    // (POP, host, return leg, final status): live pairs weigh two rules.
    let diversions = [
        (pop_a, 10, false, "pending"),
        (pop_a, 11, true, "active"),
        (pop_a, 12, true, "withdrawing"),
        (pop_a, 13, true, "withdrawn"),
        (pop_a, 14, false, "simulated"),
        (pop_b, 20, false, "active"),
        (pop_b, 21, true, "pending"),
        (pop_b, 22, false, "withdrawn"),
    ];
    for (pop, host, pair, status) in diversions {
        let mut row = diversion(pop, host);
        let chosen = if pair { paired.clone() } else { profile() };
        row.profile = chosen.snapshot();
        row.return_rule = derive_return(&row.rule, chosen.return_leg.as_ref()).unwrap();
        assert_eq!(row.return_rule.is_some(), pair);
        let row = repo
            .admit_diversion(&row, &chosen, &quotas, None)
            .await
            .unwrap();
        sqlx::query("UPDATE scrubber_diversions SET status = $2 WHERE id = $1")
            .bind(row.id)
            .bind(status)
            .execute(&context.pool)
            .await
            .unwrap();
    }

    use MitigationStatus::*;
    // (POP, host, customer, action, status): only active and escalated count.
    let mitigations = [
        (pop_a, 1, Some("cust_a"), ActionType::Discard, Active),
        (pop_a, 2, Some("cust_b"), ActionType::Police, Active),
        (pop_a, 3, None, ActionType::Discard, Active),
        (pop_a, 4, Some("cust_a"), ActionType::Discard, Escalated),
        (pop_a, 5, Some("cust_a"), ActionType::Discard, Pending),
        (pop_a, 6, Some("cust_b"), ActionType::Discard, Withdrawn),
        (pop_a, 7, None, ActionType::Discard, Expired),
        (pop_a, 8, Some("cust_a"), ActionType::Blackhole, Active),
        (pop_a, 9, None, ActionType::Blackhole, Escalated),
        (pop_a, 10, Some("cust_a"), ActionType::Blackhole, Withdrawn),
        (pop_a, 11, Some("cust_b"), ActionType::Blackhole, Expired),
        (pop_a, 12, Some("cust_b"), ActionType::Blackhole, Pending),
        (pop_b, 20, Some("cust_c"), ActionType::Discard, Active),
        (pop_b, 21, Some("cust_c"), ActionType::Blackhole, Active),
        (pop_b, 22, None, ActionType::Police, Withdrawn),
    ];
    for (pop, host, customer, action, status) in mitigations {
        let mut row = ordinary(pop, &format!("198.51.100.{host}/32"));
        row.customer_id = customer.map(Into::into);
        row.action_type = action;
        row.status = status;
        repo.insert_mitigation(&row).await.unwrap();
    }

    let reads = repo
        .clone()
        .for_bounded_reads(tokio::time::Instant::now() + std::time::Duration::from_secs(10))
        .unwrap();
    let blackholes = |pop: Option<&str>| {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM mitigations WHERE action_type = 'blackhole' \
             AND status IN ('active', 'escalated') AND ($1::text IS NULL OR pop = $1)",
        )
        .bind(pop.map(str::to_owned))
        .fetch_one(&context.pool)
    };
    let flowspec_global = repo.count_active_flowspec_global().await.unwrap();
    let blackhole_global = blackholes(None).await.unwrap() as u32;
    // POP A: four mitigations plus 1 + 2 + 2 diversion rules; POP B: one
    // mitigation plus 1 + 2. A POP with no rows reads zero but the same globals.
    for (pop, flowspec, blackhole) in [(pop_a, 9, 2), (pop_b, 4, 1), ("quota-pop-empty", 0, 0)] {
        let usage = reads.active_quota_usage(pop).await.unwrap();
        assert_eq!(
            usage,
            prefixd::db::QuotaUsage {
                flowspec_pop: flowspec,
                flowspec_global: 13,
                blackhole_pop: blackhole,
                blackhole_global: 3,
            },
            "{pop}"
        );
        assert_eq!(
            usage.flowspec_pop,
            repo.count_active_flowspec_by_pop(pop).await.unwrap()
        );
        assert_eq!(usage.flowspec_global, flowspec_global);
        assert_eq!(
            usage.blackhole_pop,
            blackholes(Some(pop)).await.unwrap() as u32
        );
        assert_eq!(usage.blackhole_global, blackhole_global);
    }
}

#[tokio::test]
async fn postgres_source_only_diversion_exclusion_is_family_correct() {
    let context = common::TestContext::new().await;
    exercise_source_only_diversion_exclusion(context.repo.clone(), &context.state.settings.pop)
        .await;
}

#[tokio::test]
async fn mock_source_only_diversion_exclusion_is_family_correct() {
    exercise_source_only_diversion_exclusion(
        std::sync::Arc::new(prefixd::db::MockRepository::new()),
        "source-only-exclusion",
    )
    .await;
}
