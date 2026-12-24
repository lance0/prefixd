//! `attack.unprotected` while a scrubber diversion holds the address (ADR 030).
use super::*;
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scrubber::{Diversion, DiversionStatus};

const STOPPED: &str = "no longer confirmed";

fn scrubber(settings: &mut Settings) {
    alerting(settings);
    settings.scrubber = serde_json::from_value(json!({"enabled": true, "profiles": [{
        "id": "a", "revision": "r1", "ipv4_target": "192.0.2.99", "ipv6_target": null,
        "destinations": ["203.0.113.0/24"], "router_peers": ["192.0.2.2"],
        "policy_binding": "p", "qualification_receipt": "q",
        "readiness_url": "https://127.0.0.1:1/readiness", "readiness_token_env": "PATH",
        "max_ttl_seconds": 3600, "max_active": 10, "max_new_per_minute": 20,
    }]}))
    .unwrap();
}

/// Admit a diversion of `VICTIM` for 60 seconds, as the controller of `w` does.
async fn admit(w: &World, narrow: Value) -> Diversion {
    let at = w.clock.now();
    let profile = &w.state.settings.scrubber.profiles[0];
    let mut nlri = json!({"dst_prefix": format!("{VICTIM}/32"), "protocol": 17, "dst_ports": []});
    (nlri.as_object_mut().unwrap()).extend(narrow.as_object().unwrap().clone());
    let mut row: Diversion = serde_json::from_value(json!({
        "id": Uuid::new_v4(), "controller_incarnation": Uuid::nil(), "controller_epoch": 0,
        "pop": w.state.settings.pop, "customer_id": "cust_example",
        "profile": profile.snapshot(),
        "rule": {"nlri": nlri, "target": "192.0.2.99", "owner": "prefixd.scrub.a", "revision": 1},
        "created_at": at.to_string(),
        "expires_at": (at + SignedDuration::from_secs(60)).to_string(),
        "actor": "admin", "reason": "test", "dry_run": false, "status": "pending", "windows": []
    }))
    .unwrap();
    let target = crate::domain::SpeakerTarget::from_config(&w.state.settings.bgp).unwrap();
    (w.state.repo)
        .register_speaker_target(&w.state.settings.pop, &target, false)
        .await
        .unwrap();
    (w.state.scrubber)
        .authorize_for_test(&mut row, &w.turn())
        .await;
    (w.state.repo)
        .admit_diversion(&row, profile, &w.state.settings.quotas, None)
        .await
        .unwrap()
}

async fn set(w: &World, row: &mut Diversion, status: DiversionStatus) {
    row.status = status;
    (w.state.repo)
        .save_diversion(row, "test", None)
        .await
        .unwrap();
}

async fn refused(w: &World, body: Value) {
    let (status, answer) = w.event(body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "conflict_pair_overlap", "{answer}");
}

async fn alerts(w: &World, window: &mut AttackWindow) -> Vec<String> {
    w.pass(window).await;
    let alerts = w.alerts().await;
    alerts.into_iter().map(|alert| alert.message).collect()
}

async fn each(db: Db, cases: &[&str], run: impl AsyncFn(&Db, &str)) {
    for (index, case) in cases.iter().enumerate() {
        match &db {
            Db::Mock(_) => run(&Db::mock(), case).await,
            Db::Postgres(pool) => {
                if index > 0 {
                    reset(pool).await;
                    Db::sql(pool, "TRUNCATE scrubber_diversions").await;
                }
                run(&db, case).await;
            }
        }
    }
}

/// While the diversion protects the address, neither attack alerts. However the
/// protection ends, the next pass names both.
async fn the_end_of_a_diversion_alerts_for_the_attacks_it_covered(db: Db) {
    let ends = ["time limit", "readiness", "withdrawal", "restart", "epoch"];
    each(db, &ends, async |db, end| {
        let mut w = World::new(db, scrubber);
        let mut row = admit(&w, json!({})).await;
        set(&w, &mut row, DiversionStatus::Active).await;
        let mut window = AttackWindow::default();
        for id in ["first", "second"] {
            refused(&w, ban(id)).await;
            assert_eq!(alerts(&w, &mut window).await, [""; 0], "{end}, {id}");
        }
        let note = match end {
            "time limit" => {
                w.advance(60);
                STOPPED
            }
            "readiness" => {
                w.state.scrubber.latch_for_test().await;
                STOPPED
            }
            "withdrawal" => {
                row.withdrawal_reason = Some("attack over".into());
                set(&w, &mut row, DiversionStatus::Withdrawing).await;
                "is being withdrawn"
            }
            "restart" => {
                w = World::at(db, w.clock.clone(), scrubber);
                window = AttackWindow::default();
                STOPPED
            }
            _ => {
                w.state.fence.set(false);
                w.state.fence.set(true);
                STOPPED
            }
        };
        let told = alerts(&w, &mut window).await;
        assert_eq!(told.len(), 1, "{end}: {told:?}");
        assert!(told[0].starts_with("2 open attacks"), "{end}: {}", told[0]);
        assert_eq!(told[0].matches(note).count(), 2, "{end}: {}", told[0]);
        assert!(told[0].contains("gets no other rule until the diversion is withdrawn"));
        let manual = json!({"reason": "test", "victim_ip": VICTIM, "protocol": "udp",
            "dst_ports": [53], "action": "discard", "ttl_seconds": 120});
        let (status, answer) = w.call("POST", "/v1/mitigations", manual).await;
        assert_eq!(status, StatusCode::CONFLICT, "{end}: {answer}");
        assert_eq!(alerts(&w, &mut window).await, [""; 0], "{end}: once");
    })
    .await;
}

async fn a_diversion_that_does_not_protect_silences_nothing(db: Db) {
    let cases = [
        "pending",
        "withdrawing",
        "withdrawn",
        "another controller",
        "another protocol",
        "ports",
        "network",
        "another address",
        "unreadable",
    ];
    each(db, &cases, async |db, case| {
        const GROUP: &str = "fastnetmon-hostgroup";
        let playbooks = format!(
            "{PLAYBOOKS}  - name: network
    match: {{vector: udp_flood, scope: prefix}}
    steps: [{{action: police, rate_bps: 5000000, ttl_seconds: 120}}]
"
        );
        let mut w = World::with_playbooks(db, &playbooks, |s| {
            scrubber(s);
            match case {
                "network" => {
                    s.correlation = correlation(&[GROUP]);
                    s.guardrails.allow_detector_prefix = true;
                    s.guardrails.detector_prefix_sources = vec![GROUP.into()];
                    s.guardrails.dst_prefix_minlen = 24;
                }
                // The diversion takes the only place.
                "another address" => s.quotas.max_active_per_customer = 1,
                _ => (),
            }
        });
        let narrow = match case {
            "another protocol" => json!({"protocol": 6}),
            "ports" => json!({"dst_ports": [53]}),
            _ => json!({}),
        };
        let mut row = admit(&w, narrow).await;
        let mut attack = ban("live");
        if case == "network" {
            attack["source"] = json!(GROUP);
            attack["victim_ip"] = json!("203.0.113.0/25");
        }
        if case == "another address" {
            attack["victim_ip"] = json!("203.0.113.99");
            let (status, answer) = w.event(attack).await;
            assert_eq!(answer["code"], "quota_exceeded", "{status} {answer}");
        } else {
            refused(&w, attack).await;
        }
        if case != "pending" {
            set(&w, &mut row, DiversionStatus::Active).await;
        }
        let note = match case {
            "pending" => "is not confirmed yet",
            "withdrawing" => {
                set(&w, &mut row, DiversionStatus::Withdrawing).await;
                "is being withdrawn"
            }
            "withdrawn" => {
                set(&w, &mut row, DiversionStatus::Withdrawing).await;
                set(&w, &mut row, DiversionStatus::Withdrawn).await;
                ""
            }
            "another protocol" | "ports" => "covers only part of its traffic",
            "network" => "covers only part of its traffic",
            "another address" => "",
            "another controller" => {
                w = World::at(db, w.clock.clone(), scrubber);
                STOPPED
            }
            _ => {
                match db {
                    Db::Mock(repo) => repo.fail_diversion_reads.store(true, SeqCst),
                    Db::Postgres(pool) => {
                        Db::sql(pool, "ALTER TABLE scrubber_diversions RENAME TO gone").await;
                    }
                }
                ""
            }
        };
        let told = alerts(&w, &mut AttackWindow::default()).await;
        if let (Db::Postgres(pool), "unreadable") = (db, case) {
            Db::sql(pool, "ALTER TABLE gone RENAME TO scrubber_diversions").await;
        }
        assert_eq!(told.len(), 1, "{case}: {told:?}");
        assert!(told[0].contains(note), "{case}: {}", told[0]);
        assert_eq!(
            told[0].contains("gets no other rule"),
            !note.is_empty(),
            "{case}: {}",
            told[0]
        );
    })
    .await;
}

macro_rules! stores {
    ($($case:ident),+ $(,)?) => {
        mod mock {
            $(#[tokio::test]
            async fn $case() {
                let _metrics = super::METRICS_TEST_LOCK.lock().await;
                super::$case(super::Db::mock()).await;
            })+
        }
        mod postgres {
            $(#[tokio::test]
            async fn $case() {
                let _metrics = super::METRICS_TEST_LOCK.lock().await;
                let (_database, pool) = crate::db::turn_tests::postgres().await;
                super::$case(super::Db::Postgres(pool)).await;
            })+
        }
    };
}

stores!(
    the_end_of_a_diversion_alerts_for_the_attacks_it_covered,
    a_diversion_that_does_not_protect_silences_nothing,
);
