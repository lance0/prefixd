//! Changes to a leased local blackhole made by a detector (ADR 029).
use super::providers::{CREATE, HOLE, HOST, at_host, providers, withdraw};
use super::renewal::{only, send};
use super::renewal_lease::leased_with;
use super::*;
use crate::domain::{DeferredUnban, Mitigation};
use crate::observability::metrics::METRICS_TEST_LOCK;

pub(super) fn leased(db: &Db, tweak: impl FnOnce(&mut Settings)) -> World {
    leased_for(db, HOLE, tweak)
}

fn leased_for(db: &Db, playbook: &str, tweak: impl FnOnce(&mut Settings)) -> World {
    leased_with(db, Arc::new(ManualClock::new(now())), playbook, |s| {
        providers(s);
        s.blackhole.leased = true;
        s.blackhole.max_ttl_seconds = 7200;
        tweak(s);
    })
}

pub(super) async fn local(w: &World) -> Mitigation {
    let answer = send(w, at_host("seed", "ban")).await;
    assert_eq!(answer["status"], "accepted", "{answer}");
    only(w).await
}

pub(super) fn body(row: &Mitigation, names: &[&str], ttl: Option<u32>) -> Value {
    let mut request = json!({"upstreams": names, "expected_updated_at": crate::time::rfc3339(row.updated_at), "reason":"Transit link full"});
    if let Some(ttl) = ttl {
        request["ttl_seconds"] = json!(ttl);
    }
    if names.contains(&"transit-b")
        && !row
            .upstreams
            .iter()
            .flat_map(|s| &s.providers)
            .any(|p| p.name == "transit-b")
    {
        request["confirm_untested_providers"] = json!(["transit-b"]);
    }
    request
}

pub(super) async fn change(w: &World, row: &Mitigation, request: Value, expected: u16) -> Value {
    let path = format!("{CREATE}/{}/upstreams", row.mitigation_id);
    let (status, answer) = w.call("POST", &path, request).await;
    assert_eq!(status.as_u16(), expected, "{answer}");
    assert!(!answer.to_string().contains("4142001"), "{answer}");
    answer
}

async fn audits(w: &World) -> Vec<crate::observability::AuditEntry> {
    w.state
        .repo
        .list_audit(&everything().pagination)
        .await
        .unwrap()
}

async fn change_with_clock_skew(skew: i64, ttl: u32) {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let db_now: jiff_sqlx::Timestamp = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let w = leased(&Db::Postgres(pool), |_| {});
    w.clock
        .set(db_now.to_jiff() + SignedDuration::from_secs(skew));
    let row = local(&w).await;
    w.advance(1);
    let now = w.clock.now();
    let answer = change(&w, &row, body(&row, &["transit-a"], Some(ttl)), 200).await;
    let saved = only(&w).await;
    assert_eq!(
        saved.expires_at,
        now + SignedDuration::from_secs(ttl.into())
    );
    assert_eq!(saved.updated_at, now);
    assert_eq!(answer["expires_at"], crate::time::rfc3339(saved.expires_at));
    assert_eq!(
        w.speaker.routes().await,
        [crate::domain::blackhole_rule(&saved)
            .unwrap()
            .route()
            .unwrap()]
    );
}

#[tokio::test]
async fn change_with_controller_ahead_preserves_a_short_ttl() {
    change_with_clock_skew(120, 60).await;
}

#[tokio::test]
async fn change_with_controller_behind_respects_the_hour_cap() {
    change_with_clock_skew(-120, 3600).await;
}

async fn first_provider_replaces_the_route_and_end(db: Db) {
    let w = leased_for(&db, &HOLE.replace("900", "5400"), |_| {});
    let original = local(&w).await;
    assert!(original.expires_at > w.clock.now() + SignedDuration::from_secs(3600));
    let logs = crate::test_support::CapturedLogs::default();
    let _guard = crate::test_support::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish(),
    );
    let old = w.speaker.routes().await;
    let calls = w.speaker.all_adds();
    let before = audits(&w).await.len();
    let mut feed = w.state.ws_broadcast.subscribe();
    for ttl in [None, Some(0), Some(3601)] {
        change(&w, &original, body(&original, &["transit-a"], ttl), 422).await;
    }
    let valid = body(&original, &["transit-a"], Some(60));
    for (field, value) in [
        ("upstream", json!([])),
        ("remove", json!(["transit-a"])),
        ("reason", json!(" \t")),
        ("reason", json!("x\0y")),
        ("reason", json!("é".repeat(513))),
        ("upstreams", json!(["missing"])),
        ("upstreams", json!(["transit-a", "transit-a"])),
        ("expected_updated_at", json!("invalid")),
    ] {
        let mut request = valid.clone();
        request[field] = value;
        change(&w, &original, request, 400).await;
    }
    for field in ["upstreams", "expected_updated_at", "reason"] {
        let mut request = valid.clone();
        request.as_object_mut().unwrap().remove(field);
        change(&w, &original, request, 400).await;
    }
    assert_eq!(only(&w).await, original);
    assert_eq!(audits(&w).await.len(), before);
    assert_eq!(w.speaker.all_adds(), calls);
    let answer = change(&w, &original, valid, 200).await;
    let row = only(&w).await;
    assert_eq!(row.mitigation_id, original.mitigation_id);
    assert_eq!(row.scope_hash, original.scope_hash);
    assert_eq!(row.triggering_event_id, original.triggering_event_id);
    assert_eq!(row.reason, original.reason);
    assert!(row.updated_at > original.updated_at);
    assert!(row.expires_at < original.expires_at);
    assert_eq!(
        row.expires_at,
        w.clock.now() + SignedDuration::from_secs(60)
    );
    assert_eq!(answer["updated_at"], crate::time::rfc3339(row.updated_at));
    let routes = w.speaker.routes().await;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix(), old[0].prefix());
    assert_eq!(routes[0].owner(), old[0].owner());
    assert_eq!(
        routes[0].large_communities(),
        [[64500, 7, 7], [64500, 4_142_001, 1]]
    );
    assert_eq!(w.speaker.all_deletes(), 0);
    let message = serde_json::to_value(feed.try_recv().unwrap()).unwrap();
    assert_eq!(message["type"], "mitigation_updated");
    assert_eq!(message["mitigation"], answer);
    let entries = audits(&w).await;
    let audit = entries
        .iter()
        .find(|a| a.action == "change_upstreams")
        .unwrap();
    assert_eq!(audit.actor_id.as_deref(), Some("anonymous"));
    assert_eq!(audit.details["previous_upstreams"], json!([]));
    assert_eq!(audit.details["upstreams"], json!(["transit-a"]));
    assert_eq!(audit.details["reason"], "Transit link full");
    assert_eq!(
        audit.details["previous_expires_at"],
        json!(original.expires_at)
    );
    assert_eq!(audit.details["expires_at"], json!(row.expires_at));
    assert!(!serde_json::to_string(&entries).unwrap().contains("4142001"));
    assert!(!logs.text().contains("4142001"));
}

async fn only_the_first_provider_can_shorten_an_end(db: Db) {
    let w = leased(&db, |s| s.guardrails.max_lifetime_seconds = Some(1000));
    let row = local(&w).await;
    for ttl in [60, 3601] {
        change(&w, &row, body(&row, &[], Some(ttl)), 422).await;
    }
    let answer = change(&w, &row, body(&row, &[], Some(3600)), 200).await;
    assert!(answer.get("upstreams").is_none());
    let row = only(&w).await;
    assert!(row.expires_at > row.created_at + SignedDuration::from_secs(3500));
    change(&w, &row, body(&row, &["transit-a"], Some(600)), 200).await;
    let first = only(&w).await;
    for ttl in [60, 3601] {
        change(&w, &first, body(&first, &[], Some(ttl)), 422).await;
    }
    let mut missing = body(&first, &["transit-b"], None);
    missing
        .as_object_mut()
        .unwrap()
        .remove("confirm_untested_providers");
    for confirmation in [
        None,
        Some(json!(["transit-a"])),
        Some(json!(["transit-b", "transit-b"])),
    ] {
        if let Some(names) = confirmation {
            missing["confirm_untested_providers"] = names;
        }
        let error = change(&w, &first, missing.clone(), 400).await;
        assert_eq!(error["code"], "untested_provider_confirmation_required");
        assert_eq!(error["details"]["providers"], json!(["transit-b"]));
    }
    change(&w, &first, body(&first, &["transit-b"], None), 200).await;
    let both = only(&w).await;
    assert_eq!(both.expires_at, first.expires_at);
    assert_eq!(
        w.speaker.routes().await[0].large_communities(),
        [[64500, 7, 7], [64500, 7000, 1], [64500, 4_142_001, 1]]
    );
    let before = audits(&w).await.len();
    let calls = w.speaker.all_adds();
    let mut feed = w.state.ws_broadcast.subscribe();
    for name in ["transit-a", "transit-b"] {
        change(&w, &both, body(&both, &[name], None), 200).await;
    }
    change(&w, &both, body(&both, &[], Some(600)), 200).await;
    assert_eq!(only(&w).await, both);
    assert_eq!(audits(&w).await.len(), before);
    assert_eq!(w.speaker.all_adds(), calls);
    assert!(feed.try_recv().is_err());
    change(&w, &both, body(&both, &[], Some(1200)), 200).await;
    let later = only(&w).await;
    assert!(later.expires_at > both.expires_at);
    assert_eq!(later.upstreams, both.upstreams);
    assert_eq!(withdraw(&w, &later).await, StatusCode::OK);
    assert!(w.speaker.routes().await.is_empty());
    assert_eq!(w.speaker.all_deletes(), 1);
    change(&w, &later, body(&later, &[], Some(1500)), 409).await;
}

async fn later_confirmation_uses_the_victim_family(db: Db) {
    let w = leased(&db, |_| {});
    *w.state.inventory.write().await = Inventory::new(vec![crate::config::Customer {
        customer_id: "owner".into(),
        name: "Owner".into(),
        prefixes: vec!["2001:db8:1::/48".into()],
        services: vec![],
    }]);
    let mut event = at_host("v6", "ban");
    event["victim_ip"] = json!("2001:db8:1::5");
    assert_eq!(send(&w, event).await["status"], "accepted");
    let row = only(&w).await;
    let mut first = body(&row, &["transit-b"], Some(600));
    first
        .as_object_mut()
        .unwrap()
        .remove("confirm_untested_providers");
    let reply = change(&w, &row, first, 200).await;
    let mut add = body(&row, &["transit-a"], None);
    add["expected_updated_at"] = reply["updated_at"].clone();
    let denied = change(&w, &row, add.clone(), 400).await;
    assert_eq!(denied["details"]["providers"], json!(["transit-a"]));
    add["confirm_untested_providers"] = json!(["transit-a"]);
    let saved = change(&w, &row, add, 200).await;
    assert_eq!(saved["expires_at"], reply["expires_at"]);
}

async fn real_changes_clear_the_deferral_even_at_the_same_end(db: Db) {
    let w = leased(&db, |_| {});
    let mut row = local(&w).await;
    for (name, ttl) in [("transit-a", Some(900)), ("transit-b", None)] {
        let op = Uuid::new_v4();
        row.deferred_by = Some(DeferredUnban {
            operation_id: op,
            event_id: row.last_event_id,
            source: FNM.into(),
            actor_type: "detector".into(),
            actor: FNM.into(),
            reason: "unban".into(),
            deferred_at: w.clock.now(),
        });
        row.unban_hold_requested_until = Some(row.expires_at);
        w.state.repo.update_mitigation(&row).await.unwrap();
        change(&w, &row, body(&row, &[], None), 200).await;
        assert_eq!(only(&w).await, row);
        change(&w, &row, body(&row, &[name], ttl), 200).await;
        let after = only(&w).await;
        assert_eq!(after.expires_at, row.expires_at);
        assert_eq!(
            after.unban_hold_requested_until,
            row.unban_hold_requested_until
        );
        assert!(after.deferred_by.is_none());
        assert!(audits(&w).await.iter().any(
            |a| a.action == "unban_deferral_cleared" && a.details["operation_id"] == json!(op)
        ));
        row = after;
    }
}

async fn compare_and_save_serializes_admin_and_detector_changes(db: Db) {
    let w = leased(&db, |_| {});
    let row = local(&w).await;
    let mut check = body(&row, &[], None);
    for (nanos, status) in [(123, 200), (1000, 409)] {
        check["expected_updated_at"] = json!(row.updated_at + SignedDuration::from_nanos(nanos));
        change(&w, &row, check.clone(), status).await;
    }
    let request = body(&row, &["transit-a"], Some(600));
    let future = change(&w, &row, request, 409);
    match &db {
        Db::Mock(repo) => {
            let pause = Arc::new(crate::db::MockPause::default());
            *repo.before_upstream_change.lock().unwrap() = Some(pause.clone());
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("no row wait"), _ = pause.entered.notified()=>{} }
            let mut newer = row.clone();
            newer.expires_at += SignedDuration::from_secs(1);
            w.state.repo.update_mitigation(&newer).await.unwrap();
            pause.release.notify_one();
            future.await;
        }
        Db::Postgres(pool) => {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("UPDATE mitigations SET expires_at = expires_at + interval '1 second' WHERE mitigation_id=$1").bind(row.mitigation_id).execute(&mut *tx).await.unwrap();
            while_waiting(pool, "%/* upstream change */%", future, async {
                tx.commit().await.unwrap();
            })
            .await;
        }
    }
    let fresh = only(&w).await;
    assert!(fresh.upstreams.is_none());
    assert_eq!(
        fresh.expires_at,
        row.expires_at + SignedDuration::from_secs(1)
    );
    // Start both Admin requests on the same version. The loser must refresh before retrying.
    let path = format!("{CREATE}/{}/upstreams", row.mitigation_id);
    let (a, b) = tokio::join!(
        w.call("POST", &path, body(&fresh, &["transit-a"], Some(600))),
        w.call("POST", &path, body(&fresh, &["transit-b"], Some(600)))
    );
    let winner = match (a.0, b.0) {
        (StatusCode::OK, StatusCode::CONFLICT) => "transit-a",
        (StatusCode::CONFLICT, StatusCode::OK) => "transit-b",
        _ => panic!("{a:?} {b:?}"),
    };
    let won = only(&w).await;
    let providers = &won.upstreams.as_ref().unwrap().providers;
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].name, winner);
    change(&w, &fresh, body(&fresh, &[], None), 409).await;
    assert_eq!(send(&w, at_host("next", "ban")).await["status"], "covered");
    assert_eq!(
        send(&w, at_host("next", "unban")).await["status"],
        "rule_kept"
    );
    assert_eq!(only(&w).await, won);
}

/// Queue each detector action while the Admin holds the lifecycle lock and is
/// waiting for the repository. No polling of wall-clock timing or task order.
async fn detectors_wait_for_the_first_provider(db: Db) {
    for action in ["ban", "unban"] {
        let db = db.fresh().await;
        let w = leased(&db, |_| {});
        let row = local(&w).await;
        let pause = Arc::new(crate::db::MockPause::default());
        let barrier = match &db {
            Db::Mock(repo) => {
                *repo.before_upstream_change.lock().unwrap() = Some(pause.clone());
                None
            }
            Db::Postgres(pool) => {
                let mut tx = pool.begin().await.unwrap();
                sqlx::query("SELECT FROM mitigations WHERE mitigation_id = $1 FOR UPDATE")
                    .bind(row.mitigation_id)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                Some(tx)
            }
        };
        let admin = change(&w, &row, body(&row, &["transit-a"], Some(300)), 200);
        tokio::pin!(admin);
        let waiting = async {
            match &db {
                Db::Mock(_) => pause.entered.notified().await,
                Db::Postgres(pool) => {
                    lock_waiter(pool, "%/* upstream change */%").await;
                }
            }
        };
        tokio::select! { _ = &mut admin => panic!("no wait before save"), _ = waiting => {} }
        assert!(w.state.mitigation_lock.try_lock().is_err());
        let event = send(
            &w,
            at_host(if action == "ban" { "other" } else { "seed" }, action),
        );
        tokio::pin!(event);
        tokio::select! {
            biased;
            result = &mut event => panic!("detector did not wait: {result}"),
            _ = std::future::ready(()) => {}
        }
        if let Some(tx) = barrier {
            tx.commit().await.unwrap();
        } else {
            pause.release.notify_one();
        }
        let (answer, result) = tokio::join!(admin, event);
        assert_eq!(
            result["status"],
            if action == "ban" {
                "covered"
            } else {
                "rule_kept"
            },
            "{result}"
        );
        let saved = only(&w).await;
        assert_eq!(crate::time::rfc3339(saved.expires_at), answer["expires_at"]);
        assert_eq!(saved.last_event_id, row.last_event_id);
        assert!(saved.is_active() && saved.deferred_by.is_none());
    }
}

async fn guardrails_cover_existing_and_new_providers(db: Db) {
    let w = leased(&db, |_| {});
    let row = local(&w).await;
    let request = body(&row, &["transit-a"], Some(900));
    db.exempt(HOST, true).await;
    assert_eq!(
        change(&w, &row, request.clone(), 422).await["code"],
        "safelisted"
    );
    db.exempt(HOST, false).await;
    let (status, answer) = w
        .call(
            "POST",
            "/v1/automation/pause",
            json!({"reason":"maintenance"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    change(&w, &row, request, 200).await;
    let row = only(&w).await;
    for case in [
        "inventory",
        "prefix",
        "new prefix",
        "removed",
        "marker",
        "mode",
        "pop",
    ] {
        let next = leased(&db, |s| match case {
            "removed" => s.blackhole.upstreams.retain(|u| u.name != "transit-a"),
            "marker" => s.blackhole.upstreams[1].marker = "64500:9:9".into(),
            "prefix" | "new prefix" => {
                s.blackhole.upstreams[usize::from(case == "prefix")].prefixes =
                    vec!["198.51.100.0/24".parse().unwrap()]
            }
            "mode" => s.mode = OperationMode::DryRun,
            "pop" => s.pop = "another".into(),
            _ => {}
        });
        if case == "inventory" {
            *next.state.inventory.write().await = Inventory::new(vec![]);
        }
        let status = if matches!(case, "inventory" | "prefix" | "new prefix") {
            422
        } else {
            409
        };
        let answer = change(&next, &row, body(&row, &["transit-b"], None), status).await;
        if matches!(case, "removed" | "marker") {
            assert!(answer["error"].as_str().unwrap().contains("withdraw"));
            change(&next, &row, body(&row, &[], Some(1200)), 409).await;
        }
        assert_eq!(next.speaker.all_adds(), 0);
        assert_eq!(only(&w).await, row);
    }
    w.speaker.withdraw_fault.store(1, SeqCst);
    assert_eq!(withdraw(&w, &row).await, StatusCode::ACCEPTED);
    change(&w, &row, body(&row, &["transit-b"], None), 409).await;
}

async fn simulations_unleased_and_expired_rows_cannot_change(db: Db) {
    for case in ["dry-run", "unleased", "expired", "wrong origin"] {
        let db = db.fresh().await;
        let w = leased(&db, |s| match case {
            "dry-run" => s.mode = OperationMode::DryRun,
            "unleased" => s.blackhole.leased = false,
            _ => {}
        });
        let mut row = local(&w).await;
        if case == "wrong origin" {
            // Isolate origin from lease ownership: normal simulations have no owner.
            row.origin_mode = Some(OperationMode::DryRun);
            match &db {
                Db::Mock(_) => {
                    let seeded = Db::mock();
                    let next = leased(&seeded, |_| {});
                    next.state.repo.insert_mitigation(&row).await.unwrap();
                    change(&next, &row, body(&row, &["transit-a"], Some(600)), 409).await;
                    assert_eq!(only(&next).await, row);
                    assert_eq!(next.speaker.all_adds(), 0);
                    continue;
                }
                Db::Postgres(pool) => {
                    sqlx::query("UPDATE mitigations SET origin_mode=$1 WHERE mitigation_id=$2")
                        .bind(OperationMode::DryRun.as_str())
                        .bind(row.mitigation_id)
                        .execute(pool)
                        .await
                        .unwrap();
                }
            }
        }
        let next = leased(&db, |_| {});
        if case == "expired" {
            next.clock.set(row.expires_at);
        }
        change(&next, &row, body(&row, &["transit-a"], Some(600)), 409).await;
        assert_eq!(only(&w).await, row);
        assert_eq!(next.speaker.all_adds(), 0);
    }
}

/// The end passes while the audit row waits, after the eligibility checks.
async fn an_end_that_passes_while_saving_is_not_extended(db: Db) {
    let Db::Postgres(pool) = &db else {
        return; // The in-memory store saves without waiting.
    };
    let w = leased(&db, |_| {});
    let row = local(&w).await;
    let (adds, audited) = (w.speaker.all_adds(), audits(&w).await.len());
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE audit_log IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let future = change(&w, &row, body(&row, &["transit-a"], Some(600)), 409);
    while_waiting(pool, "%INSERT INTO audit_log%", future, async {
        w.clock.set(row.expires_at);
        tx.commit().await.unwrap();
    })
    .await;
    assert_eq!(only(&w).await, row);
    assert_eq!(w.speaker.all_adds(), adds);
    assert_eq!(audits(&w).await.len(), audited);
}

async fn one_warning_per_end_not_per_version(db: Db) {
    let w = leased(&db, |_| {});
    let row = local(&w).await;
    let mut window = AttackWindow::default();
    for (names, ttl, count) in [
        (&["transit-a"][..], Some(120), 1),
        (&["transit-b"][..], None, 0),
        (&[][..], Some(300), 1),
    ] {
        let current = only(&w).await;
        change(&w, &row, body(&current, names, ttl), 200).await;
        w.pass(&mut window).await;
        let mut alerts = std::mem::take(&mut *w.state.alerting.read().await.lock_notified());
        alerts.retain(|a| a.event_type == AlertEventType::AttackEnding);
        assert_eq!(alerts.len(), count, "{alerts:?}");
        assert!(!serde_json::to_string(&alerts).unwrap().contains("4142001"));
    }
}

super::crossings::stores!(
    first_provider_replaces_the_route_and_end,
    only_the_first_provider_can_shorten_an_end,
    later_confirmation_uses_the_victim_family,
    real_changes_clear_the_deferral_even_at_the_same_end,
    compare_and_save_serializes_admin_and_detector_changes,
    detectors_wait_for_the_first_provider,
    guardrails_cover_existing_and_new_providers,
    simulations_unleased_and_expired_rows_cannot_change,
    an_end_that_passes_while_saving_is_not_extended,
    one_warning_per_end_not_per_version
);
