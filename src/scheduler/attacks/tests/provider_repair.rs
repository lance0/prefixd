use super::provider_change::{body, change, leased, local};
use super::providers::{CREATE, HOST, at_host, reconciler, withdraw};
use super::renewal::{only, send};
use super::*;
use crate::bgp::{BlackholeSpeaker as _, PeerStatus, SessionState};
use crate::observability::metrics::METRICS_TEST_LOCK;

async fn saved_add_failure_is_unknown_until_repaired(db: Db) {
    let w = leased(&db, |_| {});
    let local = local(&w).await;
    w.speaker.inner.set_peers(vec![PeerStatus {
        address: "198.51.100.9".into(),
        state: SessionState::Established,
        ..Default::default()
    }]);
    change(&w, &local, body(&local, &["transit-a"], Some(600)), 200).await;
    let first = only(&w).await;
    let path = format!("{CREATE}/{}", first.mitigation_id);
    let detail = async || w.call("GET", &path, Value::Null).await.1;
    let pass = reconciler(&w);
    pass.reconcile().await.unwrap();
    assert_eq!(
        detail().await["upstreams"][0]["state"],
        "sent_to_edge_router"
    );
    let mut feed = w.state.ws_broadcast.subscribe();
    w.speaker.fail_adds.store(true, SeqCst);
    let answer = change(&w, &first, body(&first, &["transit-b"], None), 202).await;
    assert_eq!(answer["announcement_outcome"], "unconfirmed");
    let event = serde_json::to_value(feed.try_recv().unwrap()).unwrap();
    assert_eq!(event["type"], "mitigation_updated");
    assert!(
        event["mitigation"].get("announcement_outcome").is_none(),
        "{event}"
    );
    assert_eq!(answer["upstreams"][1]["name"], "transit-b");
    assert_eq!(answer["upstreams"][1]["state"], "unknown");
    assert_eq!(answer["upstreams"][0]["state"], "unknown");
    let saved = only(&w).await;
    let wanted = crate::domain::blackhole_rule(&saved)
        .unwrap()
        .route()
        .unwrap();
    assert_ne!(w.speaker.routes().await[0], wanted);
    w.speaker.fail_adds.store(false, SeqCst);
    // An unrecognized route at this key prevents a repair even under our lease.
    w.speaker
        .unrecognized
        .lock()
        .unwrap()
        .push(crate::bgp::UnrecognizedRoute {
            prefix: wanted.prefix(),
            reason: "unexpected attributes",
        });
    let calls = w.speaker.all_adds();
    let _ = pass.reconcile().await;
    assert_eq!(w.speaker.all_adds(), calls);
    w.speaker.unrecognized.lock().unwrap().clear();
    pass.reconcile().await.unwrap();
    assert_eq!(w.speaker.routes().await, [wanted]);
    assert_eq!(detail().await["upstreams"][1]["state"], "unknown");
    pass.reconcile().await.unwrap();
    assert_eq!(
        detail().await["upstreams"][1]["state"],
        "sent_to_edge_router"
    );
}

async fn old_add_can_land_after_change_or_withdrawal(db: Db) {
    let w = leased(&db, |_| {});
    let mut row = local(&w).await;
    for ended in [false, true] {
        // A timed-out request may still be in the daemon. Hold it before the RIB mutation.
        let old = w.speaker.routes().await.remove(0);
        w.speaker.block_adds.store(true, SeqCst);
        let late = w
            .speaker
            .announce_leased_blackhole(&old, 60, crate::fence::fixture::auth());
        tokio::pin!(late);
        tokio::select! { _=&mut late=>panic!("old add not held"), _=w.speaker.add_entered.notified()=>{} }
        let request = if ended {
            body(&row, &["transit-b"], None)
        } else {
            body(&row, &["transit-a"], Some(600))
        };
        change(&w, &row, request, 200).await;
        row = only(&w).await;
        let expected = w.speaker.routes().await;
        assert_ne!(expected[0], old);
        if ended {
            assert_eq!(withdraw(&w, &row).await, StatusCode::OK);
            assert!(w.speaker.routes().await.is_empty());
        }
        w.speaker.release_add.notify_one();
        late.await.unwrap();
        assert_eq!(w.speaker.routes().await[0], old);
        let lease = w.state.lease.as_ref().unwrap();
        crate::guardrails::check_lease_startup(
            &w.state.settings,
            w.speaker.as_ref(),
            w.state.repo.as_ref(),
            lease.owner(),
        )
        .await
        .unwrap();
        reconciler(&w).reconcile().await.unwrap();
        if ended {
            assert!(w.speaker.routes().await.is_empty());
        } else {
            assert_eq!(w.speaker.routes().await, expected);
        }
    }
}

super::crossings::stores!(
    saved_add_failure_is_unknown_until_repaired,
    old_add_can_land_after_change_or_withdrawal
);

async fn during_commit(action: &str) {
    use super::renewal_races::{AT_COMMIT, block};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let db = Db::Postgres(pool.clone());
    let w = leased(&db, |_| {});
    let row = local(&w).await;
    let calls = w.speaker.all_adds();
    let mut feed = w.state.ws_broadcast.subscribe();
    let barrier = block(&pool, AT_COMMIT).await;
    let request = change(&w, &row, body(&row, &["transit-a"], Some(60)), 202);
    let answer = while_waiting(&pool, "COMMIT%", request, async {
        match action {
            "safelist" => db.exempt(HOST, true).await,
            "expiry" => w.clock.set(row.expires_at),
            "fence" => {
                w.state.fence.set(false);
                w.state.fence.set(true);
            }
            _ => unreachable!(),
        }
        barrier.rollback().await.unwrap();
    })
    .await;
    assert_eq!(answer["announcement_outcome"], "unconfirmed");
    assert_eq!(w.speaker.all_adds(), calls);
    if action == "safelist" {
        assert_eq!(answer["status"], "withdrawn");
        let event = serde_json::to_value(feed.try_recv().unwrap()).unwrap();
        assert_eq!(event["type"], "mitigation_withdrawn", "{event}");
        assert_eq!(event["mitigation_id"], row.mitigation_id.to_string());
        assert!(w.speaker.routes().await.is_empty());
    }
    if action == "expiry" {
        assert!(
            answer["expires_at"]
                .as_str()
                .unwrap()
                .parse::<Timestamp>()
                .unwrap()
                <= w.clock.now()
        );
    }
    assert!(matches!(
        feed.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn safelisted_change_publishes_withdrawal() {
    during_commit("safelist").await;
}

#[tokio::test]
async fn expired_change_does_not_publish_a_live_update() {
    during_commit("expiry").await;
}

#[tokio::test]
async fn stale_turn_does_not_publish_a_change() {
    during_commit("fence").await;
}

#[tokio::test]
async fn change_logs_the_database_cause_without_returning_it() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let w = leased(&Db::Postgres(pool.clone()), |_| {});
    let row = local(&w).await;
    Db::sql(
        &pool,
        "ALTER TABLE mitigations ADD CONSTRAINT reject_change CHECK (upstreams IS NULL) NOT VALID",
    )
    .await;
    let logs = crate::test_support::CapturedLogs::default();
    let _guard = crate::test_support::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    );
    let answer = change(&w, &row, body(&row, &["transit-a"], Some(60)), 503).await;
    assert_eq!(answer["code"], "storage_unavailable");
    assert!(!answer.to_string().contains("reject_change"));
    assert_eq!(only(&w).await, row);
    let logs = logs.text();
    assert!(
        logs.contains("change_upstreams") && logs.contains("23514"),
        "{logs}"
    );
    assert!(!logs.contains("4142001"));
}

#[tokio::test]
async fn lost_database_commit_is_not_a_saved_change() {
    use super::renewal_races::{AT_COMMIT, block};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let w = leased(&Db::Postgres(pool.clone()), |_| {});
    let row = local(&w).await;
    let calls = w.speaker.all_adds();
    let barrier = block(&pool, AT_COMMIT).await;
    let request = change(&w, &row, body(&row, &["transit-a"], Some(60)), 503);
    let answer = while_waiting(&pool, "COMMIT%", request, async {
        let pid = lock_waiter(&pool, "COMMIT%").await;
        let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(killed);
        crate::db::turn_tests::wait_backend_gone(&pool, pid).await;
    })
    .await;
    barrier.rollback().await.unwrap();
    assert_eq!(answer["code"], "creation_unknown");
    assert!(answer.get("announcement_outcome").is_none());
    assert_eq!(only(&w).await, row);
    assert_eq!(w.speaker.all_adds(), calls);
    let lease = w.state.lease.as_ref().unwrap();
    assert!(lease.health().renew_until.unwrap() < row.expires_at);
    reconciler(&w).reconcile().await.unwrap();
    assert_eq!(lease.health().renew_until, Some(row.expires_at));
}

#[tokio::test]
async fn only_a_sent_shortening_lowers_the_owner_bound() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for failure in ["audit", "commit", "none"] {
        for sibling in [false, true] {
            let db = Db::mock();
            let Db::Mock(repo) = &db else { unreachable!() };
            let w = leased(&db, |_| {});
            let row = local(&w).await;
            let lease = w.state.lease.as_ref().unwrap();
            let generation = lease.intent_generation();
            let mut bound = w.clock.now() + SignedDuration::from_secs(60);
            if sibling {
                let mut report = at_host("other", "ban");
                report["victim_ip"] = json!("203.0.113.41");
                send(&w, report).await;
                let mut other = w
                    .rules()
                    .await
                    .into_iter()
                    .find(|r| r.victim_ip != HOST)
                    .unwrap();
                bound += SignedDuration::from_secs(60);
                other.expires_at = bound;
                repo.update_mitigation(&other).await.unwrap();
            }
            let calls = w.speaker.all_adds();
            repo.fail_extension_audit.store(failure == "audit", SeqCst);
            repo.fail_upstream_commit.store(failure == "commit", SeqCst);
            let result = change(
                &w,
                &row,
                body(&row, &["transit-a"], Some(60)),
                if failure == "none" { 200 } else { 503 },
            )
            .await;
            if failure != "none" {
                assert_eq!(
                    result["code"],
                    if failure == "commit" {
                        "creation_unknown"
                    } else {
                        "storage_unavailable"
                    }
                );
                assert_eq!(
                    repo.get_mitigation(row.mitigation_id)
                        .await
                        .unwrap()
                        .unwrap(),
                    row
                );
                assert_eq!(w.speaker.all_adds(), calls);
                assert!(
                    !repo
                        .list_audit(&everything().pagination)
                        .await
                        .unwrap()
                        .iter()
                        .any(|a| a.action == "change_upstreams")
                );
            }
            assert_eq!(
                lease.observe_intent_expiry_if(generation, Some(row.expires_at)),
                failure == "audit"
            );
            assert_eq!(
                lease.health().renew_until,
                Some(if failure == "audit" {
                    row.expires_at
                } else {
                    bound
                })
            );
            if failure == "commit" {
                reconciler(&w).reconcile().await.unwrap();
                assert_eq!(lease.health().renew_until, Some(row.expires_at));
            }
        }
    }
}
