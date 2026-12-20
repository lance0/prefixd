//! A request is one controller turn, from its first read to its answer. Once
//! that turn ended the request sends nothing more and publishes nothing, also
//! when the controller holds the fence again. What it committed stays committed
//! and is answered as such.

use super::*;
use crate::bgp::{BlackholeSpeaker, FlowSpecReader};
use crate::domain::MitigationStatus;
use crate::observability::metrics::METRICS_TEST_LOCK;
use serde_json::{Value, json};
use tower::ServiceExt;

const NETWORK: &str = "203.0.113.0/24";

fn lose(f: &Fixture, regained: bool) -> impl FnOnce() + Send + use<> {
    let fence = f.state.fence.clone();
    move || {
        fence.set(false);
        fence.set(regained);
    }
}

/// No rule hold, manual blackholes and detector prefixes enabled.
fn api() -> Fixture {
    fixture_with(0, 600, |settings| {
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.blackhole.enabled = true;
        settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        settings.guardrails.allow_detector_prefix = true;
        settings.guardrails.detector_prefix_sources = vec!["fastnetmon-hostgroup".into()];
        settings.guardrails.dst_prefix_minlen = 24;
    })
}

async fn post(f: &Fixture, path: &str, body: &Value) -> (StatusCode, Value) {
    let request = axum::http::Request::post(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = crate::api::create_test_router(f.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn rows(f: &Fixture) -> Vec<Mitigation> {
    f.repo.list_mitigations_by_ip(VICTIM, 100).await.unwrap()
}

async fn installed(f: &Fixture) -> usize {
    f.speaker.routes().await.len() + f.speaker.inner.announced_count().await
}

const CREATIONS: [&str; 3] = ["detector", "manual FlowSpec", "manual blackhole"];

async fn create(f: &Fixture, origin: &str) -> (StatusCode, Value) {
    match origin {
        "detector" => {
            let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
            let (status, Json(body)) = handle_ban(f.state.clone(), &grant, ban_input("b1"))
                .await
                .unwrap_or_else(|AppError(error)| panic!("{error}"));
            (status, serde_json::to_value(body).unwrap())
        }
        "manual FlowSpec" => {
            let body = json!({"reason": "attack on victim", "victim_ip": VICTIM,
                "action": "discard", "protocol": "udp", "dst_ports": [53], "ttl_seconds": 600});
            post(f, "/v1/mitigations", &body).await
        }
        _ => {
            let body = json!({"reason": "attack on victim", "victim_ip": VICTIM,
                "confirm_victim_ip": VICTIM, "action": "blackhole", "ttl_seconds": 600});
            post(f, "/v1/mitigations", &body).await
        }
    }
}

/// The intent is committed, then the turn ends: the answer keeps the committed
/// ID, says the announcement is unconfirmed, and nothing is sent or published.
/// The next turn installs it once. The control admits in a live turn.
#[tokio::test]
async fn a_committed_admission_is_not_announced_after_its_turn() {
    // Reconciling with blackholes enabled sets process-wide gauges.
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for origin in CREATIONS {
        for end in [None, Some(false), Some(true)] {
            let case = format!("{origin}, {end:?}");
            let f = api();
            let mut feed = f.state.ws_broadcast.subscribe();
            if let Some(regained) = end {
                let end = lose(&f, regained);
                *f.repo.after_admission.lock().unwrap() = Some(Box::new(end));
            }
            let (status, body) = create(&f, origin).await;
            let [row] = &rows(&f).await[..] else {
                panic!("{case}: one committed row")
            };
            assert!(row.is_active(), "{case}");
            assert_eq!(
                body["mitigation_id"],
                row.mitigation_id.to_string(),
                "{case}: {body}"
            );
            let sent = usize::from(end.is_none());
            assert_eq!(f.speaker.all_adds(), sent, "{case}");
            assert_eq!(installed(&f).await, sent, "{case}");
            let told = std::iter::from_fn(|| feed.try_recv().ok())
                .filter(|message| matches!(message, crate::ws::WsMessage::MitigationCreated { .. }))
                .count();
            assert_eq!(told, sent, "{case}");
            if end.is_none() {
                assert!(body.get("announcement_outcome").is_none_or(Value::is_null));
                continue;
            }
            assert_eq!(status, StatusCode::ACCEPTED, "{case}: {body}");
            assert_eq!(body["announcement_outcome"], "unconfirmed", "{case}");

            f.state.fence.set(true);
            reconciler(&f).reconcile().await.unwrap();
            assert_eq!(f.speaker.all_adds(), 1, "{case}");
            assert_eq!(installed(&f).await, 1, "{case}");
        }
    }
}

/// The speaker applied the add, then the turn ended before its reply.
#[tokio::test]
async fn an_add_confirmed_after_its_turn_is_answered_as_unconfirmed() {
    for origin in CREATIONS {
        let f = api();
        let mut feed = f.state.ws_broadcast.subscribe();
        *f.speaker.flicker_before_reply.lock().unwrap() = Some(f.state.fence.clone());
        let (status, body) = create(&f, origin).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{origin}: {body}");
        assert_eq!(body["announcement_outcome"], "unconfirmed", "{origin}");
        assert_eq!(f.speaker.all_adds(), 1, "{origin}");
        assert_eq!(installed(&f).await, 1, "{origin}");
        let mut told = std::iter::from_fn(|| feed.try_recv().ok());
        assert!(
            !told.any(|message| matches!(message, crate::ws::WsMessage::MitigationCreated { .. })),
            "{origin}"
        );
    }
}

/// The turn ends while the request waits for the lifecycle lock. It belongs to
/// the moment the request arrived, not to the one when it got the lock.
#[tokio::test]
async fn a_request_that_waited_out_its_turn_writes_nothing() {
    for origin in CREATIONS {
        let f = api();
        let guard = f.state.mitigation_lock.lock().await;
        let request = async {
            if origin == "detector" {
                let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
                return match handle_ban(f.state.clone(), &grant, ban_input("b1")).await {
                    Ok((status, _)) => status,
                    Err(AppError(error)) => error.status_code(),
                };
            }
            create(&f, origin).await.0
        };
        tokio::pin!(request);
        for _ in 0..100 {
            assert!(futures_util::poll!(&mut request).is_pending(), "{origin}");
            tokio::task::yield_now().await;
        }
        lose(&f, true)();
        drop(guard);
        assert_eq!(request.await, StatusCode::SERVICE_UNAVAILABLE, "{origin}");
        assert!(rows(&f).await.is_empty(), "{origin}");
        assert_eq!(f.speaker.all_adds(), 0, "{origin}");
    }
}

/// An unleased rule holds the key of a leased admission, so the speaker refuses
/// the add. In a live turn the new row is retired and the answer is 409. If the
/// turn ends before or while that is recorded, the row or its local retirement
/// is left for reconciliation, and no delete is sent in any case.
#[tokio::test]
async fn a_refused_add_is_not_retired_by_an_ended_turn() {
    for blackhole in [true, false] {
        for step in ["live", "before the request", "before its completion"] {
            let case = format!("blackhole {blackhole}, {step}");
            let mut f = fixture_with(0, 600, |settings| {
                settings.http.auth.mode = crate::config::AuthMode::None;
                settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
                    leased_flowspec: true,
                    ..Default::default()
                });
                settings.blackhole.enabled = true;
                settings.blackhole.leased = true;
                settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
            });
            let lease = Arc::new(LeaseKeeper::new(LEASE_OWNER.into(), 60));
            f.state = f.state.with_lease(lease).unwrap();
            let auth = crate::fence::fixture::auth();
            if blackhole {
                let route = crate::bgp::BlackholeRoute::new(
                    format!("{VICTIM}/32").parse().unwrap(),
                    "192.0.2.99".parse().unwrap(),
                    vec![],
                    vec![],
                )
                .unwrap();
                f.speaker
                    .inner
                    .announce_blackhole(&route, auth)
                    .await
                    .unwrap();
            } else {
                // The key the admission below uses, held by nobody's lease.
                let probe = fixture_with(0, 600, |settings| {
                    settings.http.auth.mode = crate::config::AuthMode::None;
                });
                create(&probe, "manual FlowSpec").await;
                let rule = probe.speaker.inner.list_active().await.unwrap();
                f.speaker.inner.announce(&rule[0], auth).await.unwrap();
            }
            match step {
                "before the request" => {
                    *f.repo.before_withdrawal_commit.lock().unwrap() =
                        Some(Box::new(lose(&f, true)));
                }
                "before its completion" => {
                    *f.repo.before_withdrawal_finish.lock().unwrap() =
                        Some(Box::new(lose(&f, true)));
                }
                _ => {}
            }
            let origin = if blackhole {
                "manual blackhole"
            } else {
                "manual FlowSpec"
            };
            let (status, body) = create(&f, origin).await;
            let row = rows(&f).await.pop().unwrap();
            let pending = f.repo.pending_withdrawals(None).await.unwrap().len();
            let (expected, live) = match step {
                "live" => (StatusCode::CONFLICT, false),
                _ => (StatusCode::ACCEPTED, true),
            };
            assert_eq!(status, expected, "{case}: {body}");
            assert_eq!(row.is_active(), live, "{case}");
            assert_eq!(
                pending,
                usize::from(step == "before its completion"),
                "{case}"
            );
            if live {
                assert_eq!(body["announcement_outcome"], "unconfirmed", "{case}");
                assert_eq!(body["mitigation_id"], row.mitigation_id.to_string());
            }
            assert_eq!(f.speaker.all_deletes(), 0, "{case}");
            assert_eq!(installed(&f).await, 1, "{case}: the other rule stays");
        }
    }
}

/// FastNetMon names a hostgroup unban only by attack ID, so the ban is looked up
/// first. While that read is slow another controller withdraws the ban's rule
/// and a new attack's rule takes its place: the old unban must not withdraw it.
#[tokio::test]
async fn a_hostgroup_unban_selects_nothing_after_its_turn() {
    for lost in [false, true] {
        let f = api();
        let mut ban = ban_input("attack-1");
        ban.source = "fastnetmon-hostgroup".into();
        ban.victim_ip = VICTIM.into();
        let grant = crate::api::auth::SourceGrant::for_test("fastnetmon-hostgroup");
        let answer = handle_ban(f.state.clone(), &grant, ban).await;
        assert!(answer.is_ok());
        let [row] = &rows(&f).await[..] else {
            panic!("one ban")
        };
        if lost {
            *f.repo.on_ban_lookup.lock().unwrap() = Some(Box::new(lose(&f, true)));
        }
        let mut unban: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/fastnetmon/total-hostgroup-unban.json"
        ))
        .unwrap();
        unban["attack_details"]["attack_uuid"] = "attack-1".into();
        let (status, body) = post(&f, "/v1/signals/fastnetmon", &unban).await;
        assert!(f.repo.on_ban_lookup.lock().unwrap().is_none());
        let row = stored(&f, row.mitigation_id).await;
        assert_eq!(row.is_active(), lost, "{status}: {body}");
        assert_eq!(f.speaker.all_deletes(), usize::from(!lost));
        assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
        if lost {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        }
    }
}

/// The delete applied, but its reply came after the turn. The unban stores no
/// outcome, so its resend completes the recorded request and answers.
#[tokio::test]
async fn an_unban_interrupted_at_its_delete_is_completed_by_a_resend() {
    let f = api();
    ban(&f, "b1").await;
    let row = only_row(&f).await;
    *f.speaker.flicker_before_reply.lock().unwrap() = Some(f.state.fence.clone());
    let mut feed = f.state.ws_broadcast.subscribe();
    assert!(matches!(
        spawn_unban(&f, "u1").await.unwrap(),
        Err(AppError(PrefixdError::Standby))
    ));
    assert!(stored(&f, row.mitigation_id).await.is_active());
    let [request] = &f.repo.pending_withdrawals(None).await.unwrap()[..] else {
        panic!("one pending request")
    };
    let told = || {
        let mut told = std::iter::from_fn(|| feed.try_recv().ok());
        told.any(|message| matches!(message, crate::ws::WsMessage::MitigationWithdrawn { .. }))
    };
    let mut told = told;
    assert!(!told());
    let events = async || {
        f.repo
            .list_events(&ListParams {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
    };
    let outcome = events()
        .await
        .into_iter()
        .find(|event| event.action == "unban")
        .unwrap()
        .outcome;
    assert_eq!(outcome, Default::default(), "not stamped as failed");

    assert_eq!(unban(&f, "u1").await.status, "withdrawn");
    assert!(told());
    assert_eq!(
        stored(&f, row.mitigation_id).await.status,
        MitigationStatus::Withdrawn
    );
    let completed: Vec<_> = audit(&f)
        .await
        .into_iter()
        .filter(|entry| entry.action == "withdraw")
        .collect();
    assert_eq!(completed.len(), 1);
    assert_eq!(
        completed[0].details["operation_id"],
        request.operation_id.to_string()
    );
}

/// A single withdrawal by an operator: before its delete and after it applied.
#[tokio::test]
async fn an_operator_withdrawal_ends_with_its_turn() {
    for after_delete in [false, true] {
        let f = api();
        ban(&f, "b1").await;
        let row = only_row(&f).await;
        if after_delete {
            *f.speaker.flicker_before_reply.lock().unwrap() = Some(f.state.fence.clone());
        } else {
            // The request is stored; the last owner read precedes the delete.
            let (repo, end) = (f.repo.clone(), lose(&f, true));
            *f.repo.on_owner_read.lock().unwrap() = Some(Box::new(move || {
                *repo.on_owner_read.lock().unwrap() = Some(Box::new(end));
            }));
        }
        let path = format!("/v1/mitigations/{}/withdraw", row.mitigation_id);
        let body = json!({"operator_id": "alice", "reason": "over"});
        let (status, _) = post(&f, &path, &body).await;
        assert!(!status.is_success(), "{status}");
        assert_eq!(f.speaker.all_deletes(), usize::from(after_delete));
        assert!(stored(&f, row.mitigation_id).await.is_active());
        assert_eq!(f.repo.pending_withdrawals(None).await.unwrap().len(), 1);
        assert!(audit(&f).await.iter().all(|e| e.action != "withdraw"));

        let (status, _) = post(&f, &path, &body).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!stored(&f, row.mitigation_id).await.is_active());
        assert_eq!(installed(&f).await, 0);
    }
}

/// The withdrawal committed, then the turn ended. It is answered as done, and
/// the controller that took over tells operators.
#[tokio::test]
async fn a_committed_withdrawal_is_answered_but_not_published_after_its_turn() {
    for lost in [false, true] {
        let f = api();
        ban(&f, "b1").await;
        let row = only_row(&f).await;
        let mut feed = f.state.ws_broadcast.subscribe();
        if lost {
            *f.repo.after_withdrawal_finish.lock().unwrap() = Some(Box::new(lose(&f, true)));
        }
        let path = format!("/v1/mitigations/{}/withdraw", row.mitigation_id);
        let body = json!({"operator_id": "alice", "reason": "over"});
        let (status, answer) = post(&f, &path, &body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["status"], "withdrawn");
        assert!(!stored(&f, row.mitigation_id).await.is_active());
        assert_eq!(
            std::iter::from_fn(|| feed.try_recv().ok()).count(),
            usize::from(!lost)
        );
    }
}

/// Three rows at one victim, installed.
async fn three(f: &Fixture) -> Vec<Mitigation> {
    ban(f, "b1").await;
    let first = only_row(f).await;
    let mut all = vec![first.clone()];
    for port in [5353, 5354] {
        let mut row = first.clone();
        row.mitigation_id = Uuid::new_v4();
        row.triggering_event_id = Uuid::new_v4();
        row.match_criteria.dst_ports = vec![port];
        row.scope_hash = row.match_criteria.compute_scope_hash();
        f.repo.insert_mitigation(&row).await.unwrap();
        let rule = crate::domain::mitigation_rule(&row).unwrap();
        let auth = crate::fence::fixture::auth();
        f.speaker.inner.announce(&rule, auth).await.unwrap();
        all.push(row);
    }
    all
}

/// A bulk withdrawal is one turn. The first item completes, the second loses
/// it, and the third is not started although the controller is active again.
/// The answer is still 200 with one ordered result per ID.
#[tokio::test]
async fn a_bulk_withdrawal_stops_at_the_end_of_its_turn() {
    for at in ["the delete", "its completion", "never"] {
        let f = api();
        let all = three(&f).await;
        let mut feed = f.state.ws_broadcast.subscribe();
        // Armed by the first item's completion, so the second one meets it.
        let (repo, speaker, fence) = (f.repo.clone(), f.speaker.clone(), f.state.fence.clone());
        let end = lose(&f, true);
        *f.repo.before_withdrawal_finish.lock().unwrap() = Some(Box::new(move || match at {
            "the delete" => *speaker.flicker_before_reply.lock().unwrap() = Some(fence),
            "its completion" => {
                *repo.before_withdrawal_finish.lock().unwrap() = Some(Box::new(end));
            }
            _ => {}
        }));
        let ids: Vec<_> = all.iter().map(|row| row.mitigation_id).collect();
        let (status, body) = post(
            &f,
            "/v1/mitigations/withdraw",
            &json!({"mitigation_ids": ids, "operator_id": "alice", "reason": "over"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{at}: {body}");
        let done = if at == "never" { 3 } else { 1 };
        assert_eq!(body["withdrawn"], done, "{at}: {body}");
        assert_eq!(body["failed"], 3 - done, "{at}: {body}");
        for (index, id) in ids.iter().enumerate() {
            let result = &body["results"][index];
            assert_eq!(result["mitigation_id"], id.to_string(), "{at}");
            if index < done {
                assert_eq!(result["status"], "withdrawn", "{at}");
            } else {
                assert_eq!(result["status"], "error", "{at}");
                assert_eq!(result["error"], "withdrawal failed", "{at}");
            }
            assert_eq!(stored(&f, *id).await.is_active(), index >= done, "{at}");
        }
        assert_eq!(f.speaker.all_deletes(), if at == "never" { 3 } else { 2 });
        let pending = f.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), usize::from(at != "never"), "{at}");
        let told = std::iter::from_fn(|| feed.try_recv().ok()).count();
        assert_eq!(told, done, "{at}");
    }
}

/// Safelisting withdraws what it covers, as one turn. The entry is stored, so
/// the answer stays 201 and names what was completed before the turn ended.
#[tokio::test]
async fn a_safelist_addition_stops_withdrawing_at_the_end_of_its_turn() {
    // Reconciling with blackholes enabled sets process-wide gauges.
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for lost in [false, true] {
        let f = api();
        let mut covered = Vec::new();
        for host in 1..=3 {
            let mut row = {
                let other = api();
                create(&other, "manual blackhole").await;
                rows(&other).await.pop().unwrap()
            };
            let prefix = format!("203.0.113.{host}/32");
            row.mitigation_id = Uuid::new_v4();
            row.victim_ip = format!("203.0.113.{host}");
            row.match_criteria.dst_prefix = prefix.clone();
            row.action_params.blackhole.as_mut().unwrap().prefix = prefix.parse().unwrap();
            row.scope_hash = row.match_criteria.scope_hash_for(row.action_type);
            f.repo.insert_mitigation(&row).await.unwrap();
            let route = crate::domain::blackhole_rule(&row)
                .unwrap()
                .route()
                .unwrap();
            let auth = crate::fence::fixture::auth();
            f.speaker
                .inner
                .announce_blackhole(&route, auth)
                .await
                .unwrap();
            covered.push(row);
        }
        if lost {
            let (speaker, fence) = (f.speaker.clone(), f.state.fence.clone());
            *f.repo.before_withdrawal_finish.lock().unwrap() = Some(Box::new(move || {
                *speaker.flicker_before_reply.lock().unwrap() = Some(fence);
            }));
        }
        let body = json!({"prefix": NETWORK, "reason": "resolver"});
        let (status, body) = post(&f, "/v1/safelist", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let mut active = 0;
        for row in &covered {
            active += usize::from(stored(&f, row.mitigation_id).await.is_active());
        }
        let completed = body["withdrawn_mitigation_ids"].as_array().unwrap().len();
        assert_eq!(completed, if lost { 1 } else { 3 }, "{body}");
        assert_eq!(active, 3 - completed, "{body}");
        assert_eq!(body["withdrawal_error"].is_string(), lost, "{body}");
        // The third row gets neither a delete nor a recorded request: the
        // controller that holds the next turn decides about it.
        assert_eq!(f.speaker.all_deletes(), if lost { 2 } else { 3 });
        let pending = f.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), usize::from(lost));
        reconciler(&f).reconcile().await.unwrap();
        assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
        for row in &covered {
            assert!(!stored(&f, row.mitigation_id).await.is_active());
        }
    }
}
