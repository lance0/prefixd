//! A request is one controller turn, from its first read to its answer. Once
//! that turn ended the request sends nothing more and publishes nothing, also
//! when the controller holds the fence again. What it committed stays committed
//! and is answered as such.

use super::*;
#[cfg(all(test, feature = "test-utils"))]
mod postgres;
use crate::bgp::{BlackholeSpeaker, FlowSpecReader};
use crate::domain::MitigationStatus;
use crate::observability::metrics::METRICS_TEST_LOCK;
use futures_util::FutureExt as _;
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

/// Runs `end`, then completes every stored withdrawal as another controller
/// would, once this one has stored its request and reads it back.
fn finish_elsewhere(f: &Fixture, end: impl FnOnce() + Send + 'static) {
    let repo = f.repo.clone();
    *f.repo.on_pending_read.lock().unwrap() = Some(Box::new(move || {
        end();
        let stored = repo.pending_withdrawals(None);
        for request in stored.now_or_never().unwrap().unwrap() {
            let done = repo.finish_withdrawal(&request, &[], None);
            done.now_or_never().unwrap().unwrap().unwrap();
        }
    }));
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

/// `discard` and `blackhole` are one rule, `two` is two, and `refused` starts
/// with a rule that the guardrails of `key_held_by_another` refuse.
fn playbook(kind: &str) -> Playbooks {
    let first = match kind {
        "refused" => "{src_ports: [123], packet_length: {min: 1000, max: 1500}}",
        _ => "{src_ports: [123]}",
    };
    let (vector, step) = match kind {
        "two" | "refused" => (
            "udp_amplification",
            format!(
                "ttl_seconds: 600, rules: [{{match: {first}, action: discard}}, {{match: {{src_ports: [11211]}}, action: discard}}]"
            ),
        ),
        action => ("udp_flood", format!("action: {action}, ttl_seconds: 600")),
    };
    crate::config::parse_yaml(&format!(
        "playbooks: [{{name: drop, match: {{vector: {vector}}}, steps: [{{{step}}}]}}]"
    ))
    .unwrap()
}

async fn detect(f: &Fixture, kind: &str, id: &str) -> Result<EventResponse, PrefixdError> {
    let mut input = ban_input(id);
    if matches!(kind, "two" | "refused") {
        input.vector = crate::domain::AttackVector::UdpAmplification;
    }
    let grant = crate::api::auth::SourceGrant::for_test(SOURCE);
    match handle_ban(f.state.clone(), &grant, input).await {
        Ok((_, Json(body))) => Ok(body),
        Err(AppError(error)) => Err(error),
    }
}

/// A leased controller whose speaker already holds one unleased rule, at the key
/// that the admission of `kind` uses: of `two` its first, of `refused` its last.
async fn key_held_by_another(kind: &str) -> Fixture {
    let adjust = |settings: &mut Settings| {
        settings.http.auth.mode = crate::config::AuthMode::None;
        settings.blackhole.enabled = true;
        settings.blackhole.detector_sources = vec![SOURCE.into()];
        settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        settings.guardrails.allow_packet_length_match = false;
    };
    let mut f = fixture_with(0, 600, |settings| {
        adjust(settings);
        settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
            leased_flowspec: true,
            ..Default::default()
        });
        settings.blackhole.leased = true;
    });
    let lease = Arc::new(LeaseKeeper::new(LEASE_OWNER.into(), 60));
    f.state = f.state.with_lease(lease).unwrap();
    f.state.playbooks.write().await.value = playbook(kind);
    let auth = crate::fence::fixture::auth();
    if kind == "blackhole" {
        let route = crate::bgp::BlackholeRoute::new(
            format!("{VICTIM}/32").parse().unwrap(),
            "192.0.2.99".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap();
        let speaker = &f.speaker.inner;
        speaker.announce_blackhole(&route, auth).await.unwrap();
    } else {
        // The same event, admitted by a controller without a lease.
        let probe = fixture_with(0, 600, adjust);
        probe.state.playbooks.write().await.value = playbook(kind);
        let answer = detect(&probe, kind, "probe").await.unwrap();
        let mut created = answer
            .rules
            .iter()
            .filter(|rule| rule.mitigation_id.is_some());
        let created = created.next().unwrap();
        let rules = probe.speaker.inner.list_active().await.unwrap();
        let rule = rules
            .iter()
            .find(|rule| rule.nlri.src_ports == created.scope.src_ports)
            .unwrap();
        f.speaker.inner.announce(rule, auth).await.unwrap();
    }
    f
}

/// An unleased rule holds the key of a leased admission, so the speaker refuses
/// the add. In a live turn the new row is retired and the answer is 409. If the
/// turn ends before or while that is recorded, the row or its local retirement
/// is left for reconciliation, and no delete is sent in any case. In a takeover
/// the other controller finishes that retirement while this one reads.
#[tokio::test]
async fn a_refused_add_is_not_retired_by_an_ended_turn() {
    for kind in ["blackhole", "discard"] {
        for origin in ["manual", "detector"] {
            for step in [
                "live",
                "before the request",
                "before its completion",
                "takeover",
            ] {
                let case = format!("{origin} {kind}, {step}");
                let f = key_held_by_another(kind).await;
                let end = lose(&f, true);
                match step {
                    "before the request" => {
                        *f.repo.before_withdrawal_commit.lock().unwrap() = Some(Box::new(end));
                    }
                    "before its completion" => {
                        *f.repo.before_withdrawal_finish.lock().unwrap() = Some(Box::new(end));
                    }
                    "takeover" => {
                        finish_elsewhere(&f, end);
                    }
                    _ => {}
                }
                let (status, body) = match (origin, kind) {
                    ("detector", _) => match detect(&f, kind, "b1").await {
                        Ok(body) => (StatusCode::ACCEPTED, serde_json::to_value(body).unwrap()),
                        Err(error) => (error.status_code(), Value::Null),
                    },
                    (_, "blackhole") => create(&f, "manual blackhole").await,
                    _ => create(&f, "manual FlowSpec").await,
                };
                assert!(f.repo.on_pending_read.lock().unwrap().is_none(), "{case}");
                let row = rows(&f).await.pop().unwrap();
                let pending = f.repo.pending_withdrawals(None).await.unwrap().len();
                let expected = if step == "live" {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::ACCEPTED
                };
                assert_eq!(status, expected, "{case}: {body}");
                let active = matches!(step, "before the request" | "before its completion");
                assert_eq!(row.is_active(), active, "{case}");
                let left = usize::from(step == "before its completion");
                assert_eq!(pending, left, "{case}");
                if step != "live" {
                    assert_eq!(body["announcement_outcome"], "unconfirmed", "{case}");
                    assert_eq!(body["mitigation_id"], row.mitigation_id.to_string());
                }
                assert_eq!(f.speaker.all_deletes(), 0, "{case}");
                assert_eq!(installed(&f).await, 1, "{case}: the other rule stays");
            }
        }
    }
}

/// The local retirement committed, then the turn ended. The answer stays the
/// conflict, also when a later rule was not tried: 503 would say that nothing
/// was committed. The outcome is left unrecorded, so a resend is a duplicate
/// that names the retired row.
#[tokio::test]
async fn a_committed_retirement_stays_a_conflict_after_its_turn() {
    for kind in ["discard", "blackhole", "two", "refused"] {
        for end in [None, Some(false), Some(true)] {
            let case = format!("{kind}, {end:?}");
            let f = key_held_by_another(kind).await;
            if let Some(regained) = end {
                *f.repo.after_withdrawal_finish.lock().unwrap() =
                    Some(Box::new(lose(&f, regained)));
            }
            let answer = detect(&f, kind, "b1").await;
            assert!(f.repo.after_withdrawal_finish.lock().unwrap().is_none());
            let mut retired = rows(&f).await;
            retired.retain(|row| row.status == MitigationStatus::Withdrawn);
            let [retired] = &retired[..] else {
                panic!("{case}: one retired row")
            };
            let mut entries = audit(&f).await;
            entries.retain(|entry| entry.action == "withdraw");
            assert_eq!(entries.len(), 1, "{case}");
            assert_eq!(f.speaker.all_deletes(), 0, "{case}");
            let second = kind == "two" && end.is_none();
            assert_eq!(installed(&f).await, 1 + usize::from(second), "{case}");
            assert_eq!(rows(&f).await.len(), 1 + usize::from(second), "{case}");
            if second {
                let admitted = answer.unwrap().mitigation_ids;
                assert_eq!(admitted.len(), 1, "{case}");
                assert_ne!(admitted[0], retired.mitigation_id, "{case}");
                continue;
            }
            let error = answer.unwrap_err();
            if kind == "refused" {
                // The first rule's own refusal, decided in the live turn.
                let status = error.status_code();
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{case}: {error}");
            } else {
                assert_eq!(error.status_code(), StatusCode::CONFLICT, "{case}: {error}");
                assert!(error.to_string().contains("nothing was added"), "{error}");
            }

            f.state.fence.set(true);
            let Err(PrefixdError::DuplicateEvent { outcome, .. }) = detect(&f, kind, "b1").await
            else {
                panic!("{case}: the event ID is used")
            };
            assert_eq!(
                outcome.outcome_mitigation_ids,
                [retired.mitigation_id],
                "{case}"
            );
            let recorded = outcome.outcome != crate::domain::EventOutcome::NotRecorded;
            assert_eq!(recorded, end.is_none(), "{case}");
        }
    }
}

/// The turn ends during the read that a refusal comes from. The refusal is then
/// neither answered nor counted: the active controller decides.
#[tokio::test]
async fn a_refusal_read_in_an_ended_turn_is_not_given() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let counted = || {
        crate::observability::metrics::GUARDRAIL_REJECTIONS
            .with_label_values(&["BlackholeSafelisted"])
            .get()
    };
    for origin in ["manual FlowSpec", "manual blackhole", "detector"] {
        for lost in [false, true] {
            let case = format!("{origin}, lost {lost}");
            let f = key_held_by_another("blackhole").await;
            f.repo.insert_safelist(VICTIM, "op", None).await.unwrap();
            let end = lose(&f, true);
            let end = move || {
                if lost {
                    end();
                }
            };
            *f.repo.on_safelist_read.lock().unwrap() = Some(if origin == "detector" {
                // The event reads it first, then the admission does.
                let repo = f.repo.clone();
                Box::new(move || {
                    *repo.on_safelist_read.lock().unwrap() = Some(Box::new(end));
                })
            } else {
                Box::new(end)
            });
            let before = counted();
            let status = if origin == "detector" {
                let answer = detect(&f, "blackhole", "b1").await;
                answer.unwrap_err().status_code()
            } else {
                create(&f, origin).await.0
            };
            assert!(f.repo.on_safelist_read.lock().unwrap().is_none(), "{case}");
            let expected = if lost {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            assert_eq!(status, expected, "{case}");
            let blackhole = !lost && origin != "manual FlowSpec";
            assert_eq!(counted() - before, f64::from(blackhole), "{case}");
            assert!(rows(&f).await.is_empty(), "{case}");
        }
    }
}

/// Another admission takes the last quota slot, so the repository refuses this
/// one. Only a live turn passes that refusal on.
#[tokio::test]
async fn a_refused_admission_is_not_answered_by_an_ended_turn() {
    // It counts quota refusals.
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for origin in ["manual FlowSpec", "detector"] {
        for lost in [false, true] {
            let case = format!("{origin}, lost {lost}");
            let f = fixture_with(0, 600, |settings| {
                settings.http.auth.mode = crate::config::AuthMode::None;
                settings.quotas.max_active_per_pop = 1;
            });
            let probe = fixture(0, 600);
            ban(&probe, "other").await;
            let mut other = only_row(&probe).await;
            other.victim_ip = "203.0.113.11".into();
            other.match_criteria.dst_prefix = "203.0.113.11/32".into();
            other.scope_hash = other.match_criteria.compute_scope_hash();
            let (repo, end) = (f.repo.clone(), lose(&f, true));
            *f.repo.before_admission.lock().unwrap() = Some(Box::new(move || {
                let inserted = repo.insert_mitigation(&other);
                inserted.now_or_never().unwrap().unwrap();
                if lost {
                    end();
                }
            }));
            let status = if origin == "detector" {
                let answer = detect(&f, "discard", "b1").await;
                answer.unwrap_err().status_code()
            } else {
                create(&f, origin).await.0
            };
            assert!(f.repo.before_admission.lock().unwrap().is_none(), "{case}");
            let expected = if lost {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            assert_eq!(status, expected, "{case}");
            assert!(rows(&f).await.is_empty(), "{case}");
            assert_eq!(f.speaker.all_adds(), 0, "{case}");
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
        Err(AppError(PrefixdError::FenceLost))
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
    let _metrics = METRICS_TEST_LOCK.lock().await;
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
        let (status, answer) = post(&f, &path, &body).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(answer["withdrawal"], "pending");
        assert_eq!(f.speaker.all_deletes(), usize::from(after_delete));
        assert!(stored(&f, row.mitigation_id).await.is_active());
        assert_eq!(f.repo.pending_withdrawals(None).await.unwrap().len(), 1);
        assert!(audit(&f).await.iter().all(|e| e.action != "withdraw"));

        let (status, replay) = post(&f, &path, &body).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(replay, answer);
        assert_eq!(f.speaker.all_deletes(), usize::from(after_delete));
        reconciler(&f).reconcile().await.unwrap();
        assert!(!stored(&f, row.mitigation_id).await.is_active());
        assert_eq!(installed(&f).await, 0);
    }
}

/// An unobserved completion elsewhere cannot undo a confirmed save.
#[tokio::test]
async fn an_operator_withdrawal_finished_elsewhere_is_not_a_conflict_after_its_turn() {
    for lost in [false, true] {
        let f = api();
        ban(&f, "b1").await;
        let row = only_row(&f).await;
        let end = lose(&f, true);
        finish_elsewhere(&f, move || {
            if lost {
                end();
            }
        });
        let path = format!("/v1/mitigations/{}/withdraw", row.mitigation_id);
        let body = json!({"operator_id": "alice", "reason": "over"});
        let (status, answer) = post(&f, &path, &body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(answer["withdrawal"], "pending");
        assert_eq!(f.speaker.all_deletes(), 0);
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
        assert_eq!(body["pending"], usize::from(at != "never"), "{at}: {body}");
        assert_eq!(body["failed"], usize::from(at != "never"), "{at}: {body}");
        assert_eq!(body["unknown"], 0);
        for (index, id) in ids.iter().enumerate() {
            let result = &body["results"][index];
            assert_eq!(result["mitigation_id"], id.to_string(), "{at}");
            if index < done {
                assert_eq!(result["status"], "withdrawn", "{at}");
            } else if index == 1 {
                assert_eq!(result["status"], "pending", "{at}");
            } else {
                assert_eq!(result["status"], "not_saved", "{at}");
                assert_eq!(result["code"], "fence_lost", "{at}");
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

/// Exempt the customer's whole network: refused once, then confirmed as reviewed.
async fn exempt_network(f: &Fixture) -> Value {
    let mut request = json!({"prefix": NETWORK, "reason": "resolver"});
    let (status, body) = post(f, "/v1/safelist", &request).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    request["confirm_protection_loss"] = body["details"]["digest"].clone();
    let (status, body) = post(f, "/v1/safelist", &request).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

/// Safelisting records what it covers before deleting, then finishes each
/// saved request in its own turn. The entry is stored, so the answer stays 201
/// and names what was completed before the turn ended.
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
        let body = exempt_network(&f).await;
        let mut active = 0;
        for row in &covered {
            active += usize::from(stored(&f, row.mitigation_id).await.is_active());
        }
        let completed = body["withdrawn_mitigation_ids"].as_array().unwrap().len();
        assert_eq!(completed, if lost { 1 } else { 3 }, "{body}");
        assert_eq!(active, 3 - completed, "{body}");
        assert_eq!(body["withdrawal_error"].is_string(), lost, "{body}");
        // Every covered intent was recorded before the first delete. The second
        // request's delete used up the turn, so the third gets no delete and
        // both remaining requests stay pending for reconciliation.
        assert_eq!(f.speaker.all_deletes(), if lost { 2 } else { 3 });
        let pending = f.repo.pending_withdrawals(None).await.unwrap();
        assert_eq!(pending.len(), if lost { 2 } else { 0 });
        reconciler(&f).reconcile().await.unwrap();
        assert!(f.repo.pending_withdrawals(None).await.unwrap().is_empty());
        for row in &covered {
            assert!(!stored(&f, row.mitigation_id).await.is_active());
        }
    }
}

/// A withdrawal that the safelist caused is counted by the controller that still
/// holds its turn, though the completion itself stands either way.
#[tokio::test]
async fn a_safelist_withdrawal_is_not_counted_after_its_turn() {
    for lost in [false, true] {
        // Its own POP label, so that no other test counts here.
        let f = fixture_with(0, 600, |settings| {
            settings.http.auth.mode = crate::config::AuthMode::None;
            settings.pop = format!("safelist-turn-{lost}");
            settings.blackhole.enabled = true;
            settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        });
        create(&f, "manual blackhole").await;
        let row = rows(&f).await.pop().unwrap();
        if lost {
            *f.repo.after_withdrawal_finish.lock().unwrap() = Some(Box::new(lose(&f, true)));
        }
        let body = exempt_network(&f).await;
        assert_eq!(
            body["withdrawn_mitigation_ids"],
            json!([row.mitigation_id.to_string()])
        );
        let counted = crate::observability::metrics::MITIGATIONS_WITHDRAWN
            .with_label_values(&["blackhole", &f.state.settings.pop, "safelisted"])
            .get();
        assert_eq!(counted, if lost { 0.0 } else { 1.0 });
    }
}

/// Refusals of a detector ban, at each place that counts one. The event itself
/// answers 503 anyway; here the counters must not move either.
#[tokio::test]
async fn a_detector_refusal_is_not_counted_by_an_ended_turn() {
    use crate::observability::metrics::{EVENTS_REJECTED, GUARDRAIL_REJECTIONS};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (place, reason) in [
        ("quota", "QuotaExceeded"),
        ("prefix", "DetectorPrefixSourceNotAllowed"),
        ("source", "BlackholeSourceNotAllowed"),
    ] {
        for lost in [false, true] {
            let case = format!("{place}, lost {lost}");
            // Its own source label, so that no other test counts here.
            let source = format!("refused-{place}-{lost}");
            let f = fixture_with(0, 600, |settings| {
                settings.blackhole.enabled = true;
                settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
                settings.guardrails.allow_detector_prefix = true;
                if place == "quota" {
                    settings.quotas.max_active_per_pop = 0;
                }
            });
            let mut input = ban_input("b1");
            input.source = source.clone();
            let hook = match place {
                "quota" => &f.repo.on_quota_read,
                "prefix" => {
                    input.victim_ip = NETWORK.into();
                    &f.repo.on_ban_lookup
                }
                _ => {
                    f.state.playbooks.write().await.value = playbook("blackhole");
                    &f.repo.on_ban_lookup
                }
            };
            let end = lose(&f, true);
            *hook.lock().unwrap() = Some(Box::new(move || {
                if lost {
                    end();
                }
            }));
            let rejections = GUARDRAIL_REJECTIONS.with_label_values(&[reason]);
            let before = rejections.get();
            let grant = crate::api::auth::SourceGrant::for_test(&source);
            let answer = handle_ban(f.state.clone(), &grant, input).await;
            let Err(AppError(error)) = answer else {
                panic!("{case}: refused")
            };
            assert!(hook.lock().unwrap().is_none(), "{case}");
            assert_eq!(
                matches!(error, PrefixdError::FenceLost),
                lost,
                "{case}: {error}"
            );
            let counted = if lost { 0.0 } else { 1.0 };
            assert_eq!(rejections.get() - before, counted, "{case}");
            let events = EVENTS_REJECTED.with_label_values(&[source.as_str(), "guardrail"]);
            assert_eq!(events.get(), counted, "{case}");
            assert!(rows(&f).await.is_empty(), "{case}");
        }
    }
}

/// The turn ends while a prefix ban waits for the inventory, where no single
/// customer owns the prefix. That refusal is an invalid request, not one of the
/// stored refusal outcomes, and still belongs to the turn.
#[tokio::test]
async fn a_prefix_ownership_refusal_is_not_counted_by_an_ended_turn() {
    use crate::observability::metrics::{EVENTS_REJECTED, GUARDRAIL_REJECTIONS};
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for lost in [false, true] {
        // Its own source label, so that no other test counts here.
        let source = format!("refused-ownership-{lost}");
        let f = fixture_with(0, 600, |settings| {
            settings.guardrails.allow_detector_prefix = true;
            settings.guardrails.detector_prefix_sources = vec![source.clone()];
        });
        let mut input = ban_input("b1");
        input.source = source.clone();
        input.victim_ip = "198.18.0.0/24".into();
        let looked_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reached = looked_up.clone();
        *f.repo.on_ban_lookup.lock().unwrap() = Some(Box::new(move || reached.store(true, SeqCst)));
        let rejections = GUARDRAIL_REJECTIONS.with_label_values(&["PrefixOwnership"]);
        let events = EVENTS_REJECTED.with_label_values(&[source.as_str(), "guardrail"]);
        let before = rejections.get();

        let grant = crate::api::auth::SourceGrant::for_test(&source);
        let turn = f.state.fence.begin_turn().unwrap();
        let mut trace = BanTrace::default();
        let inventory = f.state.inventory.write().await;
        let mut request = Box::pin(admit_ban(
            f.state.clone(),
            f.state.repo.as_ref(),
            &grant,
            AttackEvent::from_input(input),
            &super::super::BanMapping::Direct,
            &mut trace,
            &turn,
        ));
        // Past the event lookup, only the inventory is left to wait for.
        while !looked_up.load(SeqCst) {
            assert!(futures_util::poll!(&mut request).is_pending(), "{lost}");
        }
        if lost {
            lose(&f, true)();
        }
        drop(inventory);
        let Err(AppError(error)) = request.await else {
            panic!("lost {lost}: refused")
        };
        let seen = (
            error.status_code(),
            rejections.get() - before,
            events.get(),
            trace.refusal.as_deref(),
        );
        let expected = if lost {
            (StatusCode::SERVICE_UNAVAILABLE, 0.0, 0.0, None)
        } else {
            (StatusCode::BAD_REQUEST, 1.0, 1.0, Some("PrefixOwnership"))
        };
        assert_eq!(seen, expected, "lost {lost}: {error}");
        assert!(rows(&f).await.is_empty(), "lost {lost}");
    }
}

/// The last capability check before a VPN rule is saved, and the target check of
/// a blackhole that waited for the lifecycle lock.
#[tokio::test]
async fn a_late_check_is_not_answered_by_an_ended_turn() {
    for lost in [false, true] {
        let mut f = fixture(0, 600);
        ban(&f, "b1").await;
        Arc::get_mut(&mut f.state).unwrap().announcer =
            Arc::new(crate::bgp::MockAnnouncer::without_vpn_support());
        let mut scoped = only_row(&f).await;
        scoped.mitigation_id = Uuid::new_v4();
        let family = crate::domain::VpnFlowSpecFamily::Ipv4;
        scoped.match_criteria.scope = Some(crate::domain::VpnScopeSnapshot {
            name: "customer".into(),
            identity: crate::domain::VpnFlowSpecIdentity::new(family, "64500:40").unwrap(),
            route_targets: vec!["64500:777".into()],
        });
        let turn = f.state.fence.begin_turn().unwrap();
        if lost {
            lose(&f, true)();
        }
        let actor = CreationActor::Operator("admin".into());
        let error = persist_new_mitigation(
            &f.state,
            f.state.repo.as_ref(),
            &mut scoped,
            &actor,
            &turn,
            None,
            None,
        )
        .await
        .unwrap_err();
        let refused = matches!(error, PrefixdError::UnsupportedFlowSpecScope { .. });
        assert_eq!(refused, !lost, "{error}");
        assert_eq!(matches!(error, PrefixdError::FenceLost), lost, "{error}");

        // No verified target for this backend.
        let f = fixture_with(0, 600, |settings| {
            settings.http.auth.mode = crate::config::AuthMode::None;
            settings.bgp.mode = BgpMode::Gobgp;
        });
        let guard = f.state.mitigation_lock.lock().await;
        let mut request = Box::pin(create(&f, "manual blackhole"));
        for _ in 0..100 {
            assert!(futures_util::poll!(&mut request).is_pending());
            tokio::task::yield_now().await;
        }
        if lost {
            lose(&f, true)();
        }
        drop(guard);
        let (status, body) = request.await;
        let expected = if lost {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::CONFLICT
        };
        assert_eq!(status, expected, "{body}");
    }
}

/// The turn ends while the admission waits in the database, right before its
/// COMMIT. Nothing is stored, sent or published, and the answer is `503` rather
/// than an unconfirmed creation. The next turn creates the mitigation once.
#[tokio::test]
async fn a_creation_that_outlived_its_turn_in_the_database_stores_nothing() {
    for origin in CREATIONS.into_iter().chain(["detector blackhole"]) {
        for regained in [false, true] {
            let case = format!("{origin}, regained {regained}");
            let f = fixture_with(0, 600, |settings| {
                settings.http.auth.mode = crate::config::AuthMode::None;
                settings.blackhole.enabled = true;
                settings.blackhole.detector_sources = vec![SOURCE.into()];
                settings.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
            });
            let kind = match origin {
                "detector" => Some("discard"),
                "detector blackhole" => Some("blackhole"),
                _ => None,
            };
            if let Some(kind) = kind {
                f.state.playbooks.write().await.value = playbook(kind);
            }
            let attempt = async || match kind {
                Some(kind) => match detect(&f, kind, "b1").await {
                    Ok(_) => StatusCode::ACCEPTED,
                    Err(error) => error.status_code(),
                },
                None => create(&f, origin).await.0,
            };
            let mut feed = f.state.ws_broadcast.subscribe();
            *f.repo.before_admission_commit.lock().unwrap() = Some(Box::new(lose(&f, regained)));
            assert_eq!(attempt().await, StatusCode::SERVICE_UNAVAILABLE, "{case}");
            assert!(rows(&f).await.is_empty(), "{case}");
            assert!(audit(&f).await.is_empty(), "{case}");
            assert_eq!(f.speaker.all_adds(), 0, "{case}");
            let mut told = std::iter::from_fn(|| feed.try_recv().ok());
            assert!(
                !told.any(|message| matches!(
                    message,
                    crate::ws::WsMessage::MitigationCreated { .. }
                )),
                "{case}"
            );

            f.state.fence.set(true);
            assert!(attempt().await.is_success(), "{case}");
            assert_eq!(rows(&f).await.len(), 1, "{case}");
            assert_eq!(f.speaker.all_adds(), 1, "{case}");
        }
    }
}

/// The same for a detector event that extends a stored mitigation.
#[tokio::test]
async fn an_extension_that_outlived_its_turn_in_the_database_stores_nothing() {
    for regained in [false, true] {
        let f = api();
        detect(&f, "discard", "b1").await.unwrap();
        let before = only_row(&f).await;
        let audited = audit(&f).await.len();
        let mut feed = f.state.ws_broadcast.subscribe();
        *f.repo.before_extension_commit.lock().unwrap() = Some(Box::new(lose(&f, regained)));
        let refused = detect(&f, "discard", "b2").await.unwrap_err();
        assert!(matches!(refused, PrefixdError::FenceLost), "{refused}");
        assert_eq!(only_row(&f).await, before);
        assert_eq!(audit(&f).await.len(), audited);
        let mut told = std::iter::from_fn(|| feed.try_recv().ok());
        assert!(
            !told.any(|message| matches!(message, crate::ws::WsMessage::MitigationUpdated { .. }))
        );

        f.state.fence.set(true);
        detect(&f, "discard", "b2").await.unwrap();
        let after = only_row(&f).await;
        assert_ne!(after.last_event_id, before.last_event_id);
        assert_eq!(after.mitigation_id, before.mitigation_id);
        assert_eq!(f.speaker.all_adds(), 1);
    }
}
