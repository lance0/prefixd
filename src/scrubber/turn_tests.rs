//! A scrubber request or pass is one controller turn. Once it ended, also when
//! this controller holds the fence again, it answers `Standby` and nothing
//! follows: no speaker call, no write and no broadcast.
use super::*;
use crate::clock::ManualClock;
use crate::ws::WsMessage;
use futures_util::{FutureExt as _, poll};
use tokio::sync::broadcast::Receiver;

type Setup = (Arc<AppState>, Arc<MockRepository>, Arc<Fake>);

fn end(state: &AppState, regained: bool) -> impl FnOnce() + Send + use<> {
    let fence = state.fence.clone();
    move || {
        fence.set(false);
        fence.set(regained);
    }
}

/// Diversion and profile updates sent since the last call.
fn told(feed: &mut Receiver<WsMessage>) -> usize {
    std::iter::from_fn(|| feed.try_recv().ok())
        .filter(|message| {
            matches!(
                message,
                WsMessage::DiversionUpdated { .. } | WsMessage::ScrubberUpdated { .. }
            )
        })
        .count()
}

async fn latched(state: &AppState) -> Option<String> {
    let runtime = state.scrubber.runtime.lock().await;
    runtime.profiles["a"].latch_reason.clone()
}

async fn pass(state: &AppState) -> Result<()> {
    state.scrubber.pass(state, vec![], Instant::now()).await
}

async fn act(
    state: &AppState,
    request: &super::super::api::CreateDiversion,
    op: &str,
) -> Result<()> {
    let done = match op {
        "create" => state.scrubber.create(state, request, "admin").await,
        _ => {
            let reason = "operator withdrawal".to_string();
            let withdraw = state.scrubber.withdraw(state, Uuid::nil(), "admin", reason);
            withdraw.await
        }
    };
    done.map(|_| ())
}

/// The turn is taken before the wait for the lifecycle lock and checked after
/// it: the request then reads nothing. Dry-run has only this check.
#[tokio::test]
async fn a_request_that_waited_out_its_turn_reads_nothing() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        for op in ["create", "withdraw"] {
            for regained in [false, true] {
                let case = format!("{op}, {mode:?}, regained {regained}");
                let (state, repo, fake) = fixture(mode).await;
                let request = confirmed(&state, "a", 20).await;
                ready(&state).await;
                if mode == OperationMode::DryRun {
                    state.scrubber.runtime.lock().await.epoch = None;
                }
                *repo.on_safelist_read.lock().unwrap() = Some(Box::new(|| {}));
                *repo.on_diversion_read.lock().unwrap() = Some(Box::new(|| {}));
                let guard = state.mitigation_lock.lock().await;
                let running = act(&state, &request, op);
                tokio::pin!(running);
                assert!(poll!(&mut running).is_pending(), "{case}");
                end(&state, regained)();
                drop(guard);
                let outcome = running.await;
                assert!(
                    matches!(outcome, Err(PrefixdError::FenceLost)),
                    "{case}: {outcome:?}"
                );
                assert!(repo.on_safelist_read.lock().unwrap().is_some(), "{case}");
                assert!(repo.on_diversion_read.lock().unwrap().is_some(), "{case}");
                assert_eq!(fake.writes.load(SeqCst), 0, "{case}");
            }
        }
    }
}

/// An enforced request waits for a pass to record its turn. Until then it is
/// refused at once, without waiting for the lifecycle lock, and records nothing.
#[tokio::test]
async fn an_enforced_request_needs_the_turn_of_the_last_pass() {
    for recorded in [None, Some(0)] {
        for op in ["create", "withdraw"] {
            let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
            let request = confirmed(&state, "a", 20).await;
            ready(&state).await;
            end(&state, true)();
            state.scrubber.runtime.lock().await.epoch = recorded;
            let guard = state.mitigation_lock.lock().await;
            let outcome = act(&state, &request, op).now_or_never();
            assert!(
                matches!(outcome, Some(Err(PrefixdError::FenceLost))),
                "{op}, {recorded:?}: {outcome:?}"
            );
            drop(guard);
            let reason = latched(&state).await;
            assert_eq!(reason.as_deref(), Some("controller ownership changed"));
            assert_eq!(state.scrubber.runtime.lock().await.epoch, recorded);
        }
    }
}

/// Another controller finished the withdrawal, or the row is unknown: neither
/// is answered from a read that outlived its turn.
#[tokio::test]
async fn a_withdrawal_read_in_an_ended_turn_is_not_answered() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        for known in [false, true] {
            let case = format!("{mode:?}, known {known}");
            let (state, repo, fake) = fixture(mode).await;
            ready(&state).await;
            let request = confirmed(&state, "a", 20).await;
            let row = state.scrubber.create(&state, &request, "admin").await;
            let mut row = row.unwrap();
            let id = if known { row.id } else { Uuid::nil() };
            let (elsewhere, end) = (repo.clone(), end(&state, true));
            *repo.on_diversion_read.lock().unwrap() = Some(Box::new(move || {
                end();
                for status in [DiversionStatus::Withdrawing, DiversionStatus::Withdrawn] {
                    if !row.dry_run {
                        row.status = status;
                        let saved = elsewhere.save_diversion(&row, "elsewhere", None);
                        saved.now_or_never().unwrap().unwrap();
                    }
                }
            }));
            let (writes, mut feed) = (fake.writes.load(SeqCst), state.ws_broadcast.subscribe());
            let outcome = state
                .scrubber
                .withdraw(&state, id, "admin", "operator withdrawal".into())
                .await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{case}: {outcome:?}"
            );
            assert_eq!(told(&mut feed), 0, "{case}");
            assert_eq!(fake.writes.load(SeqCst), writes, "{case}");
        }
    }
}

/// What a creation's checks found counts only in the turn they ran in. The
/// controls give the same refusals in a live turn.
#[tokio::test]
async fn a_creation_refused_in_an_ended_turn_is_not_answered() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        for refusal in ["storage", "safelist", "confirmation"] {
            for lost in [false, true] {
                let case = format!("{refusal}, {mode:?}, lost {lost}");
                let (state, repo, _fake) = fixture(mode).await;
                let mut request = confirmed(&state, "a", 20).await;
                ready(&state).await;
                match refusal {
                    "storage" => repo.fail_quota_reads.store(true, SeqCst),
                    "safelist" => {
                        let victim = "203.0.113.20/32";
                        repo.insert_safelist(victim, "op", None).await.unwrap();
                    }
                    _ => request.confirmation = Some("another target".into()),
                }
                if lost {
                    let end = end(&state, true);
                    *repo.on_safelist_read.lock().unwrap() = Some(Box::new(end));
                }
                let error = state.scrubber.create(&state, &request, "admin").await;
                let error = error.unwrap_err();
                assert_eq!(
                    matches!(error, PrefixdError::FenceLost),
                    lost,
                    "{case}: {error}"
                );
                let expected = match (mode, lost, refusal) {
                    (OperationMode::Enforced, true, _) => Some("controller ownership changed"),
                    (_, false, "storage") => Some("durable admission checks unavailable"),
                    _ => None,
                };
                assert_eq!(latched(&state).await.as_deref(), expected, "{case}");
            }
        }
    }
}

#[tokio::test]
async fn a_prepared_row_belongs_to_the_turn_that_selected_it() {
    let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
    let turn = state.fence.begin_turn().unwrap();
    end(&state, true)();
    let row = state
        .scrubber
        .prepare(&state, &request("a", 20), "admin", &turn)
        .await
        .unwrap();
    assert_eq!(row.controller_epoch, turn.epoch());
    assert_ne!(row.controller_epoch, state.fence.epoch().unwrap());
}

#[tokio::test]
async fn a_preview_belongs_to_the_current_turn() {
    use tower::ServiceExt;
    let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
    end(&state, true)();
    let request = request("a", 20);
    let body = serde_json::json!({
        "profile": "a", "scope": request.scope,
        "ttl_seconds": request.ttl_seconds, "reason": request.reason,
    });
    let response = crate::api::create_test_router(state.clone())
        .oneshot(
            axum::http::Request::post("/v1/diversions/preview")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    let preview: serde_json::Value = serde_json::from_slice(&body.unwrap()).unwrap();
    let epoch = state.fence.epoch().unwrap();
    assert_eq!(preview["candidate"]["controller_epoch"], epoch);
}

/// The turn ends after the admission's last check, before COMMIT returns. The
/// row is stored, but the request stops: it sends and publishes nothing, also
/// in dry-run, and answers `Standby`.
#[tokio::test]
async fn an_admission_stored_as_its_turn_ended_goes_no_further() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        for regained in [false, true] {
            let case = format!("{mode:?}, regained {regained}");
            let (state, repo, fake) = fixture(mode).await;
            let request = confirmed(&state, "a", 20).await;
            ready(&state).await;
            let mut feed = state.ws_broadcast.subscribe();
            *repo.after_admission.lock().unwrap() = Some(Box::new(end(&state, regained)));
            let outcome = state.scrubber.create(&state, &request, "admin").await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{case}: {outcome:?}"
            );
            assert_eq!(audits(&repo).await, 1, "{case}: the row is stored");
            assert_eq!(fake.writes.load(SeqCst), 0, "{case}");
            assert_eq!(told(&mut feed), 0, "{case}");

            // A stored simulation is neither listed nor in the way of a retry.
            let listed = repo.list_diversions(POP).await.unwrap().len();
            assert_eq!(listed, usize::from(mode == OperationMode::Enforced));
            state.fence.set(true);
            ready(&state).await;
            let retried = state.scrubber.create(&state, &request, "admin").await;
            assert_eq!(retried.is_ok(), mode == OperationMode::DryRun, "{case}");
        }
    }
}

/// Losing the fence during preparation rolls back the first audit and stops the pass.
#[tokio::test]
async fn a_pass_that_lost_its_turn_in_an_audit_writes_no_other() {
    for lost in [false, true] {
        let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
        ready(&state).await;
        if lost {
            *repo.on_audit.lock().unwrap() = Some(Box::new(end(&state, true)));
        }
        let ids = ["a".to_string(), "b".to_string()];
        let unknown = || Err(PrefixdError::Internal("no report".into()));
        let probes = ids.iter().map(|id| (id, unknown())).collect();
        let outcome = state.scrubber.pass(&state, probes, Instant::now()).await;
        assert_eq!(
            matches!(outcome, Err(PrefixdError::FenceLost)),
            lost,
            "{outcome:?}"
        );
        assert_eq!(audits(&repo).await, if lost { 0 } else { 2 });
    }
}

/// An admission refused before COMMIT stored nothing, so its outcome is known.
#[tokio::test]
async fn an_admission_that_outlived_its_turn_stores_and_sends_nothing() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        for regained in [false, true] {
            let case = format!("{mode:?}, regained {regained}");
            let (state, repo, fake) = fixture(mode).await;
            let request = confirmed(&state, "a", 20).await;
            ready(&state).await;
            let mut feed = state.ws_broadcast.subscribe();
            *repo.before_admission_commit.lock().unwrap() = Some(Box::new(end(&state, regained)));
            let outcome = state.scrubber.create(&state, &request, "admin").await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{case}: {outcome:?}"
            );
            assert_eq!(audits(&repo).await, 0, "{case}");
            assert_eq!(fake.writes.load(SeqCst), 0, "{case}");
            assert_eq!(told(&mut feed), 0, "{case}");
            let expected =
                (mode == OperationMode::Enforced).then_some("controller ownership changed");
            assert_eq!(latched(&state).await.as_deref(), expected, "{case}");

            state.fence.set(true);
            ready(&state).await;
            state
                .scrubber
                .create(&state, &request, "admin")
                .await
                .unwrap();
            assert_eq!(told(&mut feed), 1, "{case}");
        }
    }
}

/// Standby is not a failed pass. Only a pass records a turn, and a new one
/// latches what the earlier one armed.
#[tokio::test]
async fn a_pass_records_its_turn_and_latches_when_it_changed() {
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    let recorded = async || state.scrubber.runtime.lock().await.epoch;
    ready(&state).await;
    state.fence.set(false);
    pass(&state).await.unwrap();
    assert_eq!(recorded().await, None);
    let lost = Some("controller ownership lost".to_string());
    assert_eq!(latched(&state).await, lost);
    state.fence.set(true);
    pass(&state).await.unwrap();
    assert_eq!(recorded().await, Some(1));

    ready(&state).await;
    end(&state, true)();
    pass(&state).await.unwrap();
    assert_eq!(recorded().await, Some(2));
    assert_eq!(latched(&state).await, lost);
    assert_eq!(fake.writes.load(SeqCst), 0);
}

/// The turn ends while the pass waits for the lifecycle lock. It then reads no
/// row and writes no readiness change; the control does both.
#[tokio::test]
async fn a_pass_that_waited_out_its_turn_writes_nothing() {
    for lost in [false, true] {
        let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
        ready(&state).await;
        let id = "a".to_string();
        let unknown = PrefixdError::Internal("no report".into());
        *repo.on_diversion_read.lock().unwrap() = Some(Box::new(|| {}));
        let guard = state.mitigation_lock.lock().await;
        let running = state
            .scrubber
            .pass(&state, vec![(&id, Err(unknown))], Instant::now());
        tokio::pin!(running);
        assert!(poll!(&mut running).is_pending());
        if lost {
            end(&state, true)();
        }
        drop(guard);
        let outcome = running.await;
        assert_eq!(
            matches!(outcome, Err(PrefixdError::FenceLost)),
            lost,
            "{outcome:?}"
        );
        assert_eq!(repo.on_diversion_read.lock().unwrap().is_some(), lost);
        assert_eq!(audits(&repo).await, usize::from(!lost));
    }
}

/// The turn ends while the pass waits for the customer inventory. Nothing is
/// sent to the speaker after it; the control goes on.
#[tokio::test]
async fn a_pass_that_waited_for_the_inventory_rechecks_its_turn() {
    for lost in [false, true] {
        let setup = fixture(OperationMode::Enforced).await;
        ready(&setup.0).await;
        two_rows(&setup, "scrubber_withdrawn").await;
        let (state, _repo, fake) = &setup;
        let calls = || [&fake.writes, &fake.reads].map(|count| count.load(SeqCst));
        let before = calls();
        let guard = state.inventory.write().await;
        let running = pass(state);
        tokio::pin!(running);
        assert!(poll!(&mut running).is_pending());
        if lost {
            end(state, true)();
        }
        drop(guard);
        let outcome = running.await;
        assert_eq!(
            matches!(outcome, Err(PrefixdError::FenceLost)),
            lost,
            "{outcome:?}"
        );
        assert_eq!(calls() == before, lost);
    }
}

/// The controller that owns the next turn: this one, or another process that
/// shares the database and the speaker.
async fn next_owner((state, repo, fake): &Setup, takeover: bool) -> Arc<AppState> {
    if !takeover {
        state.fence.set(true);
        return state.clone();
    }
    let mut other = state_on(OperationMode::Enforced, repo.clone(), fake.clone()).await;
    return_leg::with_return_leg(&mut other);
    other
}

async fn saved(repo: &MockRepository, id: Uuid) -> Diversion {
    repo.get_diversion(id).await.unwrap().unwrap()
}

async fn drain(owner: &AppState) {
    pass(owner).await.unwrap();
    tokio::time::advance(SERVER_WINDOW_CAP + Duration::from_secs(1)).await;
    pass(owner).await.unwrap();
}

/// The speaker applied both legs, then their row's save was refused. The row
/// stays pending with its window, and the next owner drains both legs. It never
/// adopts, renews or adds them again.
#[tokio::test(start_paused = true)]
async fn an_add_whose_save_was_refused_is_drained_by_the_next_owner() {
    for takeover in [false, true] {
        let setup = return_leg::pair_fixture().await;
        let (state, repo, fake) = &setup;
        let mut feed = state.ws_broadcast.subscribe();
        let request = confirmed(state, "a", 20).await;
        let end = end(state, !takeover);
        *repo.before_diversion_commit.lock().unwrap() = Some((
            "scrubber_observed_local",
            Box::new(move || {
                end();
                Ok(())
            }),
        ));
        let outcome = state.scrubber.create(state, &request, "admin").await;
        assert!(
            matches!(outcome, Err(PrefixdError::FenceLost)),
            "{takeover}: {outcome:?}"
        );
        let rows = repo.list_diversions(&state.settings.pop).await.unwrap();
        let [row] = &rows[..] else { panic!("one row") };
        assert_eq!(row.status, DiversionStatus::Pending, "{takeover}");
        assert_eq!((row.windows.len(), row.generation), (1, None));
        assert_eq!(fake.rows.lock().unwrap().len(), 2, "both legs are applied");
        assert_eq!(told(&mut feed), 0, "{takeover}");
        let reason = latched(state).await;
        assert_eq!(reason.as_deref(), Some("controller ownership changed"));

        let owner = next_owner(&setup, takeover).await;
        drain(&owner).await;
        let row = saved(repo, row.id).await;
        assert_eq!(row.status, DiversionStatus::Withdrawn, "{takeover}");
        assert_eq!(row.windows.len(), 1, "{takeover}");
        assert!(fake.rows.lock().unwrap().is_empty(), "{takeover}");
        assert_eq!(fake.added.lock().unwrap().len(), 2, "{takeover}");
        assert_eq!(fake.renewals.load(SeqCst), 0, "{takeover}");
        let deleted = fake.deleted.lock().unwrap();
        for leg in row.legs() {
            assert!(deleted.contains(&leg.nlri.compute_hash()), "{takeover}");
        }
    }
}

/// The speaker deleted both legs, or only one of them for certain, then the
/// row's save was refused. The row stays withdrawing for its first requester,
/// and the next owner repeats both deletes.
#[tokio::test(start_paused = true)]
async fn a_delete_whose_save_was_refused_is_repeated_by_the_next_owner() {
    for action in ["scrubber_withdrawn", "scrubber_withdraw_unconfirmed"] {
        for takeover in [false, true] {
            let case = format!("{action}, takeover {takeover}");
            let setup = return_leg::pair_fixture().await;
            let (state, repo, fake) = &setup;
            let request = confirmed(state, "a", 20).await;
            let row = state.scrubber.create(state, &request, "creator").await;
            let row = row.unwrap();
            let withdraw = async |actor: &str, reason: &str| {
                let withdrawn = state.scrubber.withdraw(state, row.id, actor, reason.into());
                withdrawn.await
            };
            let (actor, reason) = if action == "scrubber_withdrawn" {
                withdraw("first-admin", "investigated").await.unwrap();
                tokio::time::advance(Duration::from_secs(u64::from(WINDOW_SECONDS) + 1)).await;
                ("second-admin", "rewritten")
            } else {
                let key = row.rule.nlri.compute_hash();
                fake.fail_delete.lock().unwrap().insert(key);
                ("first-admin", "investigated")
            };
            let mut feed = state.ws_broadcast.subscribe();
            let end = end(state, !takeover);
            *repo.before_diversion_commit.lock().unwrap() = Some((
                action,
                Box::new(move || {
                    end();
                    Ok(())
                }),
            ));
            let outcome = withdraw(actor, reason).await;
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{case}: {outcome:?}"
            );
            assert_eq!(told(&mut feed), 0, "{case}");
            let first = |row: &Diversion| {
                assert_eq!(
                    row.withdrawal_actor.as_deref(),
                    Some("first-admin"),
                    "{case}"
                );
                assert_eq!(
                    row.withdrawal_reason.as_deref(),
                    Some("investigated"),
                    "{case}"
                );
            };
            let kept = saved(repo, row.id).await;
            assert_eq!(kept.status, DiversionStatus::Withdrawing, "{case}");
            first(&kept);

            fake.deleted.lock().unwrap().clear();
            let owner = next_owner(&setup, takeover).await;
            drain(&owner).await;
            let done = saved(repo, row.id).await;
            assert_eq!(done.status, DiversionStatus::Withdrawn, "{case}");
            first(&done);
            let deleted = fake.deleted.lock().unwrap();
            for leg in row.legs() {
                assert!(deleted.contains(&leg.nlri.compute_hash()), "{case}");
            }
            assert_eq!(fake.added.lock().unwrap().len(), 2, "{case}");
        }
    }
}

/// The first withdrawal request is refused before COMMIT.
#[tokio::test]
async fn a_withdrawal_that_outlived_its_turn_answers_503_and_stores_nothing() {
    use tower::ServiceExt;
    for regained in [false, true] {
        let (state, repo, fake) = fixture(OperationMode::Enforced).await;
        ready(&state).await;
        let request = confirmed(&state, "a", 20).await;
        let row = state.scrubber.create(&state, &request, "admin").await;
        let row = row.unwrap();
        let snapshot = async || serde_json::to_value(saved(&repo, row.id).await).unwrap();
        let before = (
            snapshot().await,
            audits(&repo).await,
            fake.writes.load(SeqCst),
        );
        let mut feed = state.ws_broadcast.subscribe();
        let end = end(&state, regained);
        *repo.before_diversion_commit.lock().unwrap() = Some((
            "scrubber_withdraw_requested",
            Box::new(move || {
                end();
                Ok(())
            }),
        ));
        let response = crate::api::create_test_router(state.clone())
            .oneshot(
                axum::http::Request::post(format!("/v1/diversions/{}/withdraw", row.id))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"reason":"investigated"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(repo.before_diversion_commit.lock().unwrap().is_none());
        let after = (
            snapshot().await,
            audits(&repo).await,
            fake.writes.load(SeqCst),
        );
        assert_eq!(after, before);
        assert_eq!(told(&mut feed), 0);
    }
}

/// Saves of one pass, each with a second row that has work left when the first
/// row's save fails: `(action, how many saves with that action precede it)`.
const SAVES: [(&str, usize); 5] = [
    ("scrubber_withdraw_requested", 0),
    ("scrubber_withdrawn", 0),
    ("scrubber_window", 0),
    ("scrubber_observed_local", 0),
    ("scrubber_observed_local", 1),
];

async fn two_rows((state, repo, _): &Setup, action: &str) {
    let pending = matches!(action, "scrubber_window" | "scrubber_observed_local");
    let mut rows = vec![];
    for (id, host) in [("a", 20), (if pending { "a" } else { "b" }, 21)] {
        let request = confirmed(state, id, host).await;
        rows.push(if pending {
            let turn = state.fence.begin_turn().unwrap();
            let row = state
                .scrubber
                .prepare(state, &request, "admin", &turn)
                .await;
            let quotas = &state.settings.quotas;
            let (row, profile) = (row.unwrap(), profile(id));
            let admitted = repo.admit_diversion(&row, &profile, quotas, None);
            admitted.await.unwrap()
        } else {
            let created = state.scrubber.create(state, &request, "admin").await;
            created.unwrap()
        });
    }
    let mut withdraw = async |index: usize| {
        let row: &mut Diversion = &mut rows[index];
        row.status = DiversionStatus::Withdrawing;
        repo.save_diversion(row, "fixture", None).await.unwrap();
    };
    let mut runtime = state.scrubber.runtime.lock().await;
    match action {
        // The first row lost its authorization; the second only needs deletes.
        "scrubber_withdraw_requested" => {
            runtime.profiles.get_mut("a").unwrap().latch("fixture");
            withdraw(1).await;
        }
        // The first row is drained; the second is live and needs a renewal.
        "scrubber_withdrawn" => {
            withdraw(0).await;
            runtime.drains.insert(rows[0].id, Instant::now());
        }
        _ => {}
    }
}

/// When the turn has ended as a row's save returns, the pass stops: it neither
/// calls the speaker, writes nor broadcasts for any row. That holds for a save
/// refused before COMMIT, for a storage error, whose row may be stored, and for
/// a COMMIT that succeeded. In a live turn a storage error concerns its own row
/// alone.
#[tokio::test]
async fn a_save_that_outlived_its_turn_stops_the_pass_for_every_row() {
    for (action, skipped) in SAVES {
        for save in ["refused", "storage error", "stored"] {
            for ended in [None, Some(false), Some(true)] {
                let storage = save == "storage error";
                if ended.is_none() && !storage {
                    continue;
                }
                let case = format!("{action} {skipped}, {save}, ended {ended:?}");
                let setup = fixture(OperationMode::Enforced).await;
                let (state, repo, fake) = &setup;
                ready(state).await;
                two_rows(&setup, action).await;
                let end = ended.map(|regained| end(state, regained));
                let calls = Arc::new(AtomicUsize::new(usize::MAX));
                let (seen, speaker) = (calls.clone(), fake.clone());
                let fail: Box<dyn FnOnce() -> Result<()> + Send> = Box::new(move || {
                    if let Some(end) = end {
                        end();
                    }
                    seen.store(speaker.writes.load(SeqCst), SeqCst);
                    if storage {
                        return Err(PrefixdError::Internal("connection lost".into()));
                    }
                    Ok(())
                });
                let at = move |repo: &MockRepository, hook| {
                    let commit = match save {
                        "stored" => &repo.after_diversion_commit,
                        _ => &repo.before_diversion_commit,
                    };
                    *commit.lock().unwrap() = Some((action, hook));
                };
                if skipped == 0 {
                    at(repo, fail);
                } else {
                    let later = repo.clone();
                    at(
                        repo,
                        Box::new(move || {
                            at(&later, fail);
                            Ok(())
                        }),
                    );
                }
                let windows = if action == "scrubber_observed_local" {
                    2
                } else {
                    0
                };
                let stored = usize::from(save == "stored");
                let written = audits(repo).await + windows + skipped + stored;
                let mut feed = state.ws_broadcast.subscribe();
                let outcome = pass(state).await;
                assert_ne!(calls.load(SeqCst), usize::MAX, "{case}: no such save");
                if ended.is_some() {
                    assert!(
                        matches!(outcome, Err(PrefixdError::FenceLost)),
                        "{case}: {outcome:?}"
                    );
                    assert_eq!(fake.writes.load(SeqCst), calls.load(SeqCst), "{case}");
                    assert_eq!(audits(repo).await, written, "{case}");
                    assert_eq!(told(&mut feed), 0, "{case}");
                    let reason = latched(state).await;
                    let before = (action == "scrubber_withdraw_requested").then_some("fixture");
                    let expected = before.or(Some("controller ownership changed"));
                    assert_eq!(reason.as_deref(), expected, "{case}");
                } else {
                    outcome.unwrap();
                    if action != "scrubber_observed_local" {
                        assert!(fake.writes.load(SeqCst) > calls.load(SeqCst), "{case}");
                    }
                    assert!(audits(repo).await > written, "{case}");
                    assert!(told(&mut feed) > 0, "{case}");
                }
            }
        }
    }
}

/// The turn ends in each read and each speaker call of an operation in order,
/// and that call succeeds or fails. The operation sends, saves and publishes
/// nothing more, and blames no row: it answers `Standby`.
#[tokio::test]
async fn a_turn_that_ends_in_any_call_ends_the_operation() {
    for (op, calls) in [
        ("create", 5),
        // Its victim is safelisted once it is stored, so its rule is deleted.
        ("safelisted create", 1),
        ("first withdrawal", 1),
        ("final withdrawal", 2),
        ("pass", 4),
        ("renewing pass", 5),
        ("draining pass", 1),
        ("withdrawing pass", 1),
        ("empty pass", 0),
    ] {
        // `None` is the read of the rows, before any speaker call.
        for call in std::iter::once(None).chain((0..calls).map(Some)) {
            for fails in [false, true] {
                if call.is_none() && op.ends_with("withdrawal") {
                    continue;
                }
                let case = format!("{op}, call {call:?}, fails {fails}");
                let (state, repo, fake) = fixture(OperationMode::Enforced).await;
                ready(&state).await;
                let request = confirmed(&state, "a", 20).await;
                let mut id = Uuid::nil();
                if !op.ends_with("create") && op != "empty pass" {
                    let row = state.scrubber.create(&state, &request, "admin").await;
                    id = row.unwrap().id;
                }
                let withdraw = || {
                    let reason = "operator withdrawal".into();
                    state.scrubber.withdraw(&state, id, "admin", reason)
                };
                if matches!(op, "final withdrawal" | "draining pass") {
                    withdraw().await.unwrap();
                }
                let mut runtime = state.scrubber.runtime.lock().await;
                match op {
                    "final withdrawal" => drop(runtime.drains.insert(id, Instant::now())),
                    "renewing pass" => runtime.windows.clear(),
                    _ => {}
                }
                drop(runtime);
                let listed = repo.clone();
                let safelist = move || {
                    let entry = listed.insert_safelist("203.0.113.20/32", "op", None);
                    entry.now_or_never().unwrap().unwrap();
                };
                match op {
                    "withdrawing pass" => safelist(),
                    "safelisted create" => {
                        *repo.after_admission.lock().unwrap() = Some(Box::new(safelist));
                    }
                    _ => {}
                }
                let mut feed = state.ws_broadcast.subscribe();
                let seen = Arc::new(StdMutex::new(None));
                let (end, record) = (end(&state, true), seen.clone());
                let (speaker, saved) = (fake.clone(), repo.clone());
                let hook = move || {
                    end();
                    let audits = audits(&saved).now_or_never().unwrap();
                    *record.lock().unwrap() = Some((speaker.writes.load(SeqCst), audits));
                    if fails && call.is_some() {
                        return Err(PrefixdError::Internal("unknown outcome".into()));
                    }
                    Ok(())
                };
                match call {
                    Some(call) => *fake.on_call.lock().unwrap() = Some((call, Box::new(hook))),
                    None => {
                        let hook = Box::new(move || hook().unwrap());
                        *repo.on_diversion_read.lock().unwrap() = Some(hook);
                        repo.fail_diversion_reads.store(fails, SeqCst);
                    }
                }
                let outcome = match op {
                    "create" | "safelisted create" => {
                        let created = state.scrubber.create(&state, &request, "admin").await;
                        created.map(|_| ())
                    }
                    pass_kind if pass_kind.ends_with("pass") => pass(&state).await,
                    _ => withdraw().await.map(|_| ()),
                };
                let seen = seen.lock().unwrap().take();
                assert!(seen.is_some(), "{case}: no such call");
                assert!(
                    matches!(outcome, Err(PrefixdError::FenceLost)),
                    "{case}: {outcome:?}"
                );
                let done = (fake.writes.load(SeqCst), audits(&repo).await);
                assert_eq!(Some(done), seen, "{case}");
                assert_eq!(told(&mut feed), 0, "{case}");
                let reason = latched(&state).await;
                assert_eq!(
                    reason.as_deref(),
                    Some("controller ownership changed"),
                    "{case}"
                );
            }
        }
    }
}

/// The turn ends in a read that decides what to send: of the rows, then of the
/// safelist. No speaker call follows, not even a read, and after the rows the
/// safelist is not read either. The control goes on to the speaker.
#[tokio::test]
async fn a_turn_that_ends_in_a_deciding_read_calls_no_speaker() {
    for op in ["pass", "create"] {
        for read in ["rows", "safelist"] {
            for (lost, fails) in [(false, false), (true, false), (true, true)] {
                let case = format!("{op}, {read}, lost {lost}, fails {fails}");
                let setup = fixture(OperationMode::Enforced).await;
                let (state, repo, fake) = &setup;
                ready(state).await;
                let request = confirmed(state, "a", 20).await;
                if op == "pass" {
                    // One row is withdrawing and the other is live.
                    two_rows(&setup, "scrubber_withdrawn").await;
                }
                let calls = |fake: &Fake| {
                    let counts = [&fake.writes, &fake.reads, &fake.export_reads];
                    counts.map(|count| count.load(SeqCst))
                };
                let seen = Arc::new(StdMutex::new(None));
                let (end, record) = (end(state, true), seen.clone());
                let (speaker, database) = (fake.clone(), repo.clone());
                let hook = Box::new(move || {
                    if lost {
                        end();
                    }
                    match read {
                        "rows" => database.fail_diversion_reads.store(fails, SeqCst),
                        _ => database.fail_safelist.store(fails, SeqCst),
                    }
                    *record.lock().unwrap() = Some(calls(&speaker));
                });
                let later = repo.clone();
                let install = move || {
                    let (rows, safelist): (Option<Box<dyn FnOnce() + Send>>, _) = match read {
                        "rows" => (Some(hook), Box::new(|| {}) as Box<dyn FnOnce() + Send>),
                        _ => (None, hook as Box<dyn FnOnce() + Send>),
                    };
                    *later.on_diversion_read.lock().unwrap() = rows;
                    *later.on_safelist_read.lock().unwrap() = Some(safelist);
                };
                let mut feed = state.ws_broadcast.subscribe();
                let outcome = if op == "pass" {
                    install();
                    pass(state).await
                } else {
                    // Only the reads after the admission belong to this test.
                    *repo.after_admission.lock().unwrap() = Some(Box::new(install));
                    let created = state.scrubber.create(state, &request, "admin").await;
                    created.map(|_| ())
                };
                let seen = seen.lock().unwrap().take();
                let seen = seen.unwrap_or_else(|| panic!("{case}: no such read"));
                assert_eq!(calls(fake) == seen, lost, "{case}: speaker calls");
                assert_eq!(told(&mut feed) == 0, lost, "{case}");
                assert_eq!(
                    matches!(outcome, Err(PrefixdError::FenceLost)),
                    lost,
                    "{case}: {outcome:?}"
                );
                let unread = repo.on_safelist_read.lock().unwrap().is_some();
                assert_eq!(unread, lost && read == "rows", "{case}");
            }
        }
    }
}

async fn readiness_server() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let report = axum::routing::get(async || {
        axum::Json(serde_json::json!({
            "profile": "a", "revision": "fixture-v1", "policy_binding": "fixture-policy-v1",
            "observed_at": Timestamp::now(), "valid_until": Timestamp::now() + jiff::SignedDuration::from_secs(8),
            "process_ready": true, "filters_ready": true, "target_reachable": true,
            "capacity_available": true, "canary_passed": true, "export_isolated": true,
        }))
    });
    let router = axum::Router::new().route("/readiness", report);
    let server = tokio::spawn(axum::serve(listener, router).into_future());
    (address, server)
}

/// A profile is armed only by the turn that proved it. Nothing that a read or a
/// call returned in an ended turn refuses the request, fails it or is followed
/// by another step. The controls give the same results in a live turn.
#[tokio::test]
async fn an_ended_turn_neither_arms_nor_refuses_a_profile() {
    let (address, server) = readiness_server().await;
    // Where the turn ends, what that step returns, and the windows opened.
    for (step, result, windows) in [
        ("rows", "clean", 0),
        ("rows", "outstanding", 0),
        ("rows", "error", 0),
        ("inventory", "clean", 0),
        ("inventory", "held", 0),
        ("inventory", "error", 0),
        ("window", "clean", 1),
        ("window", "error", 1),
        ("audit", "clean", 1),
    ] {
        for lost in [false, true] {
            let case = format!("{step}, {result}, lost {lost}");
            let (mut state, repo, fake) = fixture(OperationMode::Enforced).await;
            let inner = Arc::get_mut(&mut state).unwrap();
            inner.scrubber.client = Some(reqwest::Client::new());
            inner.settings.scrubber.profiles[0].readiness_url =
                format!("http://{address}/readiness");
            ready(&state).await;
            if matches!(result, "outstanding" | "held") {
                let request = confirmed(&state, "a", 20).await;
                let row = state.scrubber.create(&state, &request, "admin").await;
                let mut row = row.unwrap();
                if result == "held" {
                    for status in [DiversionStatus::Withdrawing, DiversionStatus::Withdrawn] {
                        row.status = status;
                        repo.save_diversion(&row, "fixture", None).await.unwrap();
                    }
                }
            }
            let mut runtime = state.scrubber.runtime.lock().await;
            runtime.profiles.get_mut("a").unwrap().armed = false;
            drop(runtime);
            let before = (fake.writes.load(SeqCst), audits(&repo).await);
            let mut feed = state.ws_broadcast.subscribe();
            let end = end(&state, true);
            let hook = move || {
                if lost {
                    end();
                }
            };
            let call = match step {
                "inventory" => Some(0),
                "window" => Some(1),
                _ => None,
            };
            if let Some(call) = call {
                let hook = Box::new(move || {
                    hook();
                    if result == "error" {
                        return Err(PrefixdError::Internal("unknown outcome".into()));
                    }
                    Ok(())
                });
                *fake.on_call.lock().unwrap() = Some((call, hook));
            } else if step == "rows" {
                *repo.on_diversion_read.lock().unwrap() = Some(Box::new(hook));
                repo.fail_diversion_reads.store(result == "error", SeqCst);
            } else {
                *repo.on_audit.lock().unwrap() = Some(Box::new(hook));
            }
            let outcome = state.scrubber.arm(&state, "a", "fixture-v1", "admin").await;
            assert!(
                match &outcome {
                    Err(PrefixdError::FenceLost) => lost,
                    Err(PrefixdError::Conflict { .. }) =>
                        !lost && matches!(result, "outstanding" | "held"),
                    Err(PrefixdError::Internal(_)) => !lost && result == "error",
                    Ok(()) => !lost && result == "clean",
                    _ => false,
                },
                "{case}: {outcome:?}"
            );
            let armed = outcome.is_ok();
            assert_eq!(told(&mut feed), usize::from(armed), "{case}");
            let opened = fake.writes.load(SeqCst) - before.0;
            assert_eq!(opened, if armed { 1 } else { windows }, "{case}");
            let audited = audits(&repo).await - before.1;
            assert_eq!(audited, usize::from(armed), "{case}");
            assert_eq!(state.scrubber.profiles().await["a"].armed, armed, "{case}");
            let reason = latched(&state).await;
            let expected = lost.then_some("controller ownership changed");
            assert_eq!(reason.as_deref(), expected, "{case}");
        }
    }
    server.abort();
}

#[tokio::test]
async fn a_guarded_add_standby_stops_the_pass_before_another_row_and_latches_all() {
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut ids = Vec::new();
    for host in [20, 21] {
        let request = confirmed(&state, "a", host).await;
        let turn = state.fence.begin_turn().unwrap();
        let row = state
            .scrubber
            .prepare(&state, &request, "admin", &turn)
            .await
            .unwrap();
        let quotas = &state.settings.quotas;
        ids.push(
            repo.admit_diversion(&row, &profile("a"), quotas, None)
                .await
                .unwrap()
                .id,
        );
    }
    ready(&state).await;
    let mut feed = state.ws_broadcast.subscribe();
    let end = end(&state, true);
    // Calls: guarded_inventory, issue_window, then the first row's add.
    *fake.on_call.lock().unwrap() = Some((
        2,
        Box::new(move || {
            end();
            Ok(())
        }),
    ));
    fake.standby_add.store(true, SeqCst);
    let outcome = pass(&state).await;
    assert!(matches!(outcome, Err(PrefixdError::FenceLost)));
    assert_eq!(
        fake.added.lock().unwrap().len(),
        1,
        "no second leg or row was dispatched after Standby"
    );
    for id in ids {
        let row = repo.get_diversion(id).await.unwrap().unwrap();
        assert_eq!(row.status, DiversionStatus::Pending);
        assert!(row.generation.is_none());
    }
    assert_eq!(told(&mut feed), 0);
    let runtime = state.scrubber.runtime.lock().await;
    for id in ["a", "b"] {
        assert!(!runtime.profiles[id].armed, "{id}");
        assert_eq!(
            runtime.profiles[id].latch_reason.as_deref(),
            Some("controller ownership changed"),
            "{id}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_guarded_pair_refused_at_expiry_drains_both_legs() {
    let repo = Arc::new(MockRepository::new());
    let fake = Arc::new(Fake::new(repo.clone()));
    let now = Timestamp::now();
    let clock = Arc::new(ManualClock::new(now));
    let mut state = state_on_with_clock(
        OperationMode::Enforced,
        repo.clone(),
        fake.clone(),
        Some(clock.clone()),
    )
    .await;
    return_leg::with_return_leg(&mut state);
    ready(&state).await;
    let request = confirmed(&state, "a", 20).await;
    let candidate = state
        .scrubber
        .prepare(
            &state,
            &request,
            "admin",
            &state.fence.begin_turn().unwrap(),
        )
        .await
        .unwrap();
    let (inbound, ret) = (
        candidate.rule.nlri.compute_hash(),
        candidate.return_rule.as_ref().unwrap().nlri.compute_hash(),
    );
    let expire = clock.clone();
    // Calls: guarded_inventory, issue_window, return-leg add.
    *fake.on_call.lock().unwrap() = Some((
        2,
        Box::new(move || {
            expire.advance(jiff::SignedDuration::from_hours(1));
            Ok(())
        }),
    ));
    let row = state
        .scrubber
        .create(&state, &request, "admin")
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    assert!(!state.scrubber.profiles().await["a"].armed);
    assert_eq!(*fake.added.lock().unwrap(), [ret.clone(), inbound.clone()]);
    assert_eq!(
        fake.rows.lock().unwrap().len(),
        1,
        "the expired inbound add changed nothing"
    );
    let row = state
        .scrubber
        .withdraw(&state, row.id, "admin", "operator withdrawal".into())
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    tokio::time::advance(Duration::from_secs(u64::from(WINDOW_SECONDS) + 1)).await;
    let row = state
        .scrubber
        .withdraw(&state, row.id, "admin", "operator withdrawal".into())
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawn);
    assert!(fake.rows.lock().unwrap().is_empty());
    let deleted = fake.deleted.lock().unwrap();
    for key in [inbound, ret] {
        assert!(deleted.contains(&key), "both legs are drained");
    }
}

async fn two_active_rows_with_ttl(
    ttls: [u32; 2],
) -> (
    Arc<AppState>,
    Arc<MockRepository>,
    Arc<Fake>,
    Arc<ManualClock>,
    [Uuid; 2],
) {
    let repo = Arc::new(MockRepository::new());
    let fake = Arc::new(Fake::new(repo.clone()));
    let clock = Arc::new(ManualClock::new(Timestamp::now()));
    let state = state_on_with_clock(
        OperationMode::Enforced,
        repo.clone(),
        fake.clone(),
        Some(clock.clone()),
    )
    .await;
    ready(&state).await;
    let mut ids = [Uuid::nil(); 2];
    for (slot, host) in [20, 21].into_iter().enumerate() {
        let mut request = request("a", host);
        request.ttl_seconds = ttls[slot];
        let candidate = state
            .scrubber
            .prepare(
                &state,
                &request,
                "admin",
                &state.fence.begin_turn().unwrap(),
            )
            .await
            .unwrap();
        request.confirmation = Some(ScrubberController::confirmation(&candidate).unwrap());
        let row = state
            .scrubber
            .create(&state, &request, "admin")
            .await
            .unwrap();
        ids[slot] = row.id;
    }
    (state, repo, fake, clock, ids)
}

#[tokio::test]
async fn shared_guarded_renewal_uses_the_latest_row_expiry() {
    let (state, _repo, fake, clock, ids) = two_active_rows_with_ttl([60, 300]).await;
    let advance = clock.clone();
    *fake.before_renew_auth.lock().unwrap() = Some(Box::new(move || {
        advance.advance(jiff::SignedDuration::from_secs(120));
    }));
    let writes = fake.writes.load(SeqCst);
    let renewals = fake.renewals.load(SeqCst);
    pass(&state).await.unwrap();
    assert_eq!(fake.renewals.load(SeqCst), renewals + 1);
    assert_eq!(
        fake.writes.load(SeqCst),
        writes + 1,
        "the shared renewal is still authorized by its latest row"
    );
    let saved = async |id| state.repo.get_diversion(id).await.unwrap().unwrap();
    assert_eq!(saved(ids[0]).await.status, DiversionStatus::Active);
    assert_eq!(saved(ids[1]).await.status, DiversionStatus::Active);
    assert!(state.scrubber.profiles().await["a"].armed);
}

#[tokio::test]
async fn shared_guarded_renewal_that_expires_during_the_call_latches_nothing() {
    let (state, repo, fake, clock, ids) = two_active_rows_with_ttl([30, 60]).await;
    let advance = clock.clone();
    *fake.before_renew_auth.lock().unwrap() = Some(Box::new(move || {
        advance.advance(jiff::SignedDuration::from_secs(120));
    }));
    let writes = fake.writes.load(SeqCst);
    let audits_before = audits(&repo).await;
    pass(&state).await.unwrap();
    assert_eq!(fake.writes.load(SeqCst), writes, "no row was renewed");
    assert_eq!(audits(&repo).await, audits_before, "no row was saved");
    assert!(
        state.scrubber.profiles().await["a"].armed,
        "ordinary expiry does not latch the profile"
    );
    for &id in &ids {
        assert_eq!(
            repo.get_diversion(id).await.unwrap().unwrap().status,
            DiversionStatus::Active,
            "the expired rows wait for the next pass"
        );
    }
    pass(&state).await.unwrap();
    assert!(state.scrubber.profiles().await["a"].armed);
    let mut keys = vec![];
    for id in ids {
        let row = repo.get_diversion(id).await.unwrap().unwrap();
        assert_eq!(row.status, DiversionStatus::Withdrawing);
        keys.push(row.rule.nlri.compute_hash());
    }
    let deleted = fake.deleted.lock().unwrap();
    for key in keys {
        assert!(
            deleted.contains(&key),
            "the next pass deletes the expired row"
        );
    }
}

async fn mixed_renewal_and_pending_add() -> (
    Arc<AppState>,
    Arc<MockRepository>,
    Arc<Fake>,
    Arc<ManualClock>,
    [Uuid; 2],
) {
    let repo = Arc::new(MockRepository::new());
    let fake = Arc::new(Fake::new(repo.clone()));
    let clock = Arc::new(ManualClock::new(Timestamp::now()));
    let state = state_on_with_clock(
        OperationMode::Enforced,
        repo.clone(),
        fake.clone(),
        Some(clock.clone()),
    )
    .await;
    ready(&state).await;
    let mut active_request = request("a", 20);
    active_request.ttl_seconds = 60;
    let candidate = state
        .scrubber
        .prepare(
            &state,
            &active_request,
            "admin",
            &state.fence.begin_turn().unwrap(),
        )
        .await
        .unwrap();
    active_request.confirmation = Some(ScrubberController::confirmation(&candidate).unwrap());
    let active = state
        .scrubber
        .create(&state, &active_request, "admin")
        .await
        .unwrap();
    let stamp = {
        let runtime = state.scrubber.runtime.lock().await;
        runtime.windows["a"].0
    };
    let mut pending_request = request("a", 21);
    pending_request.ttl_seconds = 300;
    let turn = state.fence.begin_turn().unwrap();
    let mut pending = state
        .scrubber
        .prepare(&state, &pending_request, "admin", &turn)
        .await
        .unwrap();
    pending.windows.push(stamp);
    let pending = repo
        .admit_diversion(&pending, &profile("a"), &state.settings.quotas, None)
        .await
        .unwrap();
    (state, repo, fake, clock, [active.id, pending.id])
}

#[tokio::test]
async fn an_expired_renewal_does_not_block_a_live_add_at_the_check() {
    let (state, repo, fake, clock, [expired_id, pending_id]) =
        mixed_renewal_and_pending_add().await;
    let advance = clock.clone();
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(move || {
            advance.advance(jiff::SignedDuration::from_secs(120));
            Ok(())
        }),
    ));
    pass(&state).await.unwrap();
    assert!(
        state.scrubber.profiles().await["a"].armed,
        "the expired renewal does not latch the profile"
    );
    let pending = repo.get_diversion(pending_id).await.unwrap().unwrap();
    assert_eq!(pending.status, DiversionStatus::Active);
    assert!(pending.generation.is_some());
    let pending_key = pending.rule.nlri.compute_hash();
    assert!(fake.added.lock().unwrap().contains(&pending_key));
    assert_eq!(
        repo.get_diversion(expired_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        DiversionStatus::Active
    );
    pass(&state).await.unwrap();
    assert!(state.scrubber.profiles().await["a"].armed);
    let expired = repo.get_diversion(expired_id).await.unwrap().unwrap();
    assert_eq!(expired.status, DiversionStatus::Withdrawing);
    let expired_key = expired.rule.nlri.compute_hash();
    assert_ne!(expired_key, pending_key);
    let pending = repo.get_diversion(pending_id).await.unwrap().unwrap();
    assert_eq!(pending.status, DiversionStatus::Active);
    let deleted = fake.deleted.lock().unwrap();
    assert!(deleted.contains(&expired_key));
    assert!(!deleted.contains(&pending_key));
}

#[tokio::test]
async fn an_expired_renewal_does_not_block_a_live_add_during_the_call() {
    let (state, repo, fake, clock, [expired_id, pending_id]) =
        mixed_renewal_and_pending_add().await;
    let advance = clock.clone();
    *fake.before_renew_auth.lock().unwrap() = Some(Box::new(move || {
        advance.advance(jiff::SignedDuration::from_secs(120));
    }));
    pass(&state).await.unwrap();
    assert!(
        state.scrubber.profiles().await["a"].armed,
        "the expired renewal does not latch the profile"
    );
    let pending = repo.get_diversion(pending_id).await.unwrap().unwrap();
    assert_eq!(pending.status, DiversionStatus::Active);
    assert!(pending.generation.is_some());
    let pending_key = pending.rule.nlri.compute_hash();
    assert!(fake.added.lock().unwrap().contains(&pending_key));
    assert_eq!(
        repo.get_diversion(expired_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        DiversionStatus::Active
    );
    pass(&state).await.unwrap();
    assert!(state.scrubber.profiles().await["a"].armed);
    let expired = repo.get_diversion(expired_id).await.unwrap().unwrap();
    assert_eq!(expired.status, DiversionStatus::Withdrawing);
    let expired_key = expired.rule.nlri.compute_hash();
    assert_ne!(expired_key, pending_key);
    let pending = repo.get_diversion(pending_id).await.unwrap().unwrap();
    assert_eq!(pending.status, DiversionStatus::Active);
    let deleted = fake.deleted.lock().unwrap();
    assert!(deleted.contains(&expired_key));
    assert!(!deleted.contains(&pending_key));
}

#[tokio::test]
async fn a_renewal_failure_with_a_live_row_still_latches_the_profile() {
    let (state, repo, fake, _clock, ids) = two_active_rows_with_ttl([300, 300]).await;
    // Calls: guarded inventory, then the renewal.
    *fake.on_call.lock().unwrap() = Some((
        1,
        Box::new(|| Err(PrefixdError::Internal("speaker reply failed".into()))),
    ));
    pass(&state).await.unwrap();
    assert!(
        !state.scrubber.profiles().await["a"].armed,
        "a real renewal failure still latches"
    );
    assert_eq!(
        latched(&state).await.as_deref(),
        Some("diversion lifecycle failed; explicit re-arm required")
    );
    for id in ids {
        assert_eq!(
            repo.get_diversion(id).await.unwrap().unwrap().status,
            DiversionStatus::Withdrawing
        );
    }
}

#[tokio::test]
async fn shared_guarded_renewal_is_refused_when_every_row_expires() {
    let (state, repo, fake, clock, ids) = two_active_rows_with_ttl([30, 60]).await;
    let advance = clock.clone();
    // Calls: guarded inventory, then the renewal check. Expire both rows after
    // they pass `authorized` but before the pre-mutation check.
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(move || {
            advance.advance(jiff::SignedDuration::from_secs(120));
            Ok(())
        }),
    ));
    let writes = fake.writes.load(SeqCst);
    let renewals = fake.renewals.load(SeqCst);
    pass(&state).await.unwrap();
    assert_eq!(
        fake.renewals.load(SeqCst),
        renewals,
        "no live row means no renewal"
    );
    assert_eq!(
        fake.writes.load(SeqCst),
        writes,
        "the pass changed no speaker state"
    );
    assert!(
        state.scrubber.profiles().await["a"].armed,
        "ordinary expiry does not latch the profile"
    );
    for &id in &ids {
        assert_eq!(
            repo.get_diversion(id).await.unwrap().unwrap().status,
            DiversionStatus::Active,
            "the expired row waits for the next ordinary withdrawal pass"
        );
    }
    pass(&state).await.unwrap();
    assert_eq!(fake.renewals.load(SeqCst), renewals);
    assert!(state.scrubber.profiles().await["a"].armed);
    let mut keys = vec![];
    for id in ids {
        let row = repo.get_diversion(id).await.unwrap().unwrap();
        assert_eq!(row.status, DiversionStatus::Withdrawing);
        keys.push(row.rule.nlri.compute_hash());
    }
    let deleted = fake.deleted.lock().unwrap();
    for key in keys {
        assert!(
            deleted.contains(&key),
            "the next pass withdraws the expired row"
        );
    }
}

#[tokio::test]
async fn an_expired_row_is_deleted_while_the_owners_healthy_row_renews() {
    let (state, repo, fake, clock, ids) = two_active_rows_with_ttl([60, 300]).await;
    let advance = clock.clone();
    // Calls: guarded inventory, then the renewal check. Expire only the 60 s
    // row after both pass `authorized` but before the pre-mutation check.
    *fake.on_call.lock().unwrap() = Some((
        0,
        Box::new(move || {
            advance.advance(jiff::SignedDuration::from_secs(120));
            Ok(())
        }),
    ));
    let writes = fake.writes.load(SeqCst);
    let renewals = fake.renewals.load(SeqCst);
    pass(&state).await.unwrap();
    assert_eq!(
        fake.renewals.load(SeqCst),
        renewals + 1,
        "the healthy sibling renews"
    );
    assert_eq!(
        fake.writes.load(SeqCst),
        writes + 1,
        "the expired row leaves no failure or delete in this pass"
    );
    assert!(state.scrubber.profiles().await["a"].armed);
    assert_eq!(
        repo.get_diversion(ids[0]).await.unwrap().unwrap().status,
        DiversionStatus::Active,
        "the expired row waits for its own withdrawal on the next pass"
    );
    assert_eq!(
        repo.get_diversion(ids[1]).await.unwrap().unwrap().status,
        DiversionStatus::Active,
        "the healthy row remains active"
    );
    let healthy_key = repo
        .get_diversion(ids[1])
        .await
        .unwrap()
        .unwrap()
        .rule
        .nlri
        .compute_hash();
    pass(&state).await.unwrap();
    assert_eq!(
        fake.renewals.load(SeqCst),
        renewals + 2,
        "the healthy row is renewed in both passes"
    );
    assert!(state.scrubber.profiles().await["a"].armed);
    let healthy = repo.get_diversion(ids[1]).await.unwrap().unwrap();
    assert_eq!(
        healthy.status,
        DiversionStatus::Active,
        "the healthy row stays active after both passes"
    );
    let expired = repo.get_diversion(ids[0]).await.unwrap().unwrap();
    assert_eq!(
        expired.status,
        DiversionStatus::Withdrawing,
        "the expired row leaves through its own withdrawal"
    );
    assert_eq!(
        expired.withdrawal_reason.as_deref(),
        Some("readiness, lifetime, ownership or configuration no longer authorizes diversion")
    );
    let expired_key = expired.rule.nlri.compute_hash();
    assert_ne!(expired_key, healthy_key);
    let deleted = fake.deleted.lock().unwrap();
    assert!(
        deleted.contains(&expired_key),
        "the expired row was deleted"
    );
    assert!(
        !deleted.contains(&healthy_key),
        "the healthy sibling was never deleted"
    );
}

#[tokio::test]
async fn a_failed_add_in_an_ended_turn_stops_before_readback_and_exports() {
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let active_request = confirmed(&state, "a", 20).await;
    state
        .scrubber
        .create(&state, &active_request, "admin")
        .await
        .unwrap();
    let stamp = {
        let runtime = state.scrubber.runtime.lock().await;
        runtime.windows["a"].0
    };
    let pending_request = confirmed(&state, "a", 21).await;
    let turn = state.fence.begin_turn().unwrap();
    let mut pending = state
        .scrubber
        .prepare(&state, &pending_request, "admin", &turn)
        .await
        .unwrap();
    pending.windows.push(stamp);
    let pending = repo
        .admit_diversion(&pending, &profile("a"), &state.settings.quotas, None)
        .await
        .unwrap();
    let reads = fake.reads.load(SeqCst);
    let exports = fake.export_reads.load(SeqCst);
    let audits_before = audits(&repo).await;
    let mut feed = state.ws_broadcast.subscribe();
    let end = end(&state, true);
    // Calls: guarded inventory, active renewal, then the pending add.
    *fake.on_call.lock().unwrap() = Some((
        2,
        Box::new(move || {
            end();
            Err(PrefixdError::Internal("speaker reply failed".into()))
        }),
    ));
    let outcome = pass(&state).await;
    assert!(matches!(outcome, Err(PrefixdError::FenceLost)));
    assert_eq!(
        fake.reads.load(SeqCst),
        reads + 1,
        "no read-back after the add failed in an ended turn"
    );
    assert_eq!(
        fake.export_reads.load(SeqCst),
        exports,
        "no export read after the add failed in an ended turn"
    );
    assert_eq!(
        audits(&repo).await,
        audits_before + 1,
        "only the required pre-dispatch window save; no save after failure"
    );
    assert_eq!(told(&mut feed), 0);
    let saved = repo.get_diversion(pending.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Pending);
    assert!(saved.generation.is_none());
}

#[tokio::test]
async fn a_failed_renewal_in_an_ended_turn_stops_before_readback_and_exports() {
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    for (profile_id, host) in [("a", 20), ("b", 21)] {
        let request = confirmed(&state, profile_id, host).await;
        state
            .scrubber
            .create(&state, &request, "admin")
            .await
            .unwrap();
    }
    let reads = fake.reads.load(SeqCst);
    let exports = fake.export_reads.load(SeqCst);
    let audits_before = audits(&repo).await;
    let mut feed = state.ws_broadcast.subscribe();
    let end = end(&state, true);
    // Calls: guarded inventory, the first owner's renewal, then the second.
    *fake.on_call.lock().unwrap() = Some((
        2,
        Box::new(move || {
            end();
            Err(PrefixdError::Internal("speaker reply failed".into()))
        }),
    ));
    let outcome = pass(&state).await;
    assert!(matches!(outcome, Err(PrefixdError::FenceLost)));
    assert_eq!(
        fake.reads.load(SeqCst),
        reads + 1,
        "no read-back after the renewal failed in an ended turn"
    );
    assert_eq!(
        fake.export_reads.load(SeqCst),
        exports,
        "no export read after the renewal failed in an ended turn"
    );
    assert_eq!(audits(&repo).await, audits_before, "no save after failure");
    assert_eq!(told(&mut feed), 0);
}

/// Automation Pause leaves diversion expiry and its guarded drain running.
#[tokio::test(start_paused = true)]
async fn automation_pause_does_not_hold_a_due_diversion() {
    let (state, repo, fake, clock, [due_id, live_id]) = two_active_rows_with_ttl([60, 300]).await;
    let saved = async |id| repo.get_diversion(id).await.unwrap().unwrap();
    let due_key = saved(due_id).await.rule.nlri.compute_hash();
    let live_key = saved(live_id).await.rule.nlri.compute_hash();
    repo.set_automation(POP, true, "admin", Some("incident review"), None, None)
        .await
        .unwrap();

    // Keep renewing the sibling throughout the old add window. Jumping the
    // whole window in one step would lose its speaker generation too.
    let drain = u64::from(WINDOW_SECONDS).div_ceil(PASS_PERIOD_SECONDS);
    clock.advance(jiff::SignedDuration::from_secs(61));
    for tick in 0..=drain {
        if tick > 0 {
            tokio::time::advance(Duration::from_secs(PASS_PERIOD_SECONDS)).await;
        }
        ready(&state).await;
        pass(&state).await.unwrap();
        assert!(repo.automation_control(POP).await.unwrap().paused);
        let due = saved(due_id).await;
        let expected = if tick == drain {
            DiversionStatus::Withdrawn
        } else {
            DiversionStatus::Withdrawing
        };
        assert_eq!(
            due.status, expected,
            "a paused POP still ends a due diversion"
        );
        assert_eq!(due.last_error, None);
        assert_eq!(saved(live_id).await.status, DiversionStatus::Active);
        assert!(fake.deleted.lock().unwrap().contains(&due_key));
        let installed = fake.rows.lock().unwrap();
        assert!(!installed.contains_key(&due_key));
        assert!(installed.contains_key(&live_key));
    }
}

#[cfg(feature = "test-utils")]
#[path = "budget_tests.rs"]
mod budget;

#[cfg(feature = "test-utils")]
mod commit {
    use super::*;
    use crate::db::Repository;
    use crate::db::turn_tests::{lock_waiter, postgres};

    /// Blocks the COMMIT of rows that match `when` on this advisory lock.
    pub(super) async fn hold_commits(pool: &sqlx::PgPool, event: &str, when: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE FUNCTION hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN PERFORM pg_advisory_xact_lock(4106, 2); RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER hold_commit AFTER {event} ON scrubber_diversions
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.status = '{when}')
               EXECUTE FUNCTION hold_commit();"
        )))
        .execute(pool)
        .await
        .unwrap();
    }

    pub(super) async fn hold(pool: &sqlx::PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut barrier = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(4106, 2)")
            .execute(&mut *barrier)
            .await
            .unwrap();
        barrier
    }

    pub(super) async fn terminate(pool: &sqlx::PgPool, backend: i32) {
        sqlx::query("SELECT pg_terminate_backend($1)")
            .bind(backend)
            .execute(pool)
            .await
            .unwrap();
        let gone = async {
            while sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND datname = current_database())",
            )
            .bind(backend)
            .fetch_one(pool)
            .await
            .unwrap()
            {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), gone)
            .await
            .expect("the backend ends");
    }

    pub(super) async fn skip(seconds: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    }

    /// The pass budget also covers COMMIT, so a cancelled save may land or not.
    /// Either way the next pass reads the row again and drains the applied rule.
    #[tokio::test]
    async fn a_pass_cancelled_in_commit_recovers_whether_or_not_it_landed() {
        let (_container, pool) = postgres().await;
        hold_commits(&pool, "UPDATE", "active").await;
        for (host, lands) in [(20, false), (21, true)] {
            let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));
            let fake = Arc::new(Fake::new(repo.clone()));
            let state = state_on(OperationMode::Enforced, repo.clone(), fake.clone()).await;
            ready(&state).await;
            let turn = state.fence.begin_turn().unwrap();
            let request = request("a", host);
            let row = state
                .scrubber
                .prepare(&state, &request, "admin", &turn)
                .await;
            let quotas = &state.settings.quotas;
            let row = repo
                .admit_diversion(&row.unwrap(), &profile("a"), quotas, None)
                .await
                .unwrap();
            let status = async || {
                let row = repo.get_diversion(row.id).await.unwrap();
                row.unwrap().status
            };
            let barrier = hold(&pool).await;
            let backend = {
                let budgeted = ScrubberController::within_budget(&state, pass(&state));
                tokio::pin!(budgeted);
                let backend = tokio::select! {
                    () = &mut budgeted => panic!("the pass never reached COMMIT"),
                    backend = lock_waiter(&pool, "COMMIT") => backend,
                };
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(PASS_BUDGET_SECONDS)).await;
                let ended = poll!(&mut budgeted);
                tokio::time::resume();
                assert!(ended.is_ready(), "the budget ends the pass in COMMIT");
                backend
            };
            if lands {
                barrier.rollback().await.unwrap();
                let landed = async {
                    while status().await != DiversionStatus::Active {
                        tokio::task::yield_now().await;
                    }
                };
                let landed = tokio::time::timeout(Duration::from_secs(5), landed);
                landed.await.expect("the sent COMMIT lands");
            } else {
                terminate(&pool, backend).await;
                barrier.rollback().await.unwrap();
                assert_eq!(status().await, DiversionStatus::Pending);
            }
            assert_eq!(fake.rows.lock().unwrap().len(), 1, "the add is applied");

            pass(&state).await.unwrap();
            assert_eq!(
                status().await,
                DiversionStatus::Withdrawing,
                "lands {lands}"
            );
            assert!(fake.rows.lock().unwrap().is_empty(), "lands {lands}");
            skip(u64::from(WINDOW_SECONDS) + 1).await;
            pass(&state).await.unwrap();
            assert_eq!(status().await, DiversionStatus::Withdrawn, "lands {lands}");
            assert_eq!(fake.added.lock().unwrap().len(), 1, "lands {lands}");
            assert_eq!(fake.renewals.load(SeqCst), 0, "lands {lands}");
        }
    }

    /// Losing the connection in COMMIT leaves the admission unknown. That is
    /// not `Standby`, which would say nothing was stored, also if the turn ended.
    #[tokio::test]
    async fn an_admission_lost_in_commit_is_unknown_and_latches() {
        let (_container, pool) = postgres().await;
        hold_commits(&pool, "INSERT", "pending").await;
        let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(pool.clone()));
        let fake = Arc::new(Fake::new(repo.clone()));
        let state = state_on(OperationMode::Enforced, repo, fake.clone()).await;
        let request = confirmed(&state, "a", 20).await;
        ready(&state).await;
        let _barrier = hold(&pool).await;
        let admission = state.scrubber.create(&state, &request, "admin");
        tokio::pin!(admission);
        let backend = tokio::select! {
            done = &mut admission => panic!("the admission never reached COMMIT: {done:?}"),
            backend = lock_waiter(&pool, "COMMIT") => backend,
        };
        end(&state, true)();
        terminate(&pool, backend).await;
        let outcome = admission.await;
        assert!(
            matches!(outcome, Err(PrefixdError::Database(_))),
            "{outcome:?}"
        );
        let reason = latched(&state).await;
        assert_eq!(reason.as_deref(), Some("durable admission outcome unknown"));
        assert_eq!(fake.writes.load(SeqCst), 0);
    }
}

/// A lost COMMIT reply of the withdrawal saved for a row that lost its
/// authorization may have stored that row. The turn stops: no later save,
/// speaker call or broadcast, in a pass or in the create that admitted it.
#[tokio::test]
async fn a_lost_withdrawal_commit_stops_the_turn() {
    let lost: fn() -> Box<dyn FnOnce() -> Result<()> + Send> =
        || Box::new(|| Err(PrefixdError::Database(sqlx::Error::Protocol("lost".into()))));

    let setup = fixture(OperationMode::Enforced).await;
    let (state, repo, fake) = &setup;
    ready(state).await;
    two_rows(&setup, "scrubber_withdraw_requested").await;
    *repo.after_diversion_commit.lock().unwrap() = Some(("scrubber_withdraw_requested", lost()));
    let writes = fake.writes.load(SeqCst);
    let written = audits(repo).await + 1;
    let mut feed = state.ws_broadcast.subscribe();
    let outcome = pass(state).await;
    assert!(
        matches!(outcome, Err(PrefixdError::WithdrawalCommitUnknown(_))),
        "pass: {outcome:?}"
    );
    assert_eq!(audits(repo).await, written, "pass: a later save ran");
    assert_eq!(fake.writes.load(SeqCst), writes, "pass: speaker called");
    assert_eq!(told(&mut feed), 0, "pass");
    let reason = latched(state).await;
    assert_eq!(reason.as_deref(), Some("fixture"), "pass");

    // The victim is safelisted once the admission is stored. The create keeps
    // its unknown-outcome answer rather than a withdrawal's.
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let request = confirmed(&state, "a", 20).await;
    let listed = repo.clone();
    *repo.after_admission.lock().unwrap() = Some(Box::new(move || {
        let entry = listed.insert_safelist("203.0.113.20/32", "op", None);
        entry.now_or_never().unwrap().unwrap();
    }));
    *repo.after_diversion_commit.lock().unwrap() = Some(("scrubber_withdraw_requested", lost()));
    let mut feed = state.ws_broadcast.subscribe();
    let outcome = state.scrubber.create(&state, &request, "admin").await;
    assert!(
        matches!(outcome, Err(PrefixdError::Database(_))),
        "create: {outcome:?}"
    );
    assert_eq!(audits(&repo).await, 2, "create: a later save ran");
    assert_eq!(fake.writes.load(SeqCst), 0, "create: speaker called");
    assert_eq!(told(&mut feed), 0, "create");
    let reason = latched(&state).await;
    assert_eq!(
        reason.as_deref(),
        Some("durable diversion outcome unknown"),
        "create"
    );
}
