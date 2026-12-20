//! A scrubber request or pass is one controller turn. Once it ended, also when
//! this controller holds the fence again, it answers `Standby` and nothing
//! follows: no speaker call, no write and no broadcast.
use super::*;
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

/// Diversion updates sent since the last call.
fn told(feed: &mut Receiver<WsMessage>) -> usize {
    std::iter::from_fn(|| feed.try_recv().ok())
        .filter(|message| matches!(message, WsMessage::DiversionUpdated { .. }))
        .count()
}

async fn latched(state: &AppState) -> Option<String> {
    let runtime = state.scrubber.runtime.lock().await;
    runtime.profiles["a"].latch_reason.clone()
}

async fn pass(state: &AppState) -> Result<()> {
    state
        .scrubber
        .pass(state, vec![], Instant::now() + EXPORT_BUDGET)
        .await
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
                    matches!(outcome, Err(PrefixdError::Standby)),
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
                matches!(outcome, Some(Err(PrefixdError::Standby))),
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
                matches!(outcome, Err(PrefixdError::Standby)),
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
                    matches!(error, PrefixdError::Standby),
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
                matches!(outcome, Err(PrefixdError::Standby)),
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

/// The turn ends while the pass waits for the lifecycle lock. It then writes no
/// readiness change; the control writes one.
#[tokio::test]
async fn a_pass_that_waited_out_its_turn_writes_nothing() {
    for lost in [false, true] {
        let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
        ready(&state).await;
        let id = "a".to_string();
        let unknown = PrefixdError::Internal("no report".into());
        let guard = state.mitigation_lock.lock().await;
        let running = state.scrubber.pass(
            &state,
            vec![(&id, Err(unknown))],
            Instant::now() + EXPORT_BUDGET,
        );
        tokio::pin!(running);
        assert!(poll!(&mut running).is_pending());
        if lost {
            end(&state, true)();
        }
        drop(guard);
        let outcome = running.await;
        assert_eq!(
            matches!(outcome, Err(PrefixdError::Standby)),
            lost,
            "{outcome:?}"
        );
        assert_eq!(audits(&repo).await, usize::from(!lost));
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
            matches!(outcome, Err(PrefixdError::Standby)),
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
                matches!(outcome, Err(PrefixdError::Standby)),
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

/// When a row's save fails and the turn has ended, the pass stops: it neither
/// calls the speaker, writes nor broadcasts for any row. That holds for a save
/// refused before COMMIT and for a storage error, whose row may be stored. In a
/// live turn a storage error concerns its own row alone.
#[tokio::test]
async fn a_failed_save_in_an_ended_turn_stops_the_pass_for_every_row() {
    for (action, skipped) in SAVES {
        for storage in [false, true] {
            for ended in [None, Some(false), Some(true)] {
                if ended.is_none() && !storage {
                    continue;
                }
                let case = format!("{action} {skipped}, storage {storage}, ended {ended:?}");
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
                *repo.before_diversion_commit.lock().unwrap() = Some((
                    action,
                    if skipped == 0 {
                        fail
                    } else {
                        let repo = repo.clone();
                        Box::new(move || {
                            *repo.before_diversion_commit.lock().unwrap() = Some((action, fail));
                            Ok(())
                        })
                    },
                ));
                let windows = if action == "scrubber_observed_local" {
                    2
                } else {
                    0
                };
                let written = audits(repo).await + windows + skipped;
                let mut feed = state.ws_broadcast.subscribe();
                let outcome = pass(state).await;
                assert_ne!(calls.load(SeqCst), usize::MAX, "{case}: no such save");
                if ended.is_some() {
                    assert!(
                        matches!(outcome, Err(PrefixdError::Standby)),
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
        ("first withdrawal", 1),
        ("final withdrawal", 2),
        ("pass", 4),
        ("renewing pass", 5),
        // Its only call is its last step: nothing is left to refuse after it.
        ("draining pass", 0),
    ] {
        // `None` is the read of the rows, before any speaker call.
        for call in std::iter::once(None).chain((0..calls).map(Some)) {
            for fails in [false, true] {
                if call.is_none() && (!op.ends_with("pass") || fails) {
                    continue;
                }
                let case = format!("{op}, call {call:?}, fails {fails}");
                let (state, repo, fake) = fixture(OperationMode::Enforced).await;
                ready(&state).await;
                let request = confirmed(&state, "a", 20).await;
                let mut id = Uuid::nil();
                if op != "create" {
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
                let mut feed = state.ws_broadcast.subscribe();
                let seen = Arc::new(StdMutex::new(None));
                let (end, record) = (end(&state, true), seen.clone());
                let (speaker, saved) = (fake.clone(), repo.clone());
                let hook = move || {
                    end();
                    let audits = audits(&saved).now_or_never().unwrap();
                    *record.lock().unwrap() = Some((speaker.writes.load(SeqCst), audits));
                    if fails {
                        return Err(PrefixdError::Internal("unknown outcome".into()));
                    }
                    Ok(())
                };
                match call {
                    Some(call) => *fake.on_call.lock().unwrap() = Some((call, Box::new(hook))),
                    None => {
                        let hook = Box::new(move || hook().unwrap());
                        *repo.on_diversion_read.lock().unwrap() = Some(hook);
                    }
                }
                let outcome = match op {
                    "create" => {
                        let created = state.scrubber.create(&state, &request, "admin").await;
                        created.map(|_| ())
                    }
                    "pass" | "renewing pass" | "draining pass" => pass(&state).await,
                    _ => withdraw().await.map(|_| ()),
                };
                let seen = seen.lock().unwrap().take();
                assert!(seen.is_some(), "{case}: no such call");
                assert!(
                    matches!(outcome, Err(PrefixdError::Standby)),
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

/// A profile is armed only by the turn that proved it: one that ended in the
/// inventory read opens no window, and one that ended after that arms nothing.
#[tokio::test]
async fn an_ended_turn_arms_no_profile() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let report = axum::routing::get(async || {
        axum::Json(serde_json::json!({
            "profile": "a", "revision": "fixture-v1", "policy_binding": "fixture-policy-v1",
            "observed_at": Utc::now(), "valid_until": Utc::now() + chrono::Duration::seconds(8),
            "process_ready": true, "filters_ready": true, "target_reachable": true,
            "capacity_available": true, "canary_passed": true, "export_isolated": true,
        }))
    });
    let router = axum::Router::new().route("/readiness", report);
    let server = tokio::spawn(axum::serve(listener, router).into_future());
    for (ends_in, windows) in [(Some(0), 0), (Some(1), 1), (None, 1)] {
        let (mut state, _repo, fake) = fixture(OperationMode::Enforced).await;
        let inner = Arc::get_mut(&mut state).unwrap();
        inner.scrubber.client = Some(reqwest::Client::new());
        inner.settings.scrubber.profiles[0].readiness_url = format!("http://{address}/readiness");
        ready(&state).await;
        let mut runtime = state.scrubber.runtime.lock().await;
        runtime.profiles.get_mut("a").unwrap().latch("fixture");
        drop(runtime);
        if let Some(call) = ends_in {
            let end = end(&state, true);
            let hook = Box::new(move || {
                end();
                Ok(())
            });
            *fake.on_call.lock().unwrap() = Some((call, hook));
        }
        let outcome = state.scrubber.arm(&state, "a", "fixture-v1", "admin").await;
        match ends_in {
            Some(_) => assert!(matches!(outcome, Err(PrefixdError::Standby)), "{outcome:?}"),
            None => outcome.unwrap(),
        }
        assert_eq!(fake.writes.load(SeqCst), windows, "{ends_in:?}");
        let armed = state.scrubber.profiles().await["a"].armed;
        assert_eq!(armed, ends_in.is_none(), "{ends_in:?}");
    }
    server.abort();
}

#[cfg(feature = "test-utils")]
mod commit {
    use super::*;
    use crate::db::Repository;
    use crate::db::turn_tests::{lock_waiter, postgres};

    /// Blocks the COMMIT of rows that match `when` on this advisory lock.
    async fn hold_commits(pool: &sqlx::PgPool, event: &str, when: &str) {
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

    async fn hold(pool: &sqlx::PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut barrier = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(4106, 2)")
            .execute(&mut *barrier)
            .await
            .unwrap();
        barrier
    }

    async fn terminate(pool: &sqlx::PgPool, backend: i32) {
        sqlx::query("SELECT pg_terminate_backend($1)")
            .bind(backend)
            .execute(pool)
            .await
            .unwrap();
        let gone = async {
            while sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)",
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

    async fn skip(seconds: u64) {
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
