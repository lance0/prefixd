//! The same renewal against PostgreSQL: what commits between its reads and its
//! write wins, and a lost COMMIT is never reported as a decision.
use super::*;
use crate::db::turn_tests::{lock_waiter, postgres, while_waiting};
use crate::db::{DbBudget, Repository, RepositoryTrait};
use crate::error::ApiErrorCode;
use sqlx::PgPool;

/// One controller process on the shared database.
fn controller(pool: &PgPool, clock: Option<DateTime<Utc>>, books: &str) -> Arc<AppState> {
    let (f, _) = waiting(books, |_| {});
    let state = AppState::new(
        f.state.settings.clone(),
        crate::config::parse_yaml::<Inventory>(include_str!(
            "../../../../../configs/inventory.yaml"
        ))
        .map(|parsed| Inventory::new(parsed.customers))
        .unwrap(),
        Playbooks::from_yaml(books).unwrap(),
        Arc::new(Repository::new(pool.clone())),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    match clock {
        Some(now) => state.with_clock(Arc::new(ManualClock::new(now))).unwrap(),
        None => state,
    }
}

async fn send(
    state: &Arc<AppState>,
    id: &str,
    bps: i64,
    action: &str,
) -> Result<EventResponse, PrefixdError> {
    let mut input = sized_event(id, "a", Some(bps));
    input.action = action.into();
    let grant = crate::api::auth::SourceGrant::for_test("a");
    let answer = if action == "ban" {
        handle_ban(state.clone(), &grant, input).await
    } else {
        handle_unban(state.clone(), &grant, input).await
    };
    answer
        .map(|(_, crate::api::error::Json(response))| response)
        .map_err(|AppError(error)| error)
}

async fn row(state: &AppState, id: Uuid) -> Mitigation {
    state.repo.get_mitigation(id).await.unwrap().unwrap()
}

async fn event_of(state: &AppState, id: &str) -> AttackEvent {
    let found = state.repo.find_ban_event_by_external_id("a", id).await;
    found.unwrap().unwrap()
}

async fn reset(pool: &PgPool) {
    sqlx::raw_sql(
        "TRUNCATE mitigations, events, withdrawal_requests, signal_groups, safelist CASCADE",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Another controller process commits this change.
async fn change(case: &str, other: &Arc<AppState>, before: &Mitigation) {
    match case {
        "operator withdrawal" => {
            let request = crate::domain::WithdrawalRequest::new(
                before,
                false,
                "operator",
                "admin",
                "done".into(),
                true,
            )
            .unwrap();
            other.repo.begin_withdrawal(&request, None).await.unwrap();
        }
        "unban" => {
            let answer = send(other, "u1", 5, "unban").await.unwrap();
            assert_eq!(answer.status, "withdrawn");
        }
        "deferred unban" => {
            let answer = send(other, "u1", 5, "unban").await.unwrap();
            assert_eq!(answer.status, "unban_deferred");
        }
        "pause" => {
            let paused =
                other
                    .repo
                    .set_automation(&before.pop, true, "admin", Some("maintenance"), None);
            paused.await.unwrap();
        }
        "safelist" => {
            let entry = format!("{VICTIM}/32");
            let added = other.repo.insert_safelist(&entry, "admin", None);
            added.await.unwrap();
        }
        "operator extension" => {
            let mut longer = before.clone();
            longer.expires_at += Duration::seconds(3600);
            other.repo.update_mitigation(&longer).await.unwrap();
        }
        _ => {}
    }
}

/// Each writer is another controller process that commits while the renewal
/// waits for its first lock, after all of its reads.
#[tokio::test]
async fn a_change_committed_between_read_and_write_wins() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let no_hold = blackhole_books().replace("unban_hold_seconds: 30", "unban_hold_seconds: 0");
    let pop = controller(&pool, None, BOOKS).settings.pop.clone();
    for case in [
        "pause",
        "control",
        "operator withdrawal",
        "unban",
        "deferred unban",
        "expiry",
        "safelist",
        "operator extension",
    ] {
        reset(&pool).await;
        // The renewal shares this row's lock, so it must exist, and resumed.
        for paused in [true, false] {
            Repository::new(pool.clone())
                .set_automation(&pop, paused, "admin", Some("maintenance"), None)
                .await
                .unwrap();
        }
        let books = if case == "unban" {
            no_hold.clone()
        } else {
            blackhole_books()
        };
        // Behind the database clock, this controller still sees a live rule.
        let clock = (case == "expiry").then(|| Utc::now() - Duration::seconds(1000));
        let state = controller(&pool, clock, &books);
        let other = controller(&pool, None, &books);
        let earned = send(&state, "s1", 5, "ban").await.unwrap().mitigation_ids[0];
        let before = row(&state, earned).await;

        let mut barrier = pool.begin().await.unwrap();
        let (lock, waits) = if case == "pause" {
            // Pausing needs the control row, so the renewal waits earlier.
            (
                "LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE",
                "%FROM safelist%",
            )
        } else {
            (
                "SELECT 1 FROM automation_controls FOR UPDATE",
                "%FROM automation_controls%",
            )
        };
        sqlx::query(lock).execute(&mut *barrier).await.unwrap();
        let changed = std::cell::Cell::new(None);
        let meanwhile = async {
            change(case, &other, &before).await;
            changed.set(Some(row(&state, earned).await));
            barrier.commit().await.unwrap();
        };
        let answer = while_waiting(&pool, waits, send(&state, "l1", 5000, "ban"), meanwhile).await;
        let after = row(&state, earned).await;
        let event = event_of(&state, "l1").await.outcome;
        if case == "control" {
            assert_eq!(answer.unwrap().status, "extended");
            assert!(after.expires_at > before.expires_at);
            assert_eq!(event.outcome_mitigation_ids, [earned]);
            continue;
        }
        assert_eq!(Some(after), changed.take(), "{case}");
        assert!(event.outcome_mitigation_ids.is_empty(), "{case}");
        if case == "pause" {
            assert_eq!(answer.unwrap().status, "paused");
            assert_eq!(event.outcome, EventOutcome::Paused);
            continue;
        }
        let error = answer.unwrap_err();
        assert!(
            matches!(error, PrefixdError::BanAdmissionChanged),
            "{case}: {error}"
        );
        assert_eq!(event.outcome, EventOutcome::Failed, "{case}");
        // The resend decides again on what committed, here on the database's time.
        let resent = send(&other, "l1", 5000, "ban").await;
        let resent = resent.unwrap_or_else(|error| panic!("{case}: {error}"));
        let expected = match case {
            "operator extension" => "extended",
            _ => "awaiting_corroboration",
        };
        assert_eq!(resent.status, expected, "{case}");
        assert!(state.repo.count_active_global().await.unwrap() <= 1);
    }
}

/// The rule expires while the write waits for its row. `now()` is the start of
/// the transaction and would still accept it.
#[tokio::test]
async fn a_rule_that_expires_during_the_lock_wait_is_not_revived() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let state = controller(&pool, None, BOOKS);
    let earned = send(&state, "s1", 5, "ban").await.unwrap().mitigation_ids[0];
    let mut row_read = row(&state, earned).await;
    row_read.expires_at = Utc::now() + Duration::seconds(2);
    state.repo.update_mitigation(&row_read).await.unwrap();
    let before = row(&state, earned).await;
    let mut renewed = before.clone();
    renewed.expires_at += Duration::seconds(600);
    let event = event_of(&state, "s1").await.event_id;
    let actor = crate::observability::CreationActor::Operator("test".into());
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM mitigations FOR UPDATE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let write =
        state
            .repo
            .extend_mitigation_for_event(&before, &renewed, Some(event), &actor, None);
    let result = while_waiting(
        &pool,
        "%FROM mitigations WHERE mitigation_id%",
        write,
        async {
            loop {
                let ended: bool = sqlx::query_scalar("SELECT $1::timestamptz <= clock_timestamp()")
                    .bind(before.expires_at)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                if ended {
                    break;
                }
                tokio::task::yield_now().await;
            }
            barrier.commit().await.unwrap();
        },
    )
    .await;
    assert!(
        matches!(result, Err(PrefixdError::BanAdmissionChanged)),
        "{result:?}"
    );
    assert_eq!(row(&state, earned).await, before);
}

/// `small` is judged with its own half-life: old evidence that would still
/// carry it without decay, as `large` counts it, does not renew.
#[tokio::test]
async fn the_earning_playbook_uses_its_own_decay() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    for (half_life, status) in [(60, "awaiting_corroboration"), (0, "extended")] {
        reset(&pool).await;
        let gate = format!("min_sources: 1, confidence_decay_half_life_seconds: {half_life}}}");
        let books = blackhole_books().replace("min_sources: 1}", &gate);
        let state = controller(&pool, None, &books);
        send(&state, "s1", 5, "ban").await.unwrap();
        // Strong evidence opens the next window, then ages by ten minutes.
        assert_eq!(
            send(&state, "l1", 5000, "ban").await.unwrap().status,
            "extended"
        );
        sqlx::query(
            "UPDATE events SET ingested_at = ingested_at - interval '10 minutes'
             WHERE external_event_id = 'l1'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut weak = sized_event("l2", "a", Some(5000));
        weak.confidence = Some(0.2);
        let grant = crate::api::auth::SourceGrant::for_test("a");
        let (_, crate::api::error::Json(answer)) = handle_ban(state.clone(), &grant, weak)
            .await
            .map_err(|AppError(error)| error)
            .unwrap();
        assert_eq!(answer.status, status, "half-life {half_life}");
    }
}

/// A connection lost during COMMIT leaves the outcome unknown: the answer asks
/// for a resend, which renews once. A renewal that did commit answers the
/// resend as a duplicate, even when the final outcome was never written.
#[tokio::test]
async fn a_lost_commit_is_never_a_decision() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let state = controller(&pool, None, BOOKS);
    let earned = send(&state, "s1", 5, "ban").await.unwrap().mitigation_ids[0];
    let before = row(&state, earned).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_xact_lock(77282, 4401); RETURN NEW; END $$;
         CREATE CONSTRAINT TRIGGER hold_commit AFTER UPDATE ON mitigations
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_commit();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(77282, 4401)")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let answer = while_waiting(&pool, "COMMIT", send(&state, "l1", 5000, "ban"), async {
        let pid = lock_waiter(&pool, "COMMIT").await;
        sqlx::query("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .execute(&pool)
            .await
            .unwrap();
    })
    .await;
    barrier.rollback().await.unwrap();
    let error = answer.unwrap_err();
    assert!(matches!(error, PrefixdError::StorageUnavailable), "{error}");
    assert_eq!(row(&state, earned).await, before);
    let outcome = event_of(&state, "l1").await.outcome.outcome;
    assert_eq!(outcome, EventOutcome::Failed);

    let renewed = send(&state, "l1", 5000, "ban").await.unwrap();
    assert_eq!(renewed.status, "extended");
    let after = row(&state, earned).await;
    assert!(after.expires_at > before.expires_at);
    sqlx::query("UPDATE events SET outcome = NULL WHERE external_event_id = 'l1'")
        .execute(&pool)
        .await
        .unwrap();
    match send(&state, "l1", 5000, "ban").await.unwrap_err() {
        PrefixdError::DuplicateEvent { outcome, .. } => {
            assert_eq!(outcome.outcome_mitigation_ids, [earned]);
        }
        other => panic!("{other}"),
    }
    assert_eq!(row(&state, earned).await, after);
}

/// Another source's later extension ends the renewals, in SQL as in the mock.
#[tokio::test]
async fn the_last_event_must_be_from_the_same_source() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let state = controller(&pool, None, &blackhole_books());
    send(&state, "s1", 5, "ban").await.unwrap();
    let extended = send(&state, "s2", 5, "ban").await.unwrap();
    assert_eq!(extended.status, "extended");
    let grown = send(&state, "l1", 5000, "ban").await.unwrap();
    assert_eq!(grown.status, "extended");
    sqlx::query("UPDATE events SET source = 'b' WHERE external_event_id = 's2'")
        .execute(&pool)
        .await
        .unwrap();
    let grown = send(&state, "l2", 5000, "ban").await.unwrap();
    assert_eq!(grown.status, "awaiting_corroboration");
    // An unban still finds it.
    let pop = &state.settings.pop;
    let live = state
        .repo
        .list_live_by_victim_and_source(VICTIM, pop, "a", false)
        .await
        .unwrap();
    assert_eq!(live.len(), 1);
}

#[tokio::test]
async fn an_operator_extension_does_not_reopen_a_resolved_episode() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    assert_a_resolved_rule_is_not_renewed(&controller(&pool, None, BOOKS)).await;
}

/// The SQL copy of the vector rule agrees with the one unbans use.
#[tokio::test]
async fn sql_and_unbans_agree_on_every_vector_pair() {
    use AttackVector::*;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let state = controller(&pool, None, BOOKS);
    send(&state, "s1", 5, "ban").await.unwrap();
    let all = [
        UdpFlood,
        SynFlood,
        AckFlood,
        IcmpFlood,
        UdpAmplification,
        Unknown,
    ];
    for last in all {
        for rule in all {
            for (update, vector) in [
                ("UPDATE events SET vector = $1", last),
                ("UPDATE mitigations SET vector = $1", rule),
            ] {
                sqlx::query(update)
                    .bind(vector.as_str())
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            let pop = &state.settings.pop;
            let live = state
                .repo
                .list_live_by_victim_and_source(VICTIM, pop, "a", true)
                .await
                .unwrap();
            assert_eq!(live.len() == 1, last.unban_selects(rule), "{last} {rule}");
        }
    }
}

/// The candidate read counts against the ban's database budget, so a locked
/// table cannot hold the lifecycle mutex.
#[tokio::test]
async fn the_candidate_read_ends_with_the_budget() {
    let (_container, pool) = postgres().await;
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let now = tokio::time::Instant::now();
    let limit = std::time::Duration::from_millis(500);
    let budget = DbBudget::new(Some(now..now + limit), std::time::Duration::ZERO);
    let repo = Arc::new(Repository::new(pool.clone()))
        .for_lifecycle(budget)
        .unwrap();
    let read = repo.list_live_by_victim_and_source(VICTIM, "pop", "a", false);
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .expect("the read is bounded");
    assert!(
        matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
        "{result:?}"
    );
    barrier.rollback().await.unwrap();
}

/// So does the group read of a renewal after a refusal.
#[tokio::test]
async fn the_group_read_ends_with_the_budget() {
    let (_container, pool) = postgres().await;
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE signal_groups IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let now = tokio::time::Instant::now();
    let limit = std::time::Duration::from_millis(500);
    let budget = DbBudget::new(Some(now..now + limit), std::time::Duration::ZERO);
    let repo = Arc::new(Repository::new(pool.clone()))
        .for_lifecycle(budget)
        .unwrap();
    let read = repo.find_open_group(VICTIM, "udp_flood");
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .expect("the read is bounded");
    assert!(
        matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
        "{result:?}"
    );
    barrier.rollback().await.unwrap();
}

/// The renewal after a refusal has the same barrier: what commits between its
/// reads and its write wins, and the refusal is answered as if nothing was tried.
#[tokio::test]
async fn a_change_committed_during_a_refusal_wins() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let books = refused::discard_books();
    for case in [
        "pause",
        "control",
        "operator withdrawal",
        "unban",
        "deferred unban",
        "expiry",
        "safelist",
        "operator extension",
    ] {
        reset(&pool).await;
        let clock = (case == "expiry").then(|| Utc::now() - Duration::seconds(1000));
        let books = match case {
            "unban" => books.replace("unban_hold_seconds: 30", "unban_hold_seconds: 0"),
            _ => books.clone(),
        };
        let state = controller(&pool, clock, &books);
        let other = controller(&pool, None, &books);
        for paused in [true, false] {
            let pop = &state.settings.pop;
            let set = state
                .repo
                .set_automation(pop, paused, "admin", Some("test"), None);
            set.await.unwrap();
        }
        let earned = send(&state, "s1", 5, "ban").await.unwrap().mitigation_ids[0];
        let before = row(&state, earned).await;
        let mut barrier = pool.begin().await.unwrap();
        let (lock, waits) = if case == "pause" {
            (
                "LOCK TABLE safelist IN ACCESS EXCLUSIVE MODE",
                "%FROM safelist%",
            )
        } else {
            (
                "SELECT 1 FROM automation_controls FOR UPDATE",
                "%FROM automation_controls%",
            )
        };
        sqlx::query(lock).execute(&mut *barrier).await.unwrap();
        let changed = std::cell::Cell::new(None);
        let meanwhile = async {
            change(case, &other, &before).await;
            changed.set(Some(row(&state, earned).await));
            barrier.commit().await.unwrap();
        };
        let answer = while_waiting(&pool, waits, send(&state, "l1", 5000, "ban"), meanwhile).await;
        let error = answer.unwrap_err();
        assert_eq!(
            error.code(),
            ApiErrorCode::DestinationPortsRequired,
            "{case}"
        );
        let renewed = matches!(error, PrefixdError::RefusedAndRenewed { .. });
        let after = row(&state, earned).await;
        assert_eq!(renewed, case == "control", "{case}");
        if renewed {
            assert!(after.expires_at > before.expires_at);
            assert_eq!(after.last_event_id, before.last_event_id);
        } else {
            assert_eq!(Some(after), changed.take(), "{case}");
        }
        let stored = state.repo.find_ban_event_by_external_id("a", "l1").await;
        assert!(stored.unwrap().is_none(), "{case}");
    }
}

/// With correlation on, the gate is read from the open group and the cached
/// signals in SQL, and neither changes.
#[tokio::test]
async fn a_refusal_reads_the_group_and_leaves_it() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    refused::assert_evidence_is_read_and_not_changed(|books| controller(&pool, None, books)).await;
}
