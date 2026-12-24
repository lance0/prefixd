//! Add to Safelist: separate POPs share an entry, not a lifecycle mutex.
use super::*;
use crate::domain::MitigationStatus;
use crate::observability::metrics::METRICS_TEST_LOCK;

#[derive(Clone, Copy)]
enum Order {
    InvisibleInsert,
    SavedWithdrawal,
    UpsertFirst,
    DeleteFirst,
}

async fn race(order: Order) {
    use Order::*;
    let (_database, pool) = crate::db::turn_tests::postgres().await;
    let db = Db::Postgres(pool.clone());
    let owner = World::new(&db, |s| {
        s.blackhole.enabled = true;
        s.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
        s.blackhole.detector_sources = vec![FNM.into()];
    });
    let peer = World::new(&db, |s| s.pop = "ams1".into());
    owner.state.playbooks.write().await.value =
        Playbooks::from_yaml(&PLAYBOOKS.replace("police, rate_bps: 5000000", "blackhole")).unwrap();
    let (status, body) = owner.event(ban("covered")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id = body["mitigation_id"].clone();
    assert_eq!(
        owner.attack("covered").await.unwrap().coverage(),
        AttackCoverage::All
    );
    let repo = &owner.state.repo;
    let prefix = format!("{VICTIM}/32");
    if matches!(order, UpsertFirst | DeleteFirst) {
        // Model an exemption that raced the original ban at another POP:
        // the entry exists but this newly committed attack has no stored end.
        sqlx::query("INSERT INTO safelist (prefix, added_at, added_by) VALUES ($1, now(), 'peer')")
            .bind(&prefix)
            .execute(&pool)
            .await
            .unwrap();
    }

    let mut blocker = pool.begin().await.unwrap();
    if matches!(order, SavedWithdrawal) {
        owner.speaker.block_deletes.store(true, SeqCst);
    } else {
        // Stop the first writer after changing the row but before publication.
        Db::sql(
            &pool,
            "CREATE FUNCTION hold_entry() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN PERFORM pg_advisory_xact_lock(743, 51); RETURN NULL; END $$;
                CREATE CONSTRAINT TRIGGER hold_entry AFTER INSERT OR UPDATE OR DELETE ON safelist
                    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_entry();",
        )
        .await;
        sqlx::query("SELECT pg_advisory_xact_lock(743, 51)")
            .execute(&mut *blocker)
            .await
            .unwrap();
    }
    let path = format!("/v1/safelist/{prefix}");
    let add = owner.call("POST", "/v1/safelist", json!({"prefix":prefix}));
    let delete = peer.call("DELETE", &path, Value::Null);
    tokio::pin!(add, delete);
    let (added, removed) = match order {
        SavedWithdrawal => {
            tokio::select! {
                _ = owner.speaker.delete_entered.notified() => {}
                early = &mut add => panic!("add returned before speaker delete: {early:?}"),
            }
            assert!(repo.is_safelisted(VICTIM).await.unwrap());
            let pending = repo.pending_withdrawals(None).await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(json!(pending[0].mitigation_id), id);
            let removed = delete.await;
            assert!(!repo.is_safelisted(VICTIM).await.unwrap());
            assert_eq!(
                repo.pending_withdrawals(None).await.unwrap()[0].operation_id,
                pending[0].operation_id
            );
            owner.speaker.release_delete.notify_one();
            (add.await, removed)
        }
        InvisibleInsert => {
            tokio::select! {
                _ = lock_waiter(&pool, "COMMIT%") => {}
                early = &mut add => panic!("expected uncommitted insert: {early:?}"),
            }
            let removed = delete.await;
            assert!(!repo.is_safelisted(VICTIM).await.unwrap());
            assert_eq!(owner.ended_by("covered").await, None);
            assert_eq!(owner.speaker.all_deletes(), 0);
            blocker.rollback().await.unwrap();
            (add.await, removed)
        }
        UpsertFirst | DeleteFirst => {
            let delete_first = matches!(order, DeleteFirst);
            let (first, second, sql) = if delete_first {
                (&mut delete, &mut add, "%INSERT INTO safelist%")
            } else {
                (&mut add, &mut delete, "%DELETE FROM safelist%")
            };
            tokio::select! {
                _ = lock_waiter(&pool, "COMMIT%") => {}
                early = first => panic!("expected first writer at commit: {early:?}"),
            }
            tokio::select! {
                _ = lock_waiter(&pool, sql) => {}
                early = second => panic!("expected row lock contention: {early:?}"),
            }
            blocker.rollback().await.unwrap();
            tokio::join!(add, delete)
        }
    };
    let missed = matches!(order, InvisibleInsert);
    assert_eq!(
        removed.0,
        if missed {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::NO_CONTENT
        },
        "{removed:?}"
    );
    assert_eq!(added.0, StatusCode::CREATED, "{added:?}");
    assert_eq!(added.1["withdrawn_mitigation_ids"], json!([id]));
    assert!(added.1.get("withdrawal_error").is_none(), "{added:?}");
    assert_eq!(
        repo.is_safelisted(VICTIM).await.unwrap(),
        missed || matches!(order, DeleteFirst)
    );
    let audits: (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE action = 'safelist_add'),
        count(*) FILTER (WHERE action = 'safelist_remove') FROM audit_log",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, (1, i64::from(!missed)));
    let attack = owner.attack("covered").await.unwrap();
    assert_eq!(attack.ended_by.as_deref(), Some("safelist"));
    assert_eq!((attack.rules_linked, attack.rules_live), (1, 0));
    assert_eq!(owner.rules().await[0].status, MitigationStatus::Withdrawn);
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    assert_eq!(owner.speaker.all_deletes(), 1);
    assert!(owner.speaker.routes().await.is_empty());
}

/// No row to lock: a 404 can precede the insert commit. A later 204 cannot
/// cancel the withdrawal the adding POP has already saved.
#[tokio::test]
async fn delete_sees_only_a_committed_safelist_insert() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    race(Order::InvisibleInsert).await;
    race(Order::SavedWithdrawal).await;
}

/// Existing row: the last writer decides the exemption, not the attack end.
#[tokio::test]
async fn safelist_row_lock_orders_both_writers_across_pops() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    race(Order::UpsertFirst).await;
    race(Order::DeleteFirst).await;
}
