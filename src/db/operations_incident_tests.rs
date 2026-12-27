//! Durable operations incidents against PostgreSQL.
use super::turn_tests::postgres;
use super::*;
use crate::domain::{
    CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE, CAUSE_RECONCILIATION_FAILING,
    CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING, OperationsIncidentKind,
};
use crate::error::PrefixdError;
use crate::fence::ControllerFence;
use jiff::SignedDuration;
use uuid::Uuid;

fn causes(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

async fn router_peers(
    repo: &Repository,
    pop: &str,
    target_id: Uuid,
) -> Vec<crate::domain::RouterSessionPeer> {
    repo.operations_state(pop, Some(target_id))
        .await
        .unwrap()
        .1
        .unwrap()
}

#[tokio::test]
async fn operations_incident_is_unique_per_pop_and_updates_causes() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let first = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_WITHDRAWAL_PENDING, CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(first.opened && !first.updated);
    assert_eq!(first.incident.kind, OperationsIncidentKind::Controller);
    assert_eq!(
        first.incident.causes,
        [
            CAUSE_SPEAKER_OBSERVATION.to_string(),
            CAUSE_WITHDRAWAL_PENDING.to_string()
        ]
    );
    let same = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_WITHDRAWAL_PENDING, CAUSE_SPEAKER_OBSERVATION]),
            Some((first.incident.incident_id, first.incident.causes.as_slice())),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!same.opened && !same.updated);
    assert_eq!(same.incident.incident_id, first.incident.incident_id);
    let joined = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_RECONCILIATION_FAILING]),
            Some((first.incident.incident_id, first.incident.causes.as_slice())),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!joined.opened && joined.updated);
    assert_eq!(joined.incident.incident_id, first.incident.incident_id);
    assert_eq!(joined.incident.causes, [CAUSE_RECONCILIATION_FAILING]);
    let other = repo
        .record_operations_degraded(
            "pop-b",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(other.opened);
    assert_ne!(other.incident.incident_id, first.incident.incident_id);
    assert!(
        repo.record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&["bogus"]),
            None,
            None,
            None,
        )
        .await
        .is_err()
    );
    // Detector cause is rejected on controller class and vice versa.
    assert!(
        repo.record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_DETECTOR_SILENT]),
            None,
            None,
            None,
        )
        .await
        .is_err()
    );
    assert!(
        repo.record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Detector,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .await
        .is_err()
    );
    // A second class (detector) opens its own row on the same POP.
    let detector = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Detector,
            &causes(&[CAUSE_DETECTOR_SILENT]),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(detector.opened);
    assert_eq!(detector.incident.kind, OperationsIncidentKind::Detector);
    assert_ne!(detector.incident.incident_id, first.incident.incident_id);
    let open = repo.open_operations_incidents("pop-a").await.unwrap();
    assert_eq!(open.len(), 2);
    assert_eq!(open[0].kind, OperationsIncidentKind::Controller);
    assert_eq!(open[1].kind, OperationsIncidentKind::Detector);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM operations_incidents WHERE pop = 'pop-a' AND resolved_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 2);
    // Cross-class resolve does not touch the other class's row.
    assert!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            detector.incident.incident_id,
            &detector.incident.causes,
            None,
            None,
        )
        .await
        .unwrap()
        .is_none()
    );
    // Updating detector causes keeps the same incident_id.
    let det_updated = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Detector,
            &causes(&[CAUSE_DETECTOR_SILENT, CAUSE_DETECTOR_TRAFFIC_STALE]),
            Some((
                detector.incident.incident_id,
                detector.incident.causes.as_slice(),
            )),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(det_updated.updated && !det_updated.opened);
    assert_eq!(
        det_updated.incident.incident_id,
        detector.incident.incident_id
    );
}

#[tokio::test]
async fn operations_incident_resolve_guards_id_and_reopens() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool);
    let first = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    let resolved = repo
        .resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            first.incident_id,
            &first.causes,
            None,
            None,
        )
        .await
        .unwrap()
        .expect("first incident resolves");
    assert_eq!(resolved.incident_id, first.incident_id);
    assert!(resolved.resolved_at.is_some());
    assert!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            first.incident_id,
            &first.causes,
            None,
            None,
        )
        .await
        .unwrap()
        .is_none(),
        "a resolved episode resolves only once"
    );
    let second = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_RECONCILIATION_FAILING]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    assert_ne!(second.incident_id, first.incident_id);
    assert!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            first.incident_id,
            &first.causes,
            None,
            None,
        )
        .await
        .unwrap()
        .is_none(),
        "a stale episode id cannot resolve the newer incident"
    );
    let still_open = repo.open_operations_incidents("pop-a").await.unwrap();
    assert_eq!(still_open.len(), 1);
    assert_eq!(still_open[0].incident_id, second.incident_id);
    assert!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            second.incident_id,
            &second.causes,
            None,
            None,
        )
        .await
        .unwrap()
        .is_some()
    );
}

#[tokio::test]
async fn operations_incident_writes_respect_fence_and_retention() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let stale = (&fence, epoch);
    fence.set(false);
    fence.set(true);
    assert!(matches!(
        repo.record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            Some(stale),
            None,
        )
        .await,
        Err(PrefixdError::FenceLost)
    ));
    let incident = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            Some((&fence, fence.epoch().unwrap())),
            None,
        )
        .await
        .unwrap()
        .incident;
    assert!(matches!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            incident.incident_id,
            &incident.causes,
            Some(stale),
            None
        )
        .await,
        Err(PrefixdError::FenceLost)
    ));
    assert_eq!(
        repo.open_operations_incidents("pop-a").await.unwrap().len(),
        1
    );
    let current = (&fence, fence.epoch().unwrap());
    repo.resolve_operations_incident(
        "pop-a",
        OperationsIncidentKind::Controller,
        incident.incident_id,
        &incident.causes,
        Some(current),
        None,
    )
    .await
    .unwrap();
    let old = repo
        .record_operations_degraded(
            "pop-old",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    repo.resolve_operations_incident(
        "pop-old",
        OperationsIncidentKind::Controller,
        old.incident_id,
        &old.causes,
        None,
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE operations_incidents SET opened_at = now() - interval '32 days', updated_at = now() - interval '31 days', resolved_at = now() - interval '31 days' WHERE incident_id = $1")
        .bind(old.incident_id)
        .execute(&pool)
        .await
        .unwrap();
    let fresh = repo
        .record_operations_degraded(
            "pop-old",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_WITHDRAWAL_PENDING]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    repo.resolve_operations_incident(
        "pop-old",
        OperationsIncidentKind::Controller,
        fresh.incident_id,
        &fresh.causes,
        None,
        None,
    )
    .await
    .unwrap();
    // Another POP's old resolved row belongs to that POP's controller.
    let foreign = repo
        .record_operations_degraded(
            "pop-other",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_WITHDRAWAL_PENDING]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    repo.resolve_operations_incident(
        "pop-other",
        OperationsIncidentKind::Controller,
        foreign.incident_id,
        &foreign.causes,
        None,
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE operations_incidents SET opened_at = now() - interval '32 days', updated_at = now() - interval '31 days', resolved_at = now() - interval '31 days' WHERE incident_id = $1")
        .bind(foreign.incident_id)
        .execute(&pool)
        .await
        .unwrap();
    let cutoff = jiff::Timestamp::now() - SignedDuration::from_hours(24 * 30);
    assert!(matches!(
        repo.delete_resolved_operations_incidents("pop-old", cutoff, 10, Some(stale), None)
            .await,
        Err(PrefixdError::FenceLost)
    ));
    let deleted = repo
        .delete_resolved_operations_incidents("pop-old", cutoff, 10, None, None)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    let remaining: Vec<Uuid> =
        sqlx::query_scalar("SELECT incident_id FROM operations_incidents ORDER BY incident_id")
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut expected = vec![incident.incident_id, fresh.incident_id, foreign.incident_id];
    expected.sort();
    assert_eq!(remaining, expected);
}

/// A separate session holds one `(pop, kind)` incident lock, so both writers
/// are proven to overlap before either can commit.
async fn hold_incident_lock(
    pool: &PgPool,
    pop: &str,
    kind: OperationsIncidentKind,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("prefixd:operations:{pop}:{}", kind.as_str()))
        .execute(&mut *holder)
        .await
        .unwrap();
    holder
}

/// Waits until `count` sessions are blocked by the lock holder.
async fn blocked_by(pool: &PgPool, holder: i32, count: i64) {
    let waiting = async {
        loop {
            let blocked: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) AND datname = current_database()",
            )
            .bind(holder)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked == count {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_millis(900), waiting)
        .await
        .expect("the writers wait for the incident lock");
}

#[tokio::test]
async fn operations_incident_concurrent_open_yields_one_row() {
    let (_container, pool) = postgres().await;
    let a = Repository::new(pool.clone());
    let b = Repository::new(pool.clone());
    let speaker = causes(&[CAUSE_SPEAKER_OBSERVATION]);
    let withdrawal = causes(&[CAUSE_WITHDRAWAL_PENDING]);
    let mut holder = hold_incident_lock(&pool, "pop-a", OperationsIncidentKind::Controller).await;
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    let writers = async {
        tokio::join!(
            a.record_operations_degraded(
                "pop-a",
                OperationsIncidentKind::Controller,
                &speaker,
                None,
                None,
                None,
            ),
            b.record_operations_degraded(
                "pop-a",
                OperationsIncidentKind::Controller,
                &withdrawal,
                None,
                None,
                None,
            ),
        )
    };
    let release = async {
        blocked_by(&pool, holder_pid, 2).await;
        holder.rollback().await.unwrap();
    };
    let ((left, right), ()) = tokio::join!(writers, release);
    let left = left.unwrap();
    let right = right.unwrap();
    assert_eq!(u8::from(left.opened) + u8::from(right.opened), 1);
    assert_eq!(left.incident.incident_id, right.incident.incident_id);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM operations_incidents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}

#[tokio::test]
async fn operations_incident_write_never_takes_the_last_pool_slot() {
    use futures_util::FutureExt;
    let (_container, pool) = postgres().await;
    let small = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let repo = Repository::new(small.clone());
    let lifecycle = small.acquire().await.unwrap();
    // It fails on its first poll: it never queues for a connection.
    let attempt = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .now_or_never()
        .expect("the write must not wait for the pool");
    assert!(
        matches!(
            attempt,
            Err(PrefixdError::Database(sqlx::Error::PoolTimedOut))
        ),
        "{attempt:?}"
    );
    drop(lifecycle);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM operations_incidents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn operations_incident_stop_abandons_preparation_and_commits_nothing() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let incident = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let mut holder = hold_incident_lock(&pool, "pop-a", OperationsIncidentKind::Controller).await;
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    // The resolve waits on the incident lock, then shutdown begins.
    let resolve = repo.resolve_operations_incident(
        "pop-a",
        OperationsIncidentKind::Controller,
        incident.incident_id,
        &incident.causes,
        None,
        Some(&stop),
    );
    let drain = async {
        blocked_by(&pool, holder_pid, 1).await;
        stop_tx.send_replace(true);
    };
    let (resolved, ()) = tokio::join!(resolve, drain);
    assert!(
        matches!(resolved, Err(PrefixdError::ShuttingDown)),
        "{resolved:?}"
    );
    holder.rollback().await.unwrap();
    // Once stopped, no write is sent at all.
    assert!(matches!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            incident.incident_id,
            &incident.causes,
            None,
            Some(&stop)
        )
        .await,
        Err(PrefixdError::ShuttingDown)
    ));
    let open = repo.open_operations_incidents("pop-a").await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].incident_id, incident.incident_id);
}

#[tokio::test]
async fn operations_incident_stop_after_preparation_sends_no_commit() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    // Shutdown begins as preparation's last step, after the write is ready.
    let written = repo
        .incident_write(None, Some(&stop), async |tx| {
            sqlx::query(
                "INSERT INTO operations_incidents (pop, kind, causes)
                 VALUES ('pop-a', 'controller', ARRAY['speaker_observation'])",
            )
            .execute(&mut *tx)
            .await?;
            stop_tx.send_replace(true);
            Ok(())
        })
        .await;
    assert!(
        matches!(written, Err(PrefixdError::ShuttingDown)),
        "{written:?}"
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM operations_incidents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "a stopped write must not commit");
}

#[tokio::test]
async fn operations_incident_writes_refuse_an_episode_the_caller_has_not_adopted() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let ours = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    // A previous owner's late COMMIT adds a cause to the same episode.
    let late = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING]),
            Some((ours.incident_id, ours.causes.as_slice())),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(late.updated && !late.stale);
    // Our write still expects the old causes: it must not drop the new one.
    let refused = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION, CAUSE_RECONCILIATION_FAILING]),
            Some((ours.incident_id, ours.causes.as_slice())),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(refused.stale && !refused.updated && !refused.opened);
    assert_eq!(refused.incident.causes, late.incident.causes);
    // A writer that knows no episode cannot change one either.
    let unknown = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_RECONCILIATION_FAILING]),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(unknown.stale);
    // Resolving needs recovery evidence for exactly the stored causes.
    assert!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            ours.incident_id,
            &ours.causes,
            None,
            None,
        )
        .await
        .unwrap()
        .is_none()
    );
    let open = repo.open_operations_incidents("pop-a").await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].causes, late.incident.causes);
    assert!(
        repo.resolve_operations_incident(
            "pop-a",
            OperationsIncidentKind::Controller,
            open[0].incident_id,
            &causes(&[CAUSE_WITHDRAWAL_PENDING, CAUSE_SPEAKER_OBSERVATION]),
            None,
            None,
        )
        .await
        .unwrap()
        .is_some(),
        "cause order does not matter"
    );
}

#[tokio::test]
async fn operations_incident_upsert_for_a_closed_episode_opens_nothing() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let closed = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_SPEAKER_OBSERVATION, CAUSE_RECONCILIATION_FAILING]),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .incident;
    // A previous owner's late resolve lands between our re-reads.
    repo.resolve_operations_incident(
        "pop-a",
        OperationsIncidentKind::Controller,
        closed.incident_id,
        &closed.causes,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap();
    // Our partial-recovery upsert still expects the closed episode.
    let refused = repo
        .record_operations_degraded(
            "pop-a",
            OperationsIncidentKind::Controller,
            &causes(&[CAUSE_RECONCILIATION_FAILING]),
            Some((closed.incident_id, closed.causes.as_slice())),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(refused.stale && !refused.opened && !refused.updated);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM operations_incidents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1, "a closed episode's upsert opened a new incident");
}

/// A writer that commits an incident and its confirmed-down peer together
/// after the incident read must not appear between the two reads.
#[tokio::test]
async fn operations_state_reads_incident_and_peers_from_one_snapshot() {
    use crate::db::RepositoryTrait;
    use crate::db::snapshot_read_hook::{HOOK, Hook};
    use crate::domain::SpeakerTarget;

    let (_container, pool) = postgres().await;
    let repo = std::sync::Arc::new(Repository::new(pool.clone()));
    let settings: crate::config::Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    let binding = repo
        .register_speaker_target("pop-snapshot", &target, false)
        .await
        .unwrap();
    let target_id = binding.target_id();

    let mut writer = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO operations_incidents (pop, kind, causes, detail)
         VALUES ('pop-snapshot', 'controller', ARRAY['router_session_down'],
                 'Router sessions at pop-snapshot: 1 down (192.0.2.1 (edge-1))')",
    )
    .execute(&mut *writer)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO router_session_peers
            (pop, target_id, peer_address, confirmed_down, description)
         VALUES ('pop-snapshot', $1, '192.0.2.1', true, 'edge-1')",
    )
    .bind(target_id)
    .execute(&mut *writer)
    .await
    .unwrap();

    let scoped = repo
        .clone()
        .for_bounded_reads(tokio::time::Instant::now() + std::time::Duration::from_secs(3))
        .unwrap();
    let hook = Hook::default();
    let read = HOOK.scope(hook.clone(), async move {
        scoped
            .operations_state("pop-snapshot", Some(target_id))
            .await
    });
    tokio::pin!(read);
    tokio::select! {
        paused = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            hook.paused.notified(),
        ) => paused.expect("operations_state did not reach the second read"),
        result = &mut read => {
            panic!("operations_state finished before the interleave: {result:?}")
        }
    }
    writer.commit().await.unwrap();
    hook.resume.notify_one();
    let (open, peers) = tokio::time::timeout(std::time::Duration::from_secs(5), &mut read)
        .await
        .expect("operations_state did not finish")
        .unwrap();

    assert!(
        open.is_empty(),
        "the snapshot must not see an incident committed after its first read"
    );
    assert_eq!(
        peers.unwrap(),
        Vec::new(),
        "peers must come from the same snapshot as the incident read"
    );
    assert_eq!(
        repo.open_operations_incidents("pop-snapshot")
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(router_peers(&repo, "pop-snapshot", target_id).await[0].confirmed_down);
}

#[tokio::test]
async fn controller_commit_applies_peers_and_incident_atomically_and_enforces_fence() {
    use crate::domain::{
        CAUSE_ROUTER_SESSION_DOWN, ControllerIncidentWrite, ControllerOperationsCommit,
        ControllerOperationsCommitResult, RouterSessionPeer, RouterSessionPeerChanges,
        SpeakerTarget,
    };

    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let settings: crate::config::Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    let target = SpeakerTarget::from_config(&settings.bgp).unwrap();
    let binding = repo
        .register_speaker_target("pop-r", &target, false)
        .await
        .unwrap();
    let target_id = binding.target_id();

    let fence = ControllerFence::new(true);
    let epoch = fence.epoch().unwrap();
    let held = (&fence, epoch);

    // 1. Atomic open + peer upsert commits both (ordinary BGP state keeps down_state NULL).
    let peer_down = RouterSessionPeerChanges {
        target_id,
        upserts: vec![RouterSessionPeer {
            peer_address: "192.0.2.1".into(),
            confirmed_down: true,
            down_state: None,
            description: Some("edge-1".into()),
        }],
        deletes: Vec::new(),
    };
    let open = repo
        .commit_controller_operations(
            "pop-r",
            &ControllerOperationsCommit {
                peer_changes: Some(&peer_down),
                incident: ControllerIncidentWrite::Upsert {
                    causes: &causes(&[CAUSE_ROUTER_SESSION_DOWN]),
                    detail: Some("Router sessions at pop-r: 1 down (192.0.2.1 (edge-1))"),
                    expected: None,
                },
            },
            Some(held),
            None,
        )
        .await
        .unwrap();
    let ControllerOperationsCommitResult::Upsert(open) = open else {
        panic!("expected upsert");
    };
    assert!(open.opened && !open.updated && !open.detail_updated && !open.stale);
    assert_eq!(
        open.incident.detail.as_deref(),
        Some("Router sessions at pop-r: 1 down (192.0.2.1 (edge-1))")
    );
    assert_eq!(
        router_peers(&repo, "pop-r", target_id).await,
        peer_down.upserts
    );

    // 2. Detail-only update updates detail + peer row without marking `updated` (causes unchanged).
    let second_down = RouterSessionPeerChanges {
        target_id,
        upserts: vec![RouterSessionPeer {
            peer_address: "192.0.2.2".into(),
            confirmed_down: true,
            down_state: Some("max_prefix_latched".into()),
            description: None,
        }],
        deletes: Vec::new(),
    };
    let detail_only = repo
        .commit_controller_operations(
            "pop-r",
            &ControllerOperationsCommit {
                peer_changes: Some(&second_down),
                incident: ControllerIncidentWrite::Upsert {
                    causes: &causes(&[CAUSE_ROUTER_SESSION_DOWN]),
                    detail: Some(
                        "Router sessions at pop-r: 2 down (192.0.2.1 (edge-1), 192.0.2.2: max_prefix_latched)",
                    ),
                    expected: Some((open.incident.incident_id, open.incident.causes.as_slice())),
                },
            },
            Some(held),
            None,
        )
        .await
        .unwrap();
    let ControllerOperationsCommitResult::Upsert(detail_only) = detail_only else {
        panic!("expected upsert");
    };
    assert!(!detail_only.opened && !detail_only.updated && detail_only.detail_updated);
    assert_eq!(router_peers(&repo, "pop-r", target_id).await.len(), 2);

    // 3. Stale expected episode must reject BOTH peer changes and incident mutation.
    let bogus_peer = RouterSessionPeerChanges {
        target_id,
        upserts: vec![RouterSessionPeer {
            peer_address: "192.0.2.99".into(),
            confirmed_down: false,
            down_state: None,
            description: None,
        }],
        deletes: vec!["192.0.2.1".into()],
    };
    let stale = repo
        .commit_controller_operations(
            "pop-r",
            &ControllerOperationsCommit {
                peer_changes: Some(&bogus_peer),
                incident: ControllerIncidentWrite::Upsert {
                    causes: &causes(&[CAUSE_ROUTER_SESSION_DOWN]),
                    detail: Some("should not land"),
                    expected: Some((Uuid::new_v4(), open.incident.causes.as_slice())),
                },
            },
            Some(held),
            None,
        )
        .await
        .unwrap();
    let ControllerOperationsCommitResult::Upsert(stale) = stale else {
        panic!("expected stale upsert");
    };
    assert!(stale.stale);
    assert_eq!(
        router_peers(&repo, "pop-r", target_id).await.len(),
        2,
        "stale episode must not mutate router_session_peers"
    );

    // 4. Lost fence refuses peer-only and incident writes.
    fence.set(false);
    assert!(matches!(
        repo.commit_controller_operations(
            "pop-r",
            &ControllerOperationsCommit {
                peer_changes: Some(&bogus_peer),
                incident: ControllerIncidentWrite::None,
            },
            Some(held),
            None,
        )
        .await,
        Err(PrefixdError::FenceLost)
    ));
    assert_eq!(router_peers(&repo, "pop-r", target_id).await.len(), 2);

    // 5. Atomic resolve + peer delete commits both under new active epoch.
    fence.set(true);
    let epoch2 = fence.epoch().unwrap();
    let resolve_peers = RouterSessionPeerChanges {
        target_id,
        upserts: vec![RouterSessionPeer {
            peer_address: "192.0.2.1".into(),
            confirmed_down: false,
            down_state: None,
            description: None,
        }],
        deletes: vec!["192.0.2.2".into()],
    };
    let resolved = repo
        .commit_controller_operations(
            "pop-r",
            &ControllerOperationsCommit {
                peer_changes: Some(&resolve_peers),
                incident: ControllerIncidentWrite::Resolve {
                    incident_id: open.incident.incident_id,
                    causes: &open.incident.causes,
                    detail: Some("Router sessions at pop-r: 1 established again; 1 disabled."),
                },
            },
            Some((&fence, epoch2)),
            None,
        )
        .await
        .unwrap();
    let ControllerOperationsCommitResult::Resolved(Some(resolved)) = resolved else {
        panic!("expected resolved");
    };
    assert_eq!(
        resolved.detail.as_deref(),
        Some("Router sessions at pop-r: 1 established again; 1 disabled.")
    );
    let peers_after = router_peers(&repo, "pop-r", target_id).await;
    assert_eq!(peers_after.len(), 1);
    assert_eq!(peers_after[0].peer_address, "192.0.2.1");
    assert!(!peers_after[0].confirmed_down);
}
