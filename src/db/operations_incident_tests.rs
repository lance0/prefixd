//! Durable operations incidents against PostgreSQL.
use super::turn_tests::postgres;
use super::*;
use crate::domain::{
    CAUSE_RECONCILIATION_FAILING, CAUSE_SPEAKER_OBSERVATION, CAUSE_WITHDRAWAL_PENDING,
};
use crate::error::PrefixdError;
use crate::fence::ControllerFence;
use chrono::Duration;

fn causes(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

#[tokio::test]
async fn operations_incident_is_unique_per_pop_and_updates_causes() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let first = repo
        .record_operations_degraded(
            "pop-a",
            &causes(&[CAUSE_WITHDRAWAL_PENDING, CAUSE_SPEAKER_OBSERVATION]),
            None,
        )
        .await
        .unwrap();
    assert!(first.opened && !first.updated);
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
            &causes(&[CAUSE_WITHDRAWAL_PENDING, CAUSE_SPEAKER_OBSERVATION]),
            None,
        )
        .await
        .unwrap();
    assert!(!same.opened && !same.updated);
    assert_eq!(same.incident.incident_id, first.incident.incident_id);
    let joined = repo
        .record_operations_degraded("pop-a", &causes(&[CAUSE_RECONCILIATION_FAILING]), None)
        .await
        .unwrap();
    assert!(!joined.opened && joined.updated);
    assert_eq!(joined.incident.incident_id, first.incident.incident_id);
    assert_eq!(joined.incident.causes, [CAUSE_RECONCILIATION_FAILING]);
    let other = repo
        .record_operations_degraded("pop-b", &causes(&[CAUSE_SPEAKER_OBSERVATION]), None)
        .await
        .unwrap();
    assert!(other.opened);
    assert_ne!(other.incident.incident_id, first.incident.incident_id);
    assert!(
        repo.record_operations_degraded("pop-a", &causes(&["bogus"]), None)
            .await
            .is_err()
    );
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM operations_incidents WHERE pop = 'pop-a' AND resolved_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open, 1);
}

#[tokio::test]
async fn operations_incident_resolve_guards_id_and_reopens() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool);
    let first = repo
        .record_operations_degraded("pop-a", &causes(&[CAUSE_SPEAKER_OBSERVATION]), None)
        .await
        .unwrap()
        .incident;
    let resolved = repo
        .resolve_operations_incident("pop-a", Some(first.incident_id), None)
        .await
        .unwrap()
        .expect("first incident resolves");
    assert_eq!(resolved.incident_id, first.incident_id);
    assert!(resolved.resolved_at.is_some());
    assert!(
        repo.resolve_operations_incident("pop-a", None, None)
            .await
            .unwrap()
            .is_none()
    );
    let second = repo
        .record_operations_degraded("pop-a", &causes(&[CAUSE_RECONCILIATION_FAILING]), None)
        .await
        .unwrap()
        .incident;
    assert_ne!(second.incident_id, first.incident_id);
    assert!(
        repo.resolve_operations_incident("pop-a", Some(first.incident_id), None)
            .await
            .unwrap()
            .is_none(),
        "a stale episode id cannot resolve the newer incident"
    );
    let still_open = repo
        .open_operations_incident("pop-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_open.incident_id, second.incident_id);
    assert!(
        repo.resolve_operations_incident("pop-a", Some(second.incident_id), None)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn operations_incident_concurrent_open_yields_one_row() {
    let (_container, pool) = postgres().await;
    let a = Repository::new(pool.clone());
    let b = Repository::new(pool.clone());
    let speaker = causes(&[CAUSE_SPEAKER_OBSERVATION]);
    let withdrawal = causes(&[CAUSE_WITHDRAWAL_PENDING]);
    let (left, right) = tokio::join!(
        a.record_operations_degraded("pop-a", &speaker, None),
        b.record_operations_degraded("pop-a", &withdrawal, None),
    );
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
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            Some(stale)
        )
        .await,
        Err(PrefixdError::Standby)
    ));
    let incident = repo
        .record_operations_degraded(
            "pop-a",
            &causes(&[CAUSE_SPEAKER_OBSERVATION]),
            Some((&fence, fence.epoch().unwrap())),
        )
        .await
        .unwrap()
        .incident;
    assert!(matches!(
        repo.resolve_operations_incident("pop-a", Some(incident.incident_id), Some(stale))
            .await,
        Err(PrefixdError::Standby)
    ));
    assert!(
        repo.open_operations_incident("pop-a")
            .await
            .unwrap()
            .is_some()
    );
    let current = (&fence, fence.epoch().unwrap());
    repo.resolve_operations_incident("pop-a", Some(incident.incident_id), Some(current))
        .await
        .unwrap();
    let old = repo
        .record_operations_degraded("pop-old", &causes(&[CAUSE_SPEAKER_OBSERVATION]), None)
        .await
        .unwrap()
        .incident;
    repo.resolve_operations_incident("pop-old", Some(old.incident_id), None)
        .await
        .unwrap();
    sqlx::query("UPDATE operations_incidents SET opened_at = now() - interval '32 days', updated_at = now() - interval '31 days', resolved_at = now() - interval '31 days' WHERE incident_id = $1")
        .bind(old.incident_id)
        .execute(&pool)
        .await
        .unwrap();
    let fresh = repo
        .record_operations_degraded("pop-fresh", &causes(&[CAUSE_WITHDRAWAL_PENDING]), None)
        .await
        .unwrap()
        .incident;
    repo.resolve_operations_incident("pop-fresh", Some(fresh.incident_id), None)
        .await
        .unwrap();
    assert!(matches!(
        repo.delete_resolved_operations_incidents(
            chrono::Utc::now() - Duration::days(30),
            10,
            Some(stale),
        )
        .await,
        Err(PrefixdError::Standby)
    ));
    let deleted = repo
        .delete_resolved_operations_incidents(chrono::Utc::now() - Duration::days(30), 10, None)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM operations_incidents WHERE incident_id = $1")
            .bind(fresh.incident_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 1);
}
