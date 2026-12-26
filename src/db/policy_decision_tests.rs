//! Persisted policy decisions: admission storage, read projections,
//! immutability through extension and withdrawal, and migration 032.
use super::turn_tests::postgres;
use super::*;
use crate::domain::{
    ActionParams, ActionType, AdmissionCorrelation, AttackEvent, AttackEventInput, AttackVector,
    DecisionVersion, MatchCriteria, Mitigation, MitigationIntent, MitigationStatus,
    PolicyDecisionRecord, PolicyFallback, PolicySelection, StoredPolicyDecision, WithdrawalRequest,
};
use crate::observability::CreationActor;
use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use sqlx::PgPool;
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres;
use uuid::Uuid;

const ACTIVE_ID: &str = "00000000-0000-4000-8000-0000000000a1";
const PENDING_ID: &str = "00000000-0000-4000-8000-0000000000a2";
const TERMINAL_ID: &str = "00000000-0000-4000-8000-0000000000a3";
const OPERATION_ID: &str = "00000000-0000-4000-8000-0000000000b1";

fn micros(now: Timestamp) -> Timestamp {
    jiff::Timestamp::from_microsecond(now.as_microsecond()).expect("valid timestamp")
}

fn record(
    playbook: &str,
    fallback: Option<PolicyFallback>,
    correlated: bool,
) -> PolicyDecisionRecord {
    PolicyDecisionRecord {
        version: DecisionVersion::V1,
        selection: PolicySelection {
            playbook: playbook.into(),
            step_index: 0,
            rule_index: Some(1),
            chunk_index: 2,
            original_vector: AttackVector::UdpAmplification,
            effective_vector: AttackVector::UdpFlood,
            fallback_reason: fallback,
            matched: None,
        },
        correlation: if correlated {
            AdmissionCorrelation::Recorded {
                signal_group_id: Uuid::parse_str("00000000-0000-4000-8000-0000000000c1").unwrap(),
                min_sources: 2,
                confidence_threshold: 0.75,
                derived_confidence: 0.875,
                source_count: 3,
                contributing_sources: vec!["alertmanager".into(), "fastnetmon".into()],
                explanation: "two sources corroborated the attack".into(),
                gate_playbook: Some(playbook.into()),
            }
        } else {
            AdmissionCorrelation::Disabled
        },
    }
}

fn sample_mitigation(
    pop: &str,
    victim: &str,
    created_at: Timestamp,
    expires_at: Timestamp,
    policy_decision: Option<PolicyDecisionRecord>,
) -> Mitigation {
    let mut mitigation = Mitigation::from_intent_at(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: pop.into(),
            match_criteria: MatchCriteria {
                dst_prefix: format!("{victim}/32"),
                protocol: Some(17),
                dst_ports: vec![53],
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 600,
            unban_hold_seconds: 0,
            reason: "sample admission".into(),
        },
        victim.into(),
        AttackVector::UdpFlood,
        created_at,
    );
    mitigation.status = MitigationStatus::Active;
    mitigation.updated_at = created_at;
    mitigation.expires_at = expires_at;
    mitigation.policy_decision =
        policy_decision.map(|record| StoredPolicyDecision::Recorded(Box::new(record)));
    mitigation
}

fn ban_event(source: &str, victim: &str) -> AttackEvent {
    AttackEvent::from_input(AttackEventInput {
        event_id: Some(format!("policy-decision-{}", Uuid::new_v4())),
        direction: None,
        outgoing_pps: None,
        outgoing_bps: None,
        timestamp: Timestamp::now(),
        source: source.into(),
        victim_ip: victim.into(),
        vector: AttackVector::UdpFlood,
        bps: None,
        pps: None,
        top_dst_ports: Some(vec![53]),
        top_src_ports: None,
        confidence: Some(0.9),
        action: "ban".into(),
        raw_details: None,
    })
}

fn assert_recorded(mitigation: &Mitigation, expected: &PolicyDecisionRecord) {
    assert_eq!(mitigation.policy_record(), Some(expected));
}

async fn stored_decision(pool: &PgPool, id: Uuid) -> Option<Value> {
    sqlx::query_scalar("SELECT policy_decision FROM mitigations WHERE mitigation_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn policy_decision_survives_reads_extension_and_withdrawal() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let now = micros(Timestamp::now());
    let victim = "203.0.113.10";
    let event = ban_event("fastnetmon", victim);
    repo.insert_event(&event).await.unwrap();

    let stored = record(
        "udp-flood-default",
        Some(PolicyFallback::NoReflectorPorts),
        true,
    );
    let mut mitigation = sample_mitigation(
        "decision-pop",
        victim,
        now,
        now + SignedDuration::from_mins(10),
        Some(stored.clone()),
    );
    mitigation.triggering_event_id = event.event_id;
    mitigation.last_event_id = event.event_id;
    repo.insert_mitigation(&mitigation).await.unwrap();

    let stored_json = Some(serde_json::to_value(&stored).unwrap());
    assert_recorded(
        &repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap(),
        &stored,
    );
    assert_recorded(
        &repo
            .find_active_by_scope(&mitigation.scope_hash, &mitigation.pop)
            .await
            .unwrap()
            .unwrap(),
        &stored,
    );
    let live = repo
        .list_live_by_victim_and_source(
            victim,
            &mitigation.pop,
            "fastnetmon",
            crate::db::LiveRules::All,
        )
        .await
        .unwrap();
    assert_eq!(live.len(), 1);
    assert_recorded(&live[0], &stored);
    let history = repo.list_mitigations_by_ip(victim, 10).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_recorded(&history[0], &stored);
    let params = MitigationListParams {
        limit: 10,
        ..Default::default()
    };
    let listed = repo
        .list_mitigations_with_pending(None, None, None, None, &params)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_recorded(&listed[0].mitigation, &stored);

    let legacy = sample_mitigation(
        "legacy-pop",
        "203.0.113.11",
        now,
        now + SignedDuration::from_mins(10),
        None,
    );
    repo.insert_mitigation(&legacy).await.unwrap();
    assert!(stored_decision(&pool, legacy.mitigation_id).await.is_none());

    // Extension and direct update never overwrite the admission record.
    let original = record("playbook-a", Some(PolicyFallback::NoReflectorPorts), true);
    let target = sample_mitigation(
        "extend-pop",
        "203.0.113.30",
        now,
        now + SignedDuration::from_mins(10),
        Some(original.clone()),
    );
    repo.insert_mitigation(&target).await.unwrap();
    let expected = repo
        .get_mitigation(target.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    let mut updated = expected.clone();
    updated.expires_at = now + SignedDuration::from_mins(20);
    updated.updated_at = now + SignedDuration::from_secs(30);
    updated.policy_decision = Some(StoredPolicyDecision::Recorded(Box::new(record(
        "playbook-b",
        None,
        false,
    ))));
    repo.extend_mitigation_for_event(
        &expected,
        &updated,
        None,
        &CreationActor::detector("fastnetmon"),
        None,
    )
    .await
    .unwrap();
    let after = repo
        .get_mitigation(target.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.expires_at, updated.expires_at);
    assert_eq!(after.updated_at, updated.updated_at);
    assert_recorded(&after, &original);

    // Pending withdrawal lists and completion keep the decision too.
    let pending = WithdrawalRequest::new(
        &mitigation,
        false,
        "operator",
        "alice",
        "operator review".into(),
        false,
    )
    .unwrap();
    let request = repo.begin_withdrawal(&pending, None).await.unwrap();
    let pending_row = repo
        .get_mitigation_with_pending(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_recorded(&pending_row.mitigation, &stored);
    assert_eq!(
        pending_row
            .withdrawal_pending
            .map(|pending| pending.operation_id),
        Some(request.operation_id)
    );
    let withdrawing = repo
        .list_mitigations_with_pending(
            None,
            None,
            None,
            None,
            &MitigationListParams {
                limit: 10,
                withdrawing: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(withdrawing.len(), 1);
    assert_recorded(&withdrawing[0].mitigation, &stored);
    assert_eq!(
        withdrawing[0]
            .withdrawal_pending
            .as_ref()
            .map(|pending| pending.operation_id),
        Some(request.operation_id)
    );
    let completed = repo
        .finish_withdrawal(&request, &[], None)
        .await
        .unwrap()
        .expect("pending withdrawal completes");
    assert_eq!(completed.status, MitigationStatus::Withdrawn);
    assert_recorded(&completed, &stored);
    assert_eq!(
        stored_decision(&pool, mitigation.mitigation_id).await,
        stored_json
    );

    // Due and expired inventories include the recorded decision.
    let expired_record = record("playbook-expired", None, false);
    let expired = sample_mitigation(
        "expire-pop",
        "203.0.113.31",
        now - SignedDuration::from_mins(15),
        now - SignedDuration::from_mins(5),
        Some(expired_record.clone()),
    );
    repo.insert_mitigation(&expired).await.unwrap();
    let due = repo.due_mitigations(Some("expire-pop"), now).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].mitigation_id, expired.mitigation_id);
    assert_recorded(&due[0], &expired_record);
    let expired_rows = repo
        .expired_mitigation_inventory(Some("expire-pop"), now)
        .await
        .unwrap();
    assert_eq!(expired_rows.len(), 1);
    assert_eq!(expired_rows[0].mitigation_id, expired.mitigation_id);
    assert_recorded(&expired_rows[0], &expired_record);
}

async fn snapshot(pool: &PgPool, strip_decision: bool) -> (Value, Value) {
    // Migration 040 renames the hold, which is null in every seeded row.
    let rows = if strip_decision {
        "to_jsonb(m) - 'policy_decision' - 'unban_hold_requested_until' - 'upstreams'"
    } else {
        "to_jsonb(m) - 'unban_hold_until'"
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT (SELECT jsonb_agg({rows} ORDER BY mitigation_id) FROM mitigations m),
                (SELECT jsonb_agg(to_jsonb(w) ORDER BY operation_id) FROM withdrawal_requests w)"
    )))
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn migration_032_upgrades_031_with_active_pending_and_legacy_rows() {
    let (_container, pool) = postgres_at_031().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        r#"
        INSERT INTO mitigations (mitigation_id, scope_hash, pop, victim_ip, vector,
            match_json, action_type, action_params_json, status, created_at, updated_at,
            expires_at, withdrawn_at, triggering_event_id, last_event_id, reason)
        VALUES
            ('{ACTIVE_ID}', 'scope-active', 'pop-a', '203.0.113.10', 'udp_flood',
             '{{"dst_prefix":"203.0.113.10/32","protocol":17,"dst_ports":[53]}}',
             'discard', '{{}}', 'active', now(), now(), now() + interval '10 minutes',
             NULL, gen_random_uuid(), gen_random_uuid(), 'legacy active'),
            ('{PENDING_ID}', 'scope-pending', 'pop-a', '203.0.113.11', 'udp_flood',
             '{{"dst_prefix":"203.0.113.11/32","protocol":17,"dst_ports":[53]}}',
             'discard', '{{}}', 'active', now(), now(), now() + interval '10 minutes',
             NULL, gen_random_uuid(), gen_random_uuid(), 'legacy pending'),
            ('{TERMINAL_ID}', 'scope-terminal', 'pop-a', '203.0.113.12', 'udp_flood',
             '{{"dst_prefix":"203.0.113.12/32","protocol":17,"dst_ports":[53]}}',
             'discard', '{{}}', 'withdrawn', now() - interval '1 hour',
             now() - interval '30 minutes', now() + interval '10 minutes',
             now() - interval '20 minutes', gen_random_uuid(), gen_random_uuid(),
             'legacy withdrawn');
        INSERT INTO withdrawal_requests (operation_id, mitigation_id, pop, nlri_hash,
            rule_json, mitigation_updated_at, terminal_status, speaker_delete_required,
            actor_type, actor, reason, requested_at, completed_at)
        SELECT '{OPERATION_ID}', mitigation_id, pop, 'hash', '{{}}', updated_at,
               'withdrawn', false, 'operator', 'alice', 'operator review', now(), NULL
        FROM mitigations WHERE mitigation_id = '{PENDING_ID}';
        "#,
    )))
    .execute(&pool)
    .await
    .expect("seed a schema 031 database");

    let before = snapshot(&pool, false).await;
    crate::db::migrate::run(&pool).await.unwrap();

    let column: (String, String, Option<String>) = sqlx::query_as(
        "SELECT data_type, is_nullable, column_default FROM information_schema.columns
         WHERE table_name = 'mitigations' AND column_name = 'policy_decision'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(column, ("jsonb".into(), "YES".into(), None));
    assert_eq!(
        sqlx::query_as::<_, (i32, String)>(
            "SELECT version, name FROM schema_migrations WHERE version = 32"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        (32, "policy_decision".into())
    );
    assert_eq!(
        snapshot(&pool, true).await,
        before,
        "migration 032 changed no existing row"
    );
    let populated: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mitigations WHERE policy_decision IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(populated, 0, "legacy rows stay unavailable");

    // Replaying the migration file is idempotent and preserves every row.
    let sql = crate::db::migrate::MIGRATIONS
        .iter()
        .find(|(version, _, _)| *version == 32)
        .map(|(_, _, sql)| *sql)
        .expect("migration 032 is embedded");
    sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    assert_eq!(snapshot(&pool, true).await, before);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM schema_migrations WHERE version = 32")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);

    // The same run applied migration 034: an empty table and no other change.
    let (_, name, sql) = crate::db::migrate::MIGRATIONS[33];
    assert_eq!(name, "observed_rules");
    sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    assert_eq!(snapshot(&pool, true).await, before);
    let observed: i64 = sqlx::query_scalar("SELECT count(*) FROM observed_rules")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(observed, 0);

    let repo = Repository::new(pool.clone());
    let active = repo
        .get_mitigation(Uuid::parse_str(ACTIVE_ID).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.status, MitigationStatus::Active);
    assert!(active.policy_decision.is_none());
    let pending_id = Uuid::parse_str(PENDING_ID).unwrap();
    let operation_id = Uuid::parse_str(OPERATION_ID).unwrap();
    let pending = repo
        .get_mitigation_with_pending(pending_id)
        .await
        .unwrap()
        .unwrap();
    assert!(pending.mitigation.policy_decision.is_none());
    assert_eq!(
        pending
            .withdrawal_pending
            .map(|pending| pending.operation_id),
        Some(operation_id)
    );
    let listed = repo
        .list_mitigations_with_pending(
            None,
            None,
            None,
            None,
            &MitigationListParams {
                limit: 10,
                withdrawing: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].mitigation.mitigation_id, pending_id);
    assert!(listed[0].mitigation.policy_decision.is_none());

    // A new admission after the upgrade roundtrips its decision beside the
    // legacy NULL rows, and completing the legacy pending withdrawal leaves
    // that legacy row unavailable.
    let fresh_record = record(
        "playbook-upgraded",
        Some(PolicyFallback::NoReflectorPorts),
        true,
    );
    let fresh = sample_mitigation(
        "pop-a",
        "203.0.113.13",
        micros(Timestamp::now()),
        micros(Timestamp::now()) + SignedDuration::from_mins(10),
        Some(fresh_record.clone()),
    );
    repo.insert_mitigation(&fresh).await.unwrap();
    assert_recorded(
        &repo
            .get_mitigation(fresh.mitigation_id)
            .await
            .unwrap()
            .unwrap(),
        &fresh_record,
    );
    let request = sqlx::query_as::<_, WithdrawalRequest>(
        "SELECT * FROM withdrawal_requests WHERE operation_id = $1",
    )
    .bind(operation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let completed = repo
        .finish_withdrawal(&request, &[], None)
        .await
        .unwrap()
        .expect("legacy pending withdrawal completes after the upgrade");
    assert_eq!(completed.status, MitigationStatus::Withdrawn);
    assert!(completed.policy_decision.is_none());
}

async fn postgres_at_031() -> (ContainerAsync<Postgres>, PgPool) {
    let container = Postgres::default()
        .with_tag(crate::db::test_postgres_tag())
        .with_startup_timeout(std::time::Duration::from_secs(60))
        .with_host_config_modifier(|config| {
            config.cpuset_cpus = std::env::var("PREFIXD_TEST_CPUSET").ok();
        })
        .start()
        .await
        .unwrap();
    let host = container.get_host().await.unwrap();
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    let pool = PgPool::connect(&format!(
        "postgres://postgres:postgres@{host}:{port}/postgres"
    ))
    .await
    .unwrap();
    let history = &crate::db::migrate::MIGRATIONS[..31];
    assert_eq!(history.last().unwrap().0, 31);
    for (_, _, sql) in history {
        sqlx::raw_sql(*sql).execute(&pool).await.unwrap();
    }
    // Migration 004 creates schema_migrations; record the applied history.
    let tracked: bool = sqlx::query_scalar("SELECT to_regclass('schema_migrations') IS NOT NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(tracked, "migration 004 creates the tracking table");
    for (version, name, _) in history {
        sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, $2)")
            .bind(version)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }
    (container, pool)
}

#[tokio::test]
async fn mock_updates_and_extensions_keep_policy_decision() {
    let mock = MockRepository::new();
    let now = micros(Timestamp::now());
    let original = record("playbook-a", None, false);
    let mitigation = sample_mitigation(
        "mock-pop",
        "203.0.113.40",
        now,
        now + SignedDuration::from_mins(10),
        Some(original.clone()),
    );
    mock.insert_mitigation(&mitigation).await.unwrap();

    let mut updated = mitigation.clone();
    updated.updated_at = now + SignedDuration::from_secs(10);
    updated.expires_at = now + SignedDuration::from_mins(20);
    updated.policy_decision = Some(StoredPolicyDecision::Recorded(Box::new(record(
        "other", None, true,
    ))));
    mock.update_mitigation(&updated).await.unwrap();
    let stored = mock
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.expires_at, updated.expires_at);
    assert_recorded(&stored, &original);

    let mut extended = stored.clone();
    extended.updated_at = now + SignedDuration::from_secs(20);
    extended.expires_at = now + SignedDuration::from_mins(30);
    extended.policy_decision = None;
    mock.extend_mitigation_for_event(
        &stored,
        &extended,
        None,
        &CreationActor::Operator("operator".into()),
        None,
    )
    .await
    .unwrap();
    let stored = mock
        .get_mitigation(mitigation.mitigation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.expires_at, extended.expires_at);
    assert_recorded(&stored, &original);
}
