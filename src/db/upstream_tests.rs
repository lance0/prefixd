//! `mitigations.upstreams` (ADR 029): every read returns the stored providers,
//! and a missing or malformed value is an error, never a local blackhole.
use super::turn_tests::postgres;
use super::*;
use crate::domain::{
    ActionParams, ActionType, AttackEvent, AttackEventInput, AttackVector, BlackholeRule,
    LargeCommunity, MatchCriteria, Mitigation, MitigationIntent, MitigationRow, UpstreamIntent,
    UpstreamProvider, WithdrawalRequest,
};
use jiff::{SignedDuration, Timestamp};
use sqlx::PgPool;
use uuid::Uuid;

const POP: &str = "upstream-pop";
const VICTIM: &str = "203.0.113.20";
const MARKER: [u32; 3] = [64500, 900, 1];

fn blackhole(event_id: Uuid) -> Mitigation {
    let now = Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap();
    let mut row = Mitigation::from_intent_at(
        MitigationIntent {
            event_id,
            customer_id: None,
            service_id: None,
            pop: POP.into(),
            match_criteria: MatchCriteria {
                dst_prefix: format!("{VICTIM}/32"),
                ..Default::default()
            },
            action_type: ActionType::Blackhole,
            action_params: ActionParams {
                blackhole: Some(BlackholeRule {
                    prefix: format!("{VICTIM}/32").parse().unwrap(),
                    next_hop: "192.0.2.66".parse().unwrap(),
                    communities: vec![crate::bgp::BLACKHOLE_COMMUNITY],
                    large_communities: vec![MARKER],
                    owner: String::new(),
                }),
                ..Default::default()
            },
            ttl_seconds: 600,
            unban_hold_seconds: 0,
            reason: "test".into(),
        },
        VICTIM.into(),
        AttackVector::UdpFlood,
        now,
    );
    row.activate_at(now);
    row.upstreams = Some(UpstreamIntent {
        providers: vec![UpstreamProvider {
            name: "transit-a".into(),
            marker: LargeCommunity(MARKER),
        }],
        earlier_large_communities: vec![vec![]],
        withdrawn_not_established: vec![],
    });
    row
}

/// Every repository function that returns mitigations of [`VICTIM`] while its
/// row is live and past `expires_at`, by name.
async fn reads(
    repo: &Repository,
    row: &Mitigation,
) -> Vec<(&'static str, Result<Vec<Mitigation>>)> {
    let later = row.expires_at + SignedDuration::from_secs(1);
    let list = async |sort| {
        let params = MitigationListParams {
            limit: 10,
            sort,
            ..Default::default()
        };
        repo.list_mitigations_with_pending(None, None, None, None, &params)
            .await
            .map(|rows| rows.into_iter().map(|row| row.mitigation).collect())
    };
    vec![
        (
            "get_mitigation",
            repo.get_mitigation(row.mitigation_id)
                .await
                .map(|row| row.into_iter().collect()),
        ),
        (
            "get_mitigation_with_pending",
            repo.get_mitigation_with_pending(row.mitigation_id)
                .await
                .map(|row| row.into_iter().map(|row| row.mitigation).collect()),
        ),
        (
            "find_active_by_scope",
            repo.find_active_by_scope(&row.scope_hash, POP)
                .await
                .map(|row| row.into_iter().collect()),
        ),
        (
            "list_live_by_victim_and_source",
            repo.list_live_by_victim_and_source(VICTIM, POP, "fastnetmon", LiveRules::All)
                .await,
        ),
        (
            "list_mitigations_by_ip",
            repo.list_mitigations_by_ip(VICTIM, 10).await,
        ),
        ("list by creation", list(MitigationSort::CreatedAt).await),
        ("list by expiry", list(MitigationSort::ExpiresAt).await),
        (
            "due_mitigations",
            repo.due_mitigations(Some(POP), later).await,
        ),
        (
            "expired_mitigation_inventory",
            repo.expired_mitigation_inventory(Some(POP), later).await,
        ),
        (
            "active_mitigation_inventory",
            repo.active_mitigation_inventory(Some(POP)).await,
        ),
    ]
}

async fn stored(pool: &PgPool) -> (Repository, Mitigation) {
    let repo = Repository::new(pool.clone());
    let event = AttackEvent::from_input(AttackEventInput {
        event_id: Some("upstream-1".into()),
        direction: None,
        outgoing_pps: None,
        outgoing_bps: None,
        timestamp: Timestamp::now(),
        source: "fastnetmon".into(),
        victim_ip: VICTIM.into(),
        vector: AttackVector::UdpFlood,
        bps: None,
        pps: None,
        top_dst_ports: None,
        top_src_ports: None,
        confidence: None,
        action: "ban".into(),
        raw_details: None,
    });
    repo.insert_event(&event).await.unwrap();
    let row = blackhole(event.event_id);
    repo.insert_mitigation(&row).await.unwrap();
    (repo, row)
}

#[tokio::test]
async fn every_read_and_write_keeps_the_providers() {
    let (_container, pool) = postgres().await;
    let (repo, mut row) = stored(&pool).await;
    for (name, rows) in reads(&repo, &row).await {
        assert_eq!(rows.unwrap(), std::slice::from_ref(&row), "{name}");
    }

    // An update stores the row object together with the route it describes.
    let upstreams = row.upstreams.as_mut().unwrap();
    upstreams.providers.push(UpstreamProvider {
        name: "transit-b".into(),
        marker: LargeCommunity([64500, 900, 2]),
    });
    upstreams
        .earlier_large_communities
        .push(vec![LargeCommunity(MARKER)]);
    let rule = row.action_params.blackhole.as_mut().unwrap();
    rule.large_communities.push([64500, 900, 2]);
    repo.update_mitigation(&row).await.unwrap();
    for (name, rows) in reads(&repo, &row).await {
        assert_eq!(rows.unwrap(), std::slice::from_ref(&row), "{name}");
    }

    let request =
        WithdrawalRequest::new(&row, false, "operator", "alice", "over".into(), false).unwrap();
    let request = repo.begin_withdrawal(&request, None).await.unwrap();
    let ended = repo
        .finish_withdrawal(&request, &[], None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended.upstreams, row.upstreams);
    let history = repo.list_mitigations_by_ip(VICTIM, 10).await.unwrap();
    assert_eq!(history, [ended]);
}

#[tokio::test]
async fn a_query_without_the_column_is_an_error() {
    let (_container, pool) = postgres().await;
    let (_, row) = stored(&pool).await;
    sqlx::query_as::<_, MitigationRow>("SELECT * FROM mitigations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let columns: String = sqlx::query_scalar(
        "SELECT string_agg(quote_ident(column_name), ', ') FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = 'mitigations'
           AND column_name <> 'upstreams'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let missing = sqlx::query_as::<_, MitigationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {columns} FROM mitigations"
    )))
    .fetch_one(&pool)
    .await;
    assert!(
        matches!(&missing, Err(sqlx::Error::ColumnNotFound(name)) if name == "upstreams"),
        "{}: {missing:?}",
        row.mitigation_id
    );
}

#[tokio::test]
async fn a_malformed_value_fails_every_read_and_names_the_row() {
    let (_container, pool) = postgres().await;
    let (repo, row) = stored(&pool).await;
    let logs = crate::test_support::CapturedLogs::default();
    let _guard = crate::test_support::capture(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    let write = async |value: serde_json::Value| {
        sqlx::query("UPDATE mitigations SET upstreams = $1")
            .bind(value)
            .execute(&pool)
            .await
    };
    for malformed in [
        serde_json::json!({}),
        serde_json::json!({"providers": []}),
        serde_json::json!({"providers": [{"name": "transit-a", "marker": "64500:900"}]}),
        serde_json::json!({"providers": [{"name": "transit-a", "marker": "64500:900:1"}], "x": 1}),
        // serde quotes a string where it expects a list.
        serde_json::json!({"providers": [{"name": "transit-a", "marker": "64500:900:1"}],
            "earlier_large_communities": ["64500:4142001:1"]}),
    ] {
        write(malformed.clone()).await.unwrap();
        for (name, rows) in reads(&repo, &row).await {
            let error = rows.expect_err(name).to_string();
            assert!(
                error.contains(&format!(
                    "invalid upstreams for mitigation {}",
                    row.mitigation_id
                )),
                "{name}: {malformed}: {error}"
            );
            assert!(!error.contains("4142001"), "{name}: {error}");
        }
    }

    // The same for the frozen route, which has the markers too.
    write(serde_json::to_value(&row.upstreams).unwrap())
        .await
        .unwrap();
    let mut route = serde_json::to_value(&row.action_params).unwrap();
    route["blackhole"]["large_communities"] = serde_json::json!(["64500:4142001:1"]);
    sqlx::query("UPDATE mitigations SET action_params_json = $1")
        .bind(route.to_string())
        .execute(&pool)
        .await
        .unwrap();
    // Also when the list of providers is gone, so that nothing says there were any.
    for upstreams in [None, Some(serde_json::to_value(&row.upstreams).unwrap())] {
        sqlx::query("UPDATE mitigations SET upstreams = $1")
            .bind(upstreams)
            .execute(&pool)
            .await
            .unwrap();
        for (name, rows) in reads(&repo, &row).await {
            let error = rows.expect_err(name).to_string();
            assert!(error.contains("invalid action_params_json"), "{error}");
            assert!(!error.contains("4142001"), "{name}: {error}");
        }
    }
    let logs = logs.text();
    assert!(logs.contains(&row.mitigation_id.to_string()), "{logs}");
    assert!(!logs.contains("4142001"), "{logs}");

    // The table refuses what is not an object, JSON null included, and
    // providers on any other action.
    for refused in [serde_json::Value::Null, serde_json::json!([])] {
        let error = write(refused).await.unwrap_err();
        let error = error.as_database_error().unwrap();
        assert_eq!(error.constraint(), Some("mitigations_upstreams_check"));
    }
    let error = sqlx::query("UPDATE mitigations SET action_type = 'discard'")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().unwrap().constraint(),
        Some("mitigations_upstreams_check")
    );
}
