//! `prefixd_victim_inet` starts a subtransaction, which PostgreSQL 16 refuses in
//! every process of a parallel query. Each lookup by address runs here with the
//! costs of parallelism at zero, so the planner takes workers wherever it may.
use super::*;
use crate::db::{AuditListParams, LiveRules, MitigationSort};
use crate::domain::{AttackPolicy, RenewalWindows};
use sqlx::postgres::PgPoolOptions;

const REFUSED: &str = "cannot start subtransactions during a parallel operation";

/// Sessions that find a parallel plan cheapest wherever one is allowed, on tables of
/// any size. With `plan`, for the custom and for the generic plan of a statement.
async fn eager(pool: &PgPool, plan: &str) -> PgPool {
    let options = (*pool.connect_options()).clone().options([
        ("parallel_setup_cost", "0"),
        ("parallel_tuple_cost", "0"),
        ("min_parallel_table_scan_size", "0"),
        ("min_parallel_index_scan_size", "0"),
        ("plan_cache_mode", plan),
    ]);
    PgPoolOptions::new()
        .max_connections(10)
        .connect_with(options)
        .await
        .unwrap()
}

/// One ban, every lookup that its address can take, and its unban. Returns the
/// lookups that PostgreSQL refused for their plan; any other error fails the test.
async fn refused(pool: &PgPool, run: &str) -> Vec<&'static str> {
    let w = World::new(&Db::Postgres(pool.clone()), |_| {});
    let repo = &w.state.repo;
    let settings = &w.state.settings;
    let pop = settings.pop.as_str();
    let mut refused = Vec::new();
    let mut check = |name: &'static str, error: Option<String>| match error {
        None => {}
        Some(error) if error.contains(REFUSED) => refused.push(name),
        Some(error) => panic!("{run}, {name}: {error}"),
    };
    macro_rules! check {
        ($name:literal, $call:expr) => {
            check($name, $call.await.err().map(|error| error.to_string()))
        };
    }

    let (status, answer) = w.event(ban(run)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{run}: {answer}");
    // Admission looks for the unban of a stored ban when its source resends it.
    let mut input = everything();
    input.source = Some(FNM.into());
    let events = repo.list_events_filtered(&input).await.unwrap();
    let event = (events.iter())
        .find(|event| event.external_event_id.as_deref() == Some(run))
        .unwrap();
    check!("ban admission", repo.begin_ban_admission(pop, event));

    let now = w.clock.now();
    let since = now - SignedDuration::from_hours(1);
    let policy = AttackPolicy::new(settings, &settings.correlation);
    let sources = [FNM.to_owned()];
    let ids: Vec<_> = events.iter().map(|event| event.event_id).collect();
    check!(
        "open attacks",
        repo.attacks(pop, AttackScope::OpenAfter(since), now)
    );
    check!(
        "open attacks of a source",
        repo.attacks(pop, AttackScope::OpenOf(since, &sources), now)
    );
    check!(
        "attacks of events",
        repo.attacks(pop, AttackScope::Events(&ids), now)
    );
    check!("lost rules", repo.lost_rules(pop, &policy, since, now, 10));

    let books = Playbooks::from_yaml(PLAYBOOKS).unwrap();
    let windows = RenewalWindows::new(&books, 5, sources.to_vec());
    let rules: Vec<_> = (w.rules().await.iter())
        .map(|rule| rule.mitigation_id)
        .collect();
    // Every rule is due once its clock is past half its time.
    sqlx::query("UPDATE mitigations SET expires_at = clock_timestamp() + interval '30 seconds'")
        .execute(pool)
        .await
        .unwrap();
    check!(
        "renewal selection",
        repo.renewal_bans(settings, now, &windows, None)
    );
    check!("renewal inputs", repo.renewal_inputs(settings, now, &rules));

    check!(
        "live rules of a source",
        repo.list_live_by_victim_and_source(VICTIM, pop, FNM, LiveRules::Resolvable)
    );
    for sort in [MitigationSort::CreatedAt, MitigationSort::ExpiresAt] {
        let params = MitigationListParams {
            limit: 10,
            sort,
            ..Default::default()
        };
        check!(
            "mitigations of an address",
            repo.list_mitigations(None, None, Some(VICTIM), None, &params)
        );
    }
    check!("event history", repo.list_events_by_ip(VICTIM, 10));
    check!("rule history", repo.list_mitigations_by_ip(VICTIM, 10));
    check!(
        "more rule history",
        repo.has_more_mitigations_by_ip(VICTIM, 1)
    );
    let audit = AuditListParams {
        victim_ip: Some(VICTIM.into()),
        ..everything_in_audit()
    };
    check!("audit of an address", repo.list_audit_filtered(&audit));
    check!(
        "ends of old attacks",
        repo.end_aged_attacks(pop, SignedDuration::from_hours(24), now, None)
    );

    // Through the routes: the attack state in the event list, then the unban.
    let (status, answer) = w.call("GET", "/v1/events?limit=100", Value::Null).await;
    check(
        "GET /v1/events",
        (status == StatusCode::INTERNAL_SERVER_ERROR).then(|| REFUSED.into()),
    );
    assert!(
        status == StatusCode::OK || status == StatusCode::INTERNAL_SERVER_ERROR,
        "{run}: {status} {answer}"
    );
    let (status, answer) = w.event(report(run, "unban")).await;
    match status {
        StatusCode::ACCEPTED => assert_eq!(answer["status"], "withdrawn", "{run}: {answer}"),
        StatusCode::SERVICE_UNAVAILABLE => {
            assert_eq!(answer["code"], "lookup_unavailable", "{run}: {answer}");
            check("unban", Some(REFUSED.into()));
            let live = w.rules().await.into_iter().filter(|r| r.status.is_active());
            assert_eq!(live.count(), 1, "{run}: a refused unban ends no rule");
        }
        _ => panic!("{run}: {status} {answer}"),
    }

    // The decision for a deployment where no source reports the end.
    w.state.correlation_config.write().await.value = correlation(&[]);
    let plain = format!("{run}-plain");
    let (status, answer) = w.event(ban_for(&plain, "203.0.113.12")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{run}: {answer}");
    let mut unban = ban_for(&plain, "203.0.113.12");
    unban["action"] = json!("unban");
    let (status, answer) = w.event(unban).await;
    assert!(
        status == StatusCode::ACCEPTED || answer["code"] == "lookup_unavailable",
        "{run}: {status} {answer}"
    );
    check(
        "unban without open attacks",
        (status != StatusCode::ACCEPTED).then(|| REFUSED.into()),
    );
    refused
}

fn everything_in_audit() -> AuditListParams {
    AuditListParams {
        pagination: ListParams {
            limit: 10,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn no_lookup_by_address_fails_for_a_parallel_plan() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = crate::db::turn_tests::postgres().await;
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&pool)
        .await
        .unwrap();
    // Ended history with a few victims whose text is not an address.
    Db::sql(
        &pool,
        "INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at,
             victim_ip, vector, top_dst_ports_json, action, outcome, ban_admission_pop, attack_mode)
         SELECT gen_random_uuid(), 'history-' || n, 'fastnetmon', now(), now() - interval '1 minute',
             CASE WHEN n % 50 = 0 THEN 'any' ELSE '198.51.100.' || n % 250 END, 'udp_flood', '[]',
             'ban', 'dry_run', 'iad1', 'dry-run'
         FROM generate_series(1, 2000) n;
         INSERT INTO attack_ends (event_id, ended_at, ended_by)
             SELECT event_id, now(), 'unban' FROM events;
         ANALYZE",
    )
    .await;
    // Rules and withdrawals only after the ANALYZE: PostgreSQL then takes their page for
    // a full one and plans workers for it, which it does not for an empty table.
    assert_eq!(refused(&pool, "seed").await, [""; 0]);

    for plan in ["force_custom_plan", "force_generic_plan"] {
        let eager = eager(&pool, plan).await;
        assert_eq!(refused(&eager, plan).await, [""; 0], "{plan}");
        // With the label of migration 023 many of the same lookups do meet a parallel
        // plan, so the check above is not empty. PostgreSQL 17 runs them all the same.
        Db::sql(
            &pool,
            "ALTER FUNCTION prefixd_victim_inet(text) PARALLEL RESTRICTED",
        )
        .await;
        let old = refused(&eager, &format!("{plan}-023")).await;
        println!("{plan}, PARALLEL RESTRICTED: {old:?}");
        if version < 170_000 {
            let custom = ["renewal inputs", "unban without open attacks"];
            let custom: &[_] = if plan == "force_custom_plan" {
                &custom
            } else {
                &[]
            };
            for name in [
                "open attacks",
                "open attacks of a source",
                "attacks of events",
                "lost rules",
                "mitigations of an address",
                "GET /v1/events",
                "unban",
            ]
            .iter()
            .chain(custom)
            {
                assert!(old.contains(name), "{plan}, {name}: {old:?}");
            }
        } else {
            assert_eq!(old, [""; 0], "{plan}");
        }
        Db::sql(
            &pool,
            "ALTER FUNCTION prefixd_victim_inet(text) PARALLEL UNSAFE",
        )
        .await;
    }
}

/// Compiling the unban decision took most of its deadline during a burst of attacks,
/// and only that transaction may go without.
#[tokio::test]
async fn an_unban_is_decided_without_jit_and_leaves_the_session_as_it_was() {
    let _metrics = crate::observability::metrics::METRICS_TEST_LOCK
        .lock()
        .await;
    let (_container, pool) = crate::db::turn_tests::postgres().await;
    Db::sql(
        &pool,
        "CREATE TABLE seen (action text, jit text);
         CREATE FUNCTION see() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             INSERT INTO seen VALUES (NEW.action, current_setting('jit')); RETURN NEW; END $$;
         CREATE TRIGGER see BEFORE INSERT ON events FOR EACH ROW EXECUTE FUNCTION see()",
    )
    .await;
    // One connection, so that the second ban reuses the session of the unban.
    let one = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*pool.connect_options()).clone().options([("jit", "on")]))
        .await
        .unwrap();
    let w = World::new(&Db::Postgres(one), |_| {});
    for (id, action) in [("a", "ban"), ("a", "unban"), ("b", "ban")] {
        let (status, answer) = w.event(report(id, action)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    }
    let seen: Vec<(String, String)> = sqlx::query_as("SELECT action, jit FROM seen")
        .fetch_all(&pool)
        .await
        .unwrap();
    let seen: Vec<_> = (seen.iter())
        .map(|(action, jit)| (action.as_str(), jit.as_str()))
        .collect();
    assert_eq!(seen, [("ban", "on"), ("unban", "off"), ("ban", "on")]);
}
