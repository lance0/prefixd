use super::*;

#[tokio::test]
async fn released_copy_matches_real_migrations_and_pre_ready_startup() {
    use prefixd::{
        config::{BgpConfig, Inventory, OperationMode},
        db::{Repository, RepositoryTrait, migrate},
        domain::SpeakerTarget,
    };
    use std::sync::Arc;
    use testcontainers::{ImageExt, runners::AsyncRunner};
    use testcontainers_modules::postgres::Postgres;

    let policy: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../../release/upgrades.json")).unwrap();
    let before = policy["releases"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|r| r["upgrades"].as_array().unwrap())
        .filter_map(|u| u["migration"]["schema_before"].as_i64())
        .max()
        .unwrap();
    let pg = timeout(
        QUERY_LIMIT,
        Postgres::default()
            .with_user(ROLE)
            .with_password(ROLE)
            .with_db_name(LIVE)
            .with_tag(
                std::env::var("PREFIXD_TEST_POSTGRES_TAG").unwrap_or_else(|_| "16-alpine".into()),
            )
            .start(),
    )
    .await
    .unwrap()
    .unwrap();
    let url = format!(
        "postgres://prefixd:prefixd@{}:{}/prefixd",
        pg.get_host().await.unwrap(),
        pg.get_host_port_ipv4(5432).await.unwrap()
    );
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    for &(version, _, sql) in migrate::MIGRATIONS {
        if i64::from(version) > before {
            break;
        }
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    for &(version, name, _) in migrate::MIGRATIONS {
        if i64::from(version) > before {
            break;
        }
        sqlx::query("INSERT INTO schema_migrations(version,name) VALUES ($1,$2)")
            .bind(version)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }
    let bgp: BgpConfig = serde_json::from_str(r#"{"mode":"gobgp","gobgp_grpc":"127.0.0.1:50051","local_asn":64500,"router_id":"192.0.2.1"}"#).unwrap();
    let target = SpeakerTarget::from_config(&bgp).unwrap();
    Repository::new(pool.clone())
        .register_speaker_target("test", &target, false)
        .await
        .unwrap();
    // Later writes must still be detected behind these future maxima.
    sqlx::raw_sql(
        "INSERT INTO mitigations (mitigation_id,scope_hash,pop,victim_ip,vector,match_json,
        action_type,status,created_at,updated_at,expires_at,triggering_event_id,last_event_id)
        VALUES (gen_random_uuid(),'test','test','192.0.2.2','udp','{}','discard','active',
                now(),now(),now()+interval '1 hour',gen_random_uuid(),gen_random_uuid()),
                (gen_random_uuid(),'baseline','baseline','192.0.2.250','udp','{}','discard',
                'expired',now()+interval '1 hour',now()+interval '1 hour',
                now()+interval '2 hours',gen_random_uuid(),gen_random_uuid());
        INSERT INTO withdrawal_requests (operation_id,mitigation_id,pop,nlri_hash,
        rule_json,mitigation_updated_at,terminal_status,actor_type,actor,reason,requested_at,
        completed_at)
        SELECT gen_random_uuid(),mitigation_id,pop,'baseline','{}',updated_at,'withdrawn',
               'operator','baseline','future baseline',now()+interval '1 hour',
               now()+interval '1 hour'
        FROM mitigations WHERE victim_ip='192.0.2.250';
        INSERT INTO audit_log (audit_id,timestamp,schema_version,actor_type,actor_id,
        action,target_type,target_id,details_json)
        VALUES (gen_random_uuid(),now()+interval '1 hour',1,'operator','baseline',
                'lab_future_baseline','mitigation','baseline','{}')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let million = std::env::var_os("PREFIXD_TEST_MILLION_EVENTS").is_some();
    let seed_events: i64 = if million { 1_000_000 } else { 1_000 };
    sqlx::query("INSERT INTO events (event_id, external_event_id, source, event_timestamp, ingested_at, victim_ip, vector, top_dst_ports_json) SELECT gen_random_uuid(), 'seed-' || g, 'seed', now() - (g || ' seconds')::interval, now() - (g || ' seconds')::interval, '192.0.2.' || ((g % 250) + 1), 'udp_flood', '[]' FROM generate_series(1, $1::bigint) AS g")
        .bind(seed_events)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    run_psql(
        pg.id(),
        "postgres",
        "CREATE DATABASE prefixd_before_test TEMPLATE prefixd;",
        QUERY_LIMIT,
    )
    .await
    .unwrap();
    let pool = prefixd::db::init_postgres_pool(&url).await.unwrap();
    let repo = Arc::new(Repository::new(pool.clone()));
    let binding = repo
        .register_speaker_target("test", &target, false)
        .await
        .unwrap();
    assert_eq!(
        repo.tag_unknown_origin("test", OperationMode::Enforced)
            .await
            .unwrap(),
        1
    );
    let (_fence, _starting) = prefixd::fence::start_controller(
        url.parse().unwrap(),
        &binding.owner(),
        &["192.0.2.7/32".into()],
        repo,
        Arc::new(Inventory::new(vec![])),
        Duration::from_secs(5),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let mut live = PgSession::open(pg.id(), LIVE).await.unwrap();
    let mut copy = PgSession::open(pg.id(), "prefixd_before_test")
        .await
        .unwrap();
    assert_eq!(
        i64::from(session_state(&mut copy).await.unwrap().schema),
        before
    );
    assert_eq!(
        i64::from(session_state(&mut live).await.unwrap().schema),
        i64::from(migrate::LATEST_VERSION)
    );
    for session in [&mut live, &mut copy] {
        let count = session
            .query("SELECT count(*) FROM public.events;")
            .await
            .unwrap();
        assert_eq!(count.trim(), seed_events.to_string());
    }
    // Reproduce the connection guard, including on tables large enough
    // for PostgreSQL to choose a parallel scan.
    let mut guard = PgSession::open(pg.id(), "postgres").await.unwrap();
    guard
        .query("BEGIN; LOCK pg_catalog.pg_database IN ACCESS EXCLUSIVE MODE;")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    timeout(CHECK_LIMIT, nothing_newer(&mut copy, &mut live))
        .await
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    guard.query("ROLLBACK;").await.unwrap();
    if million {
        eprintln!("nothing_newer with 1,000,000 events: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(1),
            "nothing_newer with 1,000,000 events took {elapsed:?}"
        );
    }

    // Derived and background rows pass; receipts and promises still refuse.
    for (sql, table) in [
        (
            "INSERT INTO signal_groups (group_id, victim_ip, vector, window_expires_at,
                derived_confidence)
             VALUES (gen_random_uuid(), '192.0.2.90', 'udp_flood',
                now() + interval '1 hour', 0.1)",
            "",
        ),
        (
            "UPDATE events SET outcome = 'failed'
             WHERE event_id = (SELECT event_id FROM events LIMIT 1)",
            "",
        ),
        (
            "INSERT INTO automation_controls (pop) VALUES ('harmless-pop')",
            "",
        ),
        (
            "UPDATE automation_controls SET revision = 1 WHERE pop = 'harmless-pop'",
            "automation_controls",
        ),
        (
            "UPDATE audit_log SET actor_type = 'operator' WHERE action = 'tag_origin_mode'",
            "audit_log",
        ),
        (
            "UPDATE mitigations SET acknowledged_at = now()",
            "mitigations",
        ),
        (
            "INSERT INTO events (event_id, external_event_id, source, event_timestamp,
                ingested_at, victim_ip, vector, top_dst_ports_json)
             VALUES (gen_random_uuid(), 'future-event', 'seed',
                now() + interval '1 hour', now() + interval '1 hour',
                '192.0.2.91', 'udp_flood', '[]')",
            "events",
        ),
        // Inserts behind the maximum and updates that leave count and max unchanged.
        (
            "INSERT INTO events (event_id, external_event_id, source, event_timestamp,
                ingested_at, victim_ip, vector, top_dst_ports_json)
             VALUES (gen_random_uuid(), 'backdated-event', 'seed',
                now() - interval '10 days', now() - interval '10 days',
                '192.0.2.92', 'udp_flood', '[]')",
            "events",
        ),
        (
            "UPDATE events SET ingested_at = now() - interval '10 days'
             WHERE event_id = (SELECT event_id FROM events
                               WHERE victim_ip = '192.0.2.1' LIMIT 1)",
            "events",
        ),
        (
            "INSERT INTO mitigations (mitigation_id,scope_hash,pop,victim_ip,vector,
                match_json,action_type,status,created_at,updated_at,expires_at,
                triggering_event_id,last_event_id)
             VALUES (gen_random_uuid(),'backdated','backdated','192.0.2.93','udp','{}',
                'discard','expired',now() - interval '10 days',
                now() - interval '10 days',now() + interval '1 hour',
                gen_random_uuid(),gen_random_uuid())",
            "mitigations",
        ),
        (
            "UPDATE mitigations SET updated_at = now() - interval '10 days',
                expires_at = expires_at + interval '1 hour'
             WHERE victim_ip = '192.0.2.2'",
            "mitigations",
        ),
        (
            "INSERT INTO withdrawal_requests (operation_id,mitigation_id,pop,nlri_hash,
                rule_json,mitigation_updated_at,terminal_status,actor_type,actor,reason,
                requested_at)
             SELECT gen_random_uuid(),mitigation_id,pop,'backdated','{}',updated_at,
                'withdrawn','operator','backdated','backdated request',
                now() - interval '10 days'
             FROM mitigations WHERE victim_ip = '192.0.2.2'",
            "withdrawal_requests",
        ),
        (
            "INSERT INTO audit_log (audit_id,timestamp,schema_version,actor_type,actor_id,
                action,target_type,target_id,details_json)
             VALUES (gen_random_uuid(),now() - interval '10 days',1,'operator','backdated',
                'lab_backdated','mitigation','backdated','{}')",
            "audit_log",
        ),
        (
            "ALTER TABLE events RENAME COLUMN ingested_at TO missing",
            "events",
        ),
    ] {
        // Keep the harmless rows. Roll each conflicting write back so
        // that it cannot mask the next one. A failed query ends psql.
        if table.is_empty() {
            sqlx::query(sql).execute(&pool).await.unwrap();
            nothing_newer(&mut copy, &mut live).await.unwrap();
        } else {
            live.query(&format!("BEGIN; SET LOCAL search_path = public; {sql};"))
                .await
                .unwrap();
            let reason = nothing_newer(&mut copy, &mut live).await.unwrap_err();
            assert!(reason.contains(table), "{table}: {reason}");
            assert_eq!(newer_work(reason), !sql.starts_with("ALTER"));
            if !sql.starts_with("ALTER") {
                live.query("ROLLBACK;").await.unwrap();
            }
        }
    }

    // Absent tables in an earlier schema must not skip the remaining ones.
    for (missing, seed, remaining) in [
        (
            "DROP TABLE public.oidc_grants, public.oidc_logins;",
            "INSERT INTO tower_sessions.session VALUES ('lab', '', now());",
            "tower_sessions.session",
        ),
        (
            "DROP SCHEMA tower_sessions CASCADE;",
            "INSERT INTO public.oidc_logins
             (state_hash,browser_hash,config_hash,nonce,pkce_verifier,expires_at)
             VALUES (repeat('a',32)::bytea,repeat('b',32)::bytea,repeat('c',32)::bytea,
                     'lab','lab',now());",
            "public.oidc_logins",
        ),
    ] {
        copy.query(&format!("BEGIN; {missing} {seed}"))
            .await
            .unwrap();
        copy.query(CLEAR_SIGN_INS).await.unwrap();
        let count = copy
            .query(&format!("SELECT count(*) FROM {remaining};"))
            .await
            .unwrap();
        assert_eq!(count, "0");
        copy.query("ROLLBACK;").await.unwrap();
    }
}

#[test]
fn names_are_strict_and_match_rollback_allowlist() {
    assert!(valid_database("prefixd_before_0_32_0"));
    assert!(!valid_database("postgres"));
    assert!(!valid_database("bad-name"));
    assert!(!valid_database("bad'name"));
    assert!(valid_container("prefixd-postgres-1"));
    assert!(!valid_container("--privileged"));
    assert!(valid_failed_name("prefixd_failed_20261226_211530"));
    assert!(valid_failed_name("prefixd_failed_20261226_2115"));
    assert!(!valid_failed_name("prefixd_failed_20261226"));
    assert!(!valid_failed_name("prefixd_failed_20261226_211530_extra"));
    assert!(valid_archive_name(
        "prefixd_before_0_32_0",
        "prefixd_before_0_32_0_20261226_211530_abcdef12"
    ));
    assert!(!valid_archive_name(
        "prefixd_before_0_32_0",
        "prefixd_before_0_32_1_20261226_211530_abcdef12"
    ));
    assert!(!valid_archive_name(
        "prefixd_before_0_32_0",
        "prefixd_before_0_32_0_20261226_211530_ABCDEF12"
    ));
}

fn ready_state(schema: u32, rows: &[(&str, &str, &str)]) -> State {
    State {
        recovering: false,
        schema,
        ready_table: schema >= 46,
        ready: rows
            .iter()
            .map(|(owner, version, ready_at)| ReadyRow {
                owner: (*owner).to_owned(),
                version: (*version).to_owned(),
                ready_at: (*ready_at).to_owned(),
            })
            .collect(),
        migrating: false,
    }
}

#[test]
fn old_ready_row_does_not_prove_the_new_version_was_ready() {
    let target = super::super::plan::target_version();
    let old = format!("{target}-old");
    let old_row = ("prefixd.pop.owner", old.as_str(), "2026-12-26 10:00:00+00");
    let live = ready_state(46, &[old_row]);
    assert_eq!(ready_proof(&live, None), Ok(false));
    let copy = ready_state(46, &[old_row]);
    assert_eq!(ready_proof(&live, Some(&copy)), Ok(false));
    // A return starts the old version again; it writes its own new ready_at.
    let rewritten = ready_state(
        46,
        &[("prefixd.pop.owner", old.as_str(), "2026-12-26 10:05:00+00")],
    );
    assert_eq!(ready_proof(&rewritten, None), Ok(false));
    assert_eq!(ready_proof(&rewritten, Some(&copy)), Ok(false));
}

#[test]
fn target_ready_row_proves_ready_and_same_target_retry_does_not() {
    let target = super::super::plan::target_version();
    let old = format!("{target}-old");
    let copy = ready_state(
        46,
        &[("prefixd.pop.owner", old.as_str(), "2026-12-26 10:00:00+00")],
    );
    let old_live = ready_state(
        46,
        &[("prefixd.pop.owner", old.as_str(), "2026-12-26 10:05:00+00")],
    );
    assert_eq!(ready_proof(&old_live, Some(&copy)), Ok(false));
    let new_live = ready_state(
        47,
        &[("prefixd.pop.owner", target, "2026-12-26 10:06:00+00")],
    );
    assert_eq!(ready_proof(&new_live, Some(&copy)), Ok(true));
    assert_eq!(ready_proof(&new_live, None), Ok(true));
    // A row that was already in the copy is not evidence of a new ready.
    let same = ready_state(
        46,
        &[("prefixd.pop.owner", target, "2026-12-26 10:00:00+00")],
    );
    assert_eq!(ready_proof(&same, Some(&same)), Ok(false));
    let rewritten = ready_state(
        46,
        &[("prefixd.pop.owner", target, "2026-12-26 10:01:00+00")],
    );
    assert_eq!(ready_proof(&rewritten, Some(&same)), Ok(true));
}

#[test]
fn newer_copy_schema_is_still_refused_before_ready() {
    let target = super::super::plan::target_version();
    let live = ready_state(
        46,
        &[("prefixd.pop.owner", target, "2026-12-26 10:00:00+00")],
    );
    let copy = ready_state(47, &[]);
    assert_eq!(ready_proof(&live, Some(&copy)), Err(SCHEMA));
}

#[test]
fn session_sql_and_identity_avoid_unrelated_clients_and_pid_reuse() {
    let address = "172.18.0.5";
    let sql = controller_sessions_sql(address);
    assert!(sql.contains("usename = 'prefixd'"), "{sql}");
    assert!(sql.contains("datname = 'prefixd'"), "{sql}");
    assert!(sql.contains("client_addr = '172.18.0.5'::inet"), "{sql}");
    assert!(sql.contains("backend_type = 'client backend'"), "{sql}");
    assert!(!sql.contains("client client"), "{sql}");
    assert!(
        sql.contains("datid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = 'prefixd')")
    );
    assert_eq!(
        session_filter(address),
        "usename = 'prefixd' AND datname = 'prefixd' AND datid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = 'prefixd') AND client_addr = '172.18.0.5'::inet AND backend_type = 'client backend' AND pid <> pg_backend_pid()"
    );
    let first = ControllerSession {
        pid: 42,
        started: 1_700_000_000_000_001,
    };
    let second = ControllerSession {
        pid: 43,
        started: 1_700_000_000_000_002,
    };
    let reused_pid = ControllerSession {
        pid: 42,
        started: 1_700_000_000_000_099,
    };
    assert_eq!(
        still_present(&[reused_pid, second], &[first, second]),
        vec![second]
    );
    let terminate = terminate_sessions_sql(address, 7, &[first, second]);
    assert!(
        terminate.contains("pg_terminate_backend(pid)"),
        "{terminate}"
    );
    assert!(
        terminate.contains(
            "pid = 42 AND (extract(epoch FROM backend_start) * 1000000)::bigint = 1700000000000001"
        ),
        "{terminate}"
    );
    assert!(
        terminate.contains(
            "pid = 43 AND (extract(epoch FROM backend_start) * 1000000)::bigint = 1700000000000002"
        ),
        "{terminate}"
    );
    assert!(terminate.contains("datid = 7::oid"), "{terminate}");
    assert!(
        terminate.contains("client_addr = '172.18.0.5'::inet"),
        "{terminate}"
    );
    assert!(terminate.contains("usename = 'prefixd'"), "{terminate}");
}

#[test]
fn captured_sessions_parse_strictly() {
    let parsed = parse_controller_sessions(
        r#"{"cluster":"123456","live":42,"sessions":[{"pid":10,"started":20}]}"#,
    )
    .unwrap();
    assert_eq!(parsed.cluster, "123456");
    assert_eq!(parsed.live, 42);
    assert_eq!(
        parsed.sessions,
        vec![ControllerSession {
            pid: 10,
            started: 20
        }]
    );
    assert_eq!(
        parse_controller_sessions(r#"{"live":42,"sessions":[]}"#).unwrap_err(),
        SERVER
    );
    assert_eq!(
        parse_controller_sessions(r#"{"cluster":"abc","live":42,"sessions":[]}"#).unwrap_err(),
        CLUSTER
    );
    assert_eq!(
        parse_controller_sessions(r#"{"cluster":"123","live":0,"sessions":[]}"#).unwrap_err(),
        SERVER
    );
    assert_eq!(
        parse_controller_sessions(
            r#"{"cluster":"123","live":42,"sessions":[{"pid":0,"started":20}]}"#
        )
        .unwrap_err(),
        SERVER
    );
}

#[tokio::test]
async fn drain_rejects_bad_names_and_missing_snapshot_without_touching_database() {
    assert_eq!(
        controller_sessions("--bad", "172.18.0.5")
            .await
            .unwrap_err(),
        UNSAFE_NAME
    );
    assert_eq!(
        controller_sessions("prefixd-postgres-1", "not-an-address")
            .await
            .unwrap_err(),
        UNSAFE_NAME
    );
    assert_eq!(
        drain_controller("--bad", None).await.unwrap_err(),
        UNSAFE_NAME
    );
    assert_eq!(drain_controller("prefixd-postgres-1", None).await, Ok(()));
}

#[tokio::test]
async fn drain_ends_only_recorded_controller_clients() {
    use sqlx::Connection;
    use testcontainers::{ImageExt, runners::AsyncRunner};
    use testcontainers_modules::postgres::Postgres;

    let pg = timeout(
        QUERY_LIMIT,
        Postgres::default()
            .with_user(ROLE)
            .with_password(ROLE)
            .with_db_name(LIVE)
            .with_tag(
                std::env::var("PREFIXD_TEST_POSTGRES_TAG").unwrap_or_else(|_| "16-alpine".into()),
            )
            .start(),
    )
    .await
    .unwrap()
    .unwrap();
    let url = format!(
        "postgres://prefixd:prefixd@{}:{}/prefixd",
        pg.get_host().await.unwrap(),
        pg.get_host_port_ipv4(5432).await.unwrap()
    );
    let mut controller = sqlx::PgConnection::connect(&url).await.unwrap();
    let controller_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut controller)
        .await
        .unwrap();
    let controller_task = tokio::spawn(async move {
        let _ = sqlx::query("SELECT pg_sleep(60)")
            .execute(&mut controller)
            .await;
    });
    let mut address = String::new();
    let until = Instant::now() + Duration::from_secs(10);
    while address.is_empty() {
        let out = run_psql(
            pg.id(),
            "postgres",
            &format!(
                "SELECT host(client_addr) FROM pg_catalog.pg_stat_activity \
                 WHERE pid = {controller_pid} AND state = 'active' AND query LIKE 'SELECT pg_sleep%';"
            ),
            CHECK_LIMIT,
        )
        .await
        .unwrap();
        address = out.trim().to_owned();
        if address.is_empty() {
            assert!(
                Instant::now() < until,
                "controller session never became active"
            );
            sleep(Duration::from_millis(50)).await;
        }
    }
    let captured = controller_sessions(pg.id(), &address).await.unwrap();
    assert!(captured.sessions.iter().any(|s| s.pid == controller_pid));

    // A second client with the same address starts after capture. It is not
    // part of the stopped controller's snapshot and must survive the drain.
    let mut unrelated_tcp = sqlx::PgConnection::connect(&url).await.unwrap();
    let unrelated_tcp_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut unrelated_tcp)
        .await
        .unwrap();
    let unrelated_tcp_task = tokio::spawn(async move {
        let _ = sqlx::query("SELECT pg_sleep(60)")
            .execute(&mut unrelated_tcp)
            .await;
    });
    // A Unix-socket client is also unrelated, even with the same role/database.
    let mut unrelated_unix = PgSession::open(pg.id(), LIVE).await.unwrap();
    let unrelated_unix_pid = unrelated_unix.pid().await.unwrap();
    unrelated_unix.send("SELECT pg_sleep(60);").await.unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let out = run_psql(
            pg.id(),
            "postgres",
            &format!(
                "SELECT count(*) FROM pg_catalog.pg_stat_activity \
                 WHERE pid IN ({unrelated_tcp_pid}, {unrelated_unix_pid}) AND state = 'active';"
            ),
            CHECK_LIMIT,
        )
        .await
        .unwrap();
        if out.trim() == "2" {
            break;
        }
        assert!(
            Instant::now() < until,
            "unrelated clients never became active"
        );
        sleep(Duration::from_millis(50)).await;
    }

    timeout(DRAIN_LIMIT, drain_controller(pg.id(), Some(&captured)))
        .await
        .unwrap()
        .unwrap();
    let controller_gone = run_psql(
        pg.id(),
        "postgres",
        &format!("SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE pid = {controller_pid};"),
        CHECK_LIMIT,
    )
    .await
    .unwrap();
    assert_eq!(controller_gone.trim(), "0");
    timeout(Duration::from_secs(5), controller_task)
        .await
        .unwrap()
        .unwrap();
    let unrelated = run_psql(
        pg.id(),
        "postgres",
        &format!(
            "SELECT count(*) FROM pg_catalog.pg_stat_activity \
             WHERE pid IN ({unrelated_tcp_pid}, {unrelated_unix_pid});"
        ),
        CHECK_LIMIT,
    )
    .await
    .unwrap();
    assert_eq!(unrelated.trim(), "2");
    assert!(!unrelated_tcp_task.is_finished());
    // A second drain of the same snapshot has nothing left to end.
    timeout(DRAIN_LIMIT, drain_controller(pg.id(), Some(&captured)))
        .await
        .unwrap()
        .unwrap();

    let _ = run_psql(
        pg.id(),
        "postgres",
        &format!(
            "SELECT pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity \
             WHERE pid IN ({unrelated_tcp_pid}, {unrelated_unix_pid});"
        ),
        CHECK_LIMIT,
    )
    .await;
    let _ = timeout(Duration::from_secs(5), unrelated_tcp_task).await;
    let _ = unrelated_unix.close().await;
}
