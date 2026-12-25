//! Records on PostgreSQL: order, bounds, the list, and no part in real work.
use super::*;
use crate::db::turn_tests::{
    configure_synchronous_standby, lock_waiter, postgres, postgres_own, wait_sync_rep,
};
use crate::db::{ObservedListParams, Repository, RepositoryTrait};
use crate::domain::MAX_OBSERVED_RULES;
use sqlx::PgPool;

mod totals;

const APP: &str = "observed-writer";

async fn small_pool(pool: &PgPool, connections: u32) -> PgPool {
    let options = pool.connect_options().as_ref().clone();
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(connections)
        .acquire_timeout(Wait::from_secs(5))
        .connect_with(options.application_name(APP))
        .await
        .unwrap()
}

/// Observation work on its own two connections, like the real process.
async fn on_postgres(pool: &PgPool, text: &str) -> (Arc<AppState>, Arc<Repository>) {
    let shape = loaded(text);
    let repo = Arc::new(Repository::new(pool.clone()));
    let state = AppState::new(
        shape.state.settings.clone(),
        shape.state.inventory.read().await.clone(),
        shape.state.playbooks.read().await.value.clone(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    state.correlation_config.write().await.value.enabled = false;
    let small = Arc::new(Repository::new(small_pool(pool, 2).await));
    (state.with_observation_repo(small).unwrap(), repo)
}

async fn drain(state: &Arc<AppState>) {
    soon(crate::api::handlers::observe::drain(state)).await;
}

/// One row to vary.
async fn sample() -> ObservedRule {
    let f = loaded(&books(&[LOOSE]));
    f.state.correlation_config.write().await.value.enabled = false;
    ban(&f, sized_event("base", "a", Some(5))).await.unwrap();
    seen(&f).await.remove(0)
}

fn copies(row: &ObservedRule, count: usize) -> Vec<ObservedRule> {
    let copy = |_| ObservedRule {
        observation_id: Uuid::new_v4(),
        ..row.clone()
    };
    (0..count).map(copy).collect()
}

async fn count(pool: &PgPool) -> i64 {
    let query = sqlx::query_scalar("SELECT count(*) FROM observed_rules");
    query.fetch_one(pool).await.unwrap()
}

fn batch(ids: &[&str]) -> Value {
    let events: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            json!({"event_id": id, "timestamp": jiff::Timestamp::now(), "source": "a", "bps": 5,
                "victim_ip": format!("203.0.113.{}", 30 + i), "vector": "udp_flood",
                "confidence": 0.9})
        })
        .collect();
    json!({ "events": events })
}

async fn check_port_zero_unban(state: &Arc<AppState>) {
    let ban = json!({"event_id":"zero", "timestamp":jiff::Timestamp::now(), "source":"a",
        "victim_ip":VICTIM, "vector":"udp_flood", "top_dst_ports":[0],
        "direction":"incoming", "bps":5, "confidence":0.9});
    let (_, refusal) = answer_of(state, "/v1/events", ban).await;
    assert_eq!(refusal["code"], "destination_ports_required", "{refusal}");
    assert!(
        state
            .repo
            .find_ban_event_by_external_id("a", "zero")
            .await
            .unwrap()
            .is_none()
    );
    for (direction, marked) in [("outgoing", false), ("incoming", true)] {
        let unban = json!({"event_id":direction, "timestamp":jiff::Timestamp::now(), "source":"a",
            "victim_ip":VICTIM, "vector":"udp_flood", "action":"unban", "direction":direction});
        let (_, answer) = answer_of(state, "/v1/events", unban).await;
        assert_eq!(answer["status"], "no_active_mitigation", "{answer}");
        drain(state).await;
        let page = listed(state, "").await;
        let row = &page["observations"][0];
        assert_eq!(row["result"], "would_apply", "{page}");
        assert_eq!(row["direction"], "incoming");
        assert_eq!(
            row["unban_reported_at"].is_string(),
            marked,
            "{direction}: {row}"
        );
    }
}

fn port_zero_books() -> String {
    books(&[LOOSE, &REAL.replace("police, rate_bps: 5000000", "discard")])
}

#[tokio::test]
async fn mock_port_zero_unban_without_stored_event() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let f = loaded(&port_zero_books());
    f.state.correlation_config.write().await.value.enabled = false;
    check_port_zero_unban(&f.state).await;
}

#[tokio::test]
async fn postgres_port_zero_unban_without_stored_event() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let (state, _) = on_postgres(&pool, &port_zero_books()).await;
    check_port_zero_unban(&state).await;
}

#[tokio::test]
async fn a_retry_never_takes_observation_direction_from_legacy_payloads() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let (state, repo) = on_postgres(&pool, &books(&[LOOSE])).await;
    let mut input = sized_event("legacy", "a", Some(5));
    input.direction = Some(crate::domain::Direction::Incoming);
    let mut original = crate::domain::AttackEvent::from_input(input);
    original.ban_admission_pop = Some(state.settings.pop.clone());
    repo.insert_event(&original).await.unwrap();
    // Before schema 2 the detector could supply the reserved object itself.
    sqlx::query("UPDATE events SET schema_version = 1 WHERE event_id = $1")
        .bind(original.event_id)
        .execute(&pool)
        .await
        .unwrap();
    let retry = json!({"event_id":"legacy", "timestamp":jiff::Timestamp::now(), "source":"a",
        "victim_ip":VICTIM, "vector":"udp_flood", "direction":"outgoing"});
    answer_of(&state, "/v1/events", retry).await;
    drain(&state).await;
    let page = listed(&state, "").await;
    let row = &page["observations"][0];
    assert_eq!(row["event_id"], original.event_id.to_string(), "{page}");
    assert_eq!(row.get("direction"), Some(&Value::Null), "{row}");
}

/// PostgreSQL and the mock mark the same rows, for every difference that counts.
#[tokio::test]
async fn postgres_marks_the_rows_the_rule_selects() {
    let (_container, pool) = postgres().await;
    let repo = crate::db::Repository::new(pool.clone());
    let f = loaded(&books(&[LOOSE]));
    let mut base = sample().await;
    let now = jiff::Timestamp::from_second(1_800_000_000).unwrap();
    let at = move |seconds: i64| now + SignedDuration::from_secs(seconds);
    base.observed_at = at(-50);
    base.effective_expires_at = Some(at(50));
    type Change = Box<dyn Fn(&mut ObservedRule)>;
    let changes: Vec<Change> = vec![
        Box::new(|_| {}),
        Box::new(|r| r.pop = "elsewhere".into()),
        Box::new(|r| r.source = "b".into()),
        Box::new(|r| r.victim_ip = "203.0.113.11".into()),
        Box::new(|r| r.vector = AttackVector::SynFlood),
        Box::new(|r| r.vector = AttackVector::Unknown),
        Box::new(|r| r.result = ObservedResult::Refused),
        Box::new(|r| r.unban_reported_at = Some(r.observed_at)),
        Box::new(move |r| r.effective_expires_at = Some(at(0))),
        Box::new(move |r| r.effective_expires_at = Some(at(1))),
        Box::new(move |r| r.observed_at = at(500)),
        Box::new(|r| r.external_event_id = None),
    ];
    let mut rows = Vec::new();
    for (i, change) in changes.iter().enumerate() {
        let mut row = base.clone();
        row.observation_id = Uuid::new_v4();
        row.external_event_id = Some(format!("e{i}"));
        change(&mut row);
        rows.push(row);
    }
    let mut input = sized_event("incoming", "a", Some(5));
    input.direction = Some(crate::domain::Direction::Incoming);
    let event = crate::domain::AttackEvent::from_input(input);
    repo.insert_event(&event).await.unwrap();
    f.repo.insert_event(&event).await.unwrap();
    rows[0].event_id = event.event_id;
    // A legacy row still needs its event. A new outgoing observation
    // takes precedence even if the event says incoming.
    rows[9].event_id = event.event_id;
    rows[9].direction = Some(crate::domain::Direction::Outgoing);
    for (vector, episode, outgoing, expected) in [
        (AttackVector::UdpFlood, None, false, 4),
        (AttackVector::UdpFlood, None, true, 3),
        (AttackVector::Unknown, None, false, 6),
        (AttackVector::UdpFlood, Some("e9"), false, 1),
        (AttackVector::UdpFlood, Some("e2"), false, 0),
    ] {
        let unban = crate::domain::ObservedUnban {
            pop: base.pop.clone(),
            source: "a".into(),
            victim_ip: base.victim_ip.clone(),
            vector,
            episode: episode.map(Into::into),
            fingerprint_end: None,
            outgoing,
            at: now,
        };
        sqlx::query("TRUNCATE observed_rules")
            .execute(&pool)
            .await
            .unwrap();
        repo.insert_observed_rules(&rows, None, None).await.unwrap();
        *f.repo.observed_rules.lock().unwrap() = rows.clone();
        repo.mark_observed_unban(&unban, None).await.unwrap();
        f.repo.mark_observed_unban(&unban, None).await.unwrap();
        for id in rows.iter().map(|row| row.observation_id) {
            let stored: Option<jiff_sqlx::Timestamp> = sqlx::query_scalar(
                "SELECT unban_reported_at FROM observed_rules WHERE observation_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            let mock = recorded(&f);
            let mock = mock.iter().find(|row| row.observation_id == id).unwrap();
            assert_eq!(
                stored.map(jiff_sqlx::Timestamp::to_jiff),
                mock.unban_reported_at,
                "{vector:?} {episode:?} {mock:?}"
            );
        }
        let marked = recorded(&f);
        let marked = marked
            .iter()
            .filter(|row| row.unban_reported_at == Some(now));
        assert_eq!(marked.count(), expected, "{vector:?} {episode:?}");
    }
}

#[tokio::test]
async fn postgres_marks_fingerprint_end_rows_like_the_selection() {
    let (_container, pool) = postgres().await;
    let repo = crate::db::Repository::new(pool.clone());
    let f = loaded(&books(&[LOOSE]));
    let mut base = sample().await;
    let now = jiff::Timestamp::from_second(1_800_000_000).unwrap();
    let at = move |seconds: i64| now + SignedDuration::from_secs(seconds);
    let stamp = |seconds: i64| format!("{:.9}", at(seconds));
    base.observed_at = at(-50);
    base.effective_expires_at = Some(at(50));
    base.result = ObservedResult::WouldApply;
    base.effect = Some(ObservedEffect::Create);
    base.external_event_id = None;
    let row = |stamp_seconds: Option<i64>, source: &str, vector: AttackVector| {
        let mut row = base.clone();
        row.observation_id = Uuid::new_v4();
        row.source = source.into();
        row.vector = vector;
        row.external_event_id = stamp_seconds.map(|seconds| format!("fp-mark:{}", stamp(seconds)));
        row
    };
    let rows = vec![
        row(Some(-100), "a", AttackVector::UdpFlood), // marked
        row(Some(0), "a", AttackVector::UdpFlood),    // exact bound, marked
        row(Some(1), "a", AttackVector::UdpFlood),    // later, not marked
        row(Some(-100), "b", AttackVector::UdpFlood), // other source
        row(Some(-100), "a", AttackVector::SynFlood), // other vector
        row(None, "a", AttackVector::UdpFlood),       // no ID
    ];
    let mut neighbor = row(Some(-100), "a", AttackVector::UdpFlood);
    neighbor.external_event_id = Some(format!("fp-markx:{}", stamp(-100)));
    let mut extra = row(Some(-100), "a", AttackVector::UdpFlood);
    extra.external_event_id = Some(format!("fp-mark:{}:extra", stamp(-100)));
    let mut rows = rows;
    rows.extend([neighbor, extra]);
    let unban = crate::domain::ObservedUnban {
        pop: base.pop.clone(),
        source: "a".into(),
        victim_ip: base.victim_ip.clone(),
        vector: AttackVector::UdpFlood,
        episode: Some(format!("fp-mark:{}", stamp(100))),
        fingerprint_end: Some(crate::domain::AlertFingerprintEnd::new("fp-mark", now)),
        outgoing: false,
        at: now,
    };
    sqlx::query("TRUNCATE observed_rules")
        .execute(&pool)
        .await
        .unwrap();
    repo.insert_observed_rules(&rows, None, None).await.unwrap();
    *f.repo.observed_rules.lock().unwrap() = rows.clone();
    repo.mark_observed_unban(&unban, None).await.unwrap();
    f.repo.mark_observed_unban(&unban, None).await.unwrap();
    for id in rows.iter().map(|row| row.observation_id) {
        let stored: Option<jiff_sqlx::Timestamp> = sqlx::query_scalar(
            "SELECT unban_reported_at FROM observed_rules WHERE observation_id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let mock = recorded(&f);
        let mock = mock.iter().find(|row| row.observation_id == id).unwrap();
        assert_eq!(
            stored.map(jiff_sqlx::Timestamp::to_jiff),
            mock.unban_reported_at,
            "{mock:?}"
        );
    }
    let marked = recorded(&f);
    let marked: Vec<_> = marked
        .iter()
        .filter(|row| row.unban_reported_at == Some(now))
        .map(|row| row.external_event_id.clone().unwrap())
        .collect();
    assert_eq!(
        marked,
        vec![
            format!("fp-mark:{}", stamp(-100)),
            format!("fp-mark:{}", stamp(0)),
        ]
    );
}

async fn listed(state: &Arc<AppState>, query: &str) -> Value {
    read_report(state, &format!("/rules{query}")).await
}

async fn read_report(state: &Arc<AppState>, suffix: &str) -> Value {
    let app = crate::api::create_test_router(state.clone());
    let request = axum::http::Request::get(format!("/v1/playbooks/observations{suffix}"));
    get_report(&app, request).await
}

async fn get_report(app: &axum::Router, request: axum::http::request::Builder) -> Value {
    use tower::ServiceExt;
    let request = request.body(axum::body::Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let mut body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    body["http"] = json!(status);
    body
}

/// The writer gives up on an insert whose COMMIT is still running. The unban's
/// mark waits for that COMMIT and reaches the rows, and a retry adds nothing.
#[tokio::test]
async fn a_mark_and_a_retry_wait_for_an_insert_whose_reply_is_lost() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    // Changes synchronous_standby_names for the whole server; keep its own server.
    let (_container, pool) = postgres_own().await;
    let writer = Repository::new(small_pool(&pool, 2).await);
    let row = sample().await;
    let rows = copies(&row, 2);
    let set = "ALTER SYSTEM SET synchronous_standby_names = 'prefixd_missing_standby'";
    configure_synchronous_standby(&pool, set, "prefixd_missing_standby").await;
    let insert = {
        let (writer, rows) = (writer.clone(), rows.clone());
        tokio::spawn(async move { writer.insert_observed_rules(&rows, Some(0), None).await })
    };
    wait_sync_rep(&pool, APP).await;
    insert.abort();
    assert!(insert.await.unwrap_err().is_cancelled());

    let unban = crate::domain::ObservedUnban {
        pop: row.pop.clone(),
        source: row.source.clone(),
        victim_ip: row.victim_ip.clone(),
        vector: row.vector,
        episode: None,
        fingerprint_end: None,
        outgoing: false,
        at: row.observed_at,
    };
    let mark = writer.mark_observed_unban(&unban, None);
    let release = async {
        lock_waiter(&pool, "%pg_advisory_xact_lock%").await;
        let clear = "ALTER SYSTEM RESET synchronous_standby_names";
        configure_synchronous_standby(&pool, clear, "").await;
    };
    let (marked, ()) = tokio::join!(mark, release);
    marked.unwrap();
    let kept = writer.insert_observed_rules(&rows, None, None).await;
    assert_eq!(kept.unwrap(), 2);
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observed_rules WHERE unban_reported_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((count(&pool).await, marked), (2, 2));
}

/// Two listings wait for a locked table, one of them after its client left. A
/// third is refused, and a ban gets the only connection of the main pool.
#[tokio::test]
async fn stuck_and_canceled_listings_take_no_connection_from_a_ban() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    // What a ban needs at once, so a listing in it would be in the way.
    let real = small_pool(&pool, 2).await;
    let (state, repo) = on_postgres(&real, &books(&[LOOSE, REAL])).await;
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE observed_rules IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let read = |suffix: &'static str| {
        let state = state.clone();
        tokio::spawn(async move { read_report(&state, suffix).await })
    };
    let (gone, stuck) = (read("/rules"), read(""));
    let waiting = async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock' AND query LIKE '%FROM observed_rules%'
                   AND application_name = 'observed-writer' AND pid <> pg_backend_pid()
                   AND datname = current_database()",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting == 2 {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    soon(waiting).await;
    for suffix in ["/rules", ""] {
        let full = tokio::time::timeout(Wait::from_secs(1), read_report(&state, suffix));
        assert_eq!(full.await.expect("no wait for a permit")["http"], 503);
    }
    gone.abort();
    assert!(gone.await.unwrap_err().is_cancelled());
    let answer = post_event(&state, "b1").await;
    assert_eq!(answer["status"], "accepted", "{answer}");
    let pop = state.settings.pop.clone();
    assert_eq!(repo.count_active_flowspec_by_pop(&pop).await.unwrap(), 1);
    assert!(!stuck.is_finished(), "the ban ran while a listing waited");
    // Both reports time out on the locked table.
    let list = read("/rules");
    assert_eq!(soon(stuck).await.unwrap()["http"], 503);
    assert_eq!(soon(list).await.unwrap()["http"], 503);
    lock.rollback().await.unwrap();
    assert_eq!(listed(&state, "").await["http"], 200);
    assert_eq!(read_report(&state, "").await["http"], 200);
}

async fn post_event(state: &Arc<AppState>, id: &str) -> Value {
    let event = batch(&[id])["events"][0].clone();
    answer_of(state, "/v1/events", event).await.1
}

/// The cap holds after a large insert, a retry adds nothing, and old rows go in
/// bounded steps. An operator's own DELETE does not end that.
#[tokio::test]
async fn the_cap_and_the_age_limit_hold() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool.clone());
    let row = sample().await;
    let first = copies(&row, 1);
    repo.insert_observed_rules(&first, None, None)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO observed_rules OVERRIDING USER VALUE
         SELECT (jsonb_populate_record(o, jsonb_build_object('observation_id', gen_random_uuid()))).*
         FROM observed_rules o, generate_series(2, $1)",
    )
    .bind(MAX_OBSERVED_RULES)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(count(&pool).await, MAX_OBSERVED_RULES);
    let added = copies(&row, 2_048);
    for kept in [Some(MAX_OBSERVED_RULES), None] {
        let kept = repo.insert_observed_rules(&added, kept, None).await;
        assert_eq!(kept.unwrap(), MAX_OBSERVED_RULES);
        assert_eq!(count(&pool).await, MAX_OBSERVED_RULES);
    }
    let ids: Vec<_> = added.iter().map(|row| row.observation_id).collect();
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT observation_id FROM observed_rules
         ORDER BY sequence DESC LIMIT 2048) AS last WHERE observation_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 2_048, "the oldest rows made room");

    // Fewer rows than the writer counted.
    sqlx::query("DELETE FROM observed_rules WHERE sequence > (SELECT min(sequence) + 2499 FROM observed_rules)")
        .execute(&pool)
        .await
        .unwrap();
    let other = ObservedRule {
        pop: "elsewhere".into(),
        ..row.clone()
    };
    let other = copies(&other, 1);
    repo.insert_observed_rules(&other, None, None)
        .await
        .unwrap();
    let cutoff = row.observed_at + SignedDuration::from_secs(1);
    for expected in [1_000, 1_000, 500, 0] {
        let removed = repo.prune_observed_rules(&row.pop, cutoff, None).await;
        assert_eq!(removed.unwrap(), expected);
    }
    let kept = repo.insert_observed_rules(&added, Some(MAX_OBSERVED_RULES), None);
    assert_eq!(kept.await.unwrap(), 2_048, "the table was empty");
    assert_eq!(
        count(&pool).await,
        2_049,
        "the new rows and the other POP's"
    );
}

#[tokio::test]
async fn postgres_removes_old_rows_whatever_their_order() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    assert_age_ignores_storage_order(&Repository::new(pool)).await;
}

/// A row that commits while the list runs is in both parts of the answer or in
/// neither. The view holds each reading statement after its snapshot.
#[tokio::test]
async fn a_page_and_its_oldest_row_come_from_one_snapshot() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let row = sample().await;
    let writer = Repository::new(pool.clone());
    let rows = copies(&row, 1);
    writer
        .insert_observed_rules(&rows, None, None)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE kept AS SELECT * FROM observed_rules;
         ALTER TABLE observed_rules RENAME TO stored;
         TRUNCATE stored;
         CREATE FUNCTION gate() RETURNS boolean LANGUAGE plpgsql STABLE AS
             $$ BEGIN PERFORM pg_advisory_lock_shared(4152); RETURN true; END $$;
         CREATE VIEW observed_rules AS SELECT * FROM stored WHERE gate();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut gate = pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(4152)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let params = ObservedListParams {
        pop: row.pop.clone(),
        limit: 10,
        ..Default::default()
    };
    let list = writer.list_observed_rules(&params);
    let commit = async {
        lock_waiter(&pool, "%observed_rules%").await;
        sqlx::query("INSERT INTO stored OVERRIDING USER VALUE SELECT * FROM kept")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_unlock(4152)")
            .execute(&mut *gate)
            .await
            .unwrap();
    };
    let (page, ()) = tokio::join!(list, commit);
    let page = page.unwrap();
    assert_eq!(page.rows.is_empty(), page.oldest_kept.is_none(), "{page:?}");
}

/// What a ban stored comes back whole from the list, also a rate that does not
/// fit a signed number, and pages follow storage order where times are equal.
#[tokio::test]
async fn the_list_pages_in_storage_order_and_filters() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let (state, repo) = on_postgres(&pool, &books(&[LOOSE, COPY])).await;
    let answer = post_event(&state, "e1").await;
    assert_eq!(answer["status"], "accepted_no_playbook", "{answer}");
    assert_eq!(answer.get("observed"), None);
    drain(&state).await;
    let page = listed(&state, "").await;
    assert_eq!(page["count"], 2, "{page}");
    // Newest first, so the last playbook of the event leads.
    assert_eq!(page["observations"][0]["playbook"], "copy");
    assert_eq!(page["observations"][1]["playbook"], "loose");
    assert_eq!(page["oldest_kept"], page["observations"][1]["observed_at"]);
    let unchecked = page["not_checked"].as_array().unwrap();
    assert!(unchecked.contains(&json!("router")));
    let event = answer["event_id"].as_str().unwrap();
    for (query, count) in [
        (format!("?event_id={event}"), 2),
        (format!("?event_id={}", Uuid::new_v4()), 0),
        ("?playbook=copy".into(), 1),
        ("?result=would_apply".into(), 1),
        ("?end=2020-01-01T00:00:00Z".into(), 0),
    ] {
        let found = listed(&state, &query).await;
        assert_eq!(found["count"], count, "{query}: {found}");
        assert_eq!(found["oldest_kept"], page["oldest_kept"], "{query}");
    }
    for query in [
        "?cursor=e1.x",
        "?cursor=o1.x",
        "?limit=0",
        "?result=maybe",
        "?start=x",
        "?playbook=a%00b",
    ] {
        assert_eq!(listed(&state, query).await["http"], 400, "{query}");
    }

    // All with one time; the mock agrees on the order and the filters.
    let params = ObservedListParams {
        pop: state.settings.pop.clone(),
        limit: 10,
        ..Default::default()
    };
    let mut rows = copies(&repo.list_observed_rules(&params).await.unwrap().rows[1], 5);
    rows[0].rate_bps = Some(u64::MAX);
    rows[1].effective_rate_bps = Some(u64::MAX);
    sqlx::query("TRUNCATE observed_rules")
        .execute(&pool)
        .await
        .unwrap();
    let mock = MockRepository::new();
    repo.insert_observed_rules(&rows, None, None).await.unwrap();
    mock.insert_observed_rules(&rows, None, None).await.unwrap();
    let (mut query, mut ids) = (String::from("?limit=2"), Vec::new());
    loop {
        let page = listed(&state, &query).await;
        let found = page["observations"].as_array().unwrap();
        ids.extend(found.iter().map(|row| row["observation_id"].clone()));
        let Some(cursor) = page["next_cursor"].as_str() else {
            break;
        };
        query = format!("?limit=2&cursor={cursor}");
    }
    let expected: Vec<_> = rows.iter().rev().map(|r| json!(r.observation_id)).collect();
    assert_eq!(ids, expected);
    let plain = |mut rows: Vec<ObservedRule>| {
        rows.iter_mut().for_each(|row| row.sequence = 0);
        rows
    };
    let stored = repo.list_observed_rules(&params).await.unwrap();
    let mocked = mock.list_observed_rules(&params).await.unwrap();
    assert_eq!(plain(stored.rows), plain(mocked.rows));

    // Another POP on the same database sees none of it.
    let mut settings = state.settings.clone();
    settings.pop = "elsewhere".into();
    let other = AppState::new(
        settings,
        state.inventory.read().await.clone(),
        state.playbooks.read().await.value.clone(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    );
    let page = listed(&other.unwrap(), "").await;
    assert_eq!(
        (&page["count"], &page["oldest_kept"]),
        (&json!(0), &Value::Null)
    );
}

/// The stored times have microseconds, and the ban's own have more.
#[tokio::test]
async fn postgres_tells_a_later_write_with_the_same_times() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for renewal in [false, true] {
        let (_container, pool) = postgres().await;
        let (state, _) = on_postgres(&pool, &books(&[REAL])).await;
        let now = i128::from(jiff::Timestamp::now().as_microsecond()) * 1_000 + 789;
        let now = jiff::Timestamp::from_nanosecond(now).unwrap();
        let clock = Arc::new(crate::clock::ManualClock::new(now));
        let state = state.with_clock(clock.clone()).unwrap();
        assert_a_write_without_new_times_stands(&state, &clock, renewal).await;
    }
}

/// Live observations use no quota and never stop an enforced restart. Then the
/// table is gone: every real path still works, so none of them reads it.
#[tokio::test]
async fn no_real_path_reads_the_table() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let (_container, pool) = postgres().await;
    let (state, repo) = on_postgres(&pool, &books(&[LOOSE])).await;
    post_event(&state, "e1").await;
    drain(&state).await;
    assert_eq!(count(&pool).await, 1);
    let pop = state.settings.pop.clone();
    let check = async |live: usize| {
        for used in [
            repo.count_active_flowspec_by_pop(&pop).await,
            repo.count_active_flowspec_global().await,
            repo.count_active_global().await,
        ] {
            assert_eq!(used.unwrap(), live as u32);
        }
        let active = repo.active_mitigations_for_pop(&pop).await.unwrap();
        assert_eq!(active.len(), live);
        crate::domain::check_enforced_startup(&*repo, &pop)
            .await
            .unwrap();
        crate::scheduler::ReconciliationLoop::new(
            repo.clone(),
            state.announcer.clone(),
            30,
            false,
            state.fence.clone(),
        )
        .reconcile()
        .await
        .unwrap();
    };
    check(0).await;
    sqlx::query("DROP TABLE observed_rules")
        .execute(&pool)
        .await
        .unwrap();
    state.playbooks.write().await.value = Playbooks::from_yaml(&books(&[LOOSE, REAL])).unwrap();
    assert_eq!(post_event(&state, "e2").await["status"], "accepted");
    check(1).await;
    assert_eq!(post_event(&state, "e3").await["status"], "extended");
    let mut unban = batch(&["u1"])["events"][0].clone();
    unban["action"] = json!("unban");
    let (_, answer) = answer_of(&state, "/v1/events", unban).await;
    assert_eq!(answer["status"], "withdrawn", "{answer}");
    check(0).await;
}
