//! Pause of automatic mitigations (ADR 039) against PostgreSQL: every ban route,
//! the order of a pause and an admission, and what a pause leaves alone.
use super::*;
use crate::domain::{AutomationControl, AutomationGate};
use crate::observability::CreationActor;

const REASON: &str = "detector sends bad data";
/// The admission's lock on the control row, as `pg_stat_activity` shows it.
const ADMISSION_GATE: &str = "%FROM automation_controls%FOR SHARE%";
const PAUSE_LOCK: &str = "%FROM automation_controls%FOR UPDATE%";

async fn set(ban: &Ban, paused: bool) -> AutomationControl {
    Repository::new(ban.pool.clone())
        .set_automation(POP, paused, "fixture-admin", Some(REASON), None, None)
        .await
        .unwrap()
        .0
}

async fn get(app: &axum::Router, path: &str) -> (StatusCode, Value) {
    use tower::ServiceExt;
    let request = axum::http::Request::get(path)
        .body(axum::body::Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn outcome(ban: &Ban, external_id: &str) -> (Option<String>, usize) {
    let (_, outcome, _, ids) = event_row(&ban.pool, external_id)
        .await
        .unwrap_or_else(|| panic!("{external_id} is not stored"));
    (outcome, ids.len())
}

fn is_paused(external_id: &str, stored: (Option<String>, usize)) {
    assert_eq!(stored, (Some("paused".into()), 0), "{external_id}");
}

/// The control row, locked by another session that changes it at its COMMIT.
async fn hold_control(ban: &Ban, change: &'static str) -> (Held, i32) {
    // The row exists once anything locked it.
    sqlx::query("INSERT INTO automation_controls (pop) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(POP)
        .execute(&ban.pool)
        .await
        .unwrap();
    hold(&ban.pool, change).await
}

async fn wait_control_waiters(pool: &PgPool, count: i64) {
    let waiting = async {
        loop {
            let waiters: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock' AND query LIKE $1
                   AND pid <> pg_backend_pid() AND datname = current_database()",
            )
            .bind(PAUSE_LOCK)
            .fetch_one(pool)
            .await
            .unwrap();
            if waiters >= count {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap_or_else(|_| panic!("fewer than {count} admins waited for the control row"));
}

const PAUSE_SQL: &str = "UPDATE automation_controls SET paused = true, revision = revision + 1,
     paused_at = now(), paused_by = 'other', reason = 'race' WHERE pop = 'budget-pop'";
const FLICKER_SQL: &str =
    "UPDATE automation_controls SET revision = revision + 2 WHERE pop = 'budget-pop'";

fn police_playbooks() -> Playbooks {
    Playbooks::from_yaml(
        "playbooks:\n\
         \x20 - name: police_host\n\
         \x20   match: { vector: udp_flood }\n\
         \x20   steps:\n\
         \x20     - { action: police, rate_bps: 5000000, ttl_seconds: 300 }\n\
         \x20 - name: police_prefix\n\
         \x20   match: { vector: udp_flood, scope: prefix }\n\
         \x20   steps:\n\
         \x20     - { action: police, rate_bps: 5000000, ttl_seconds: 300 }\n",
    )
    .unwrap()
}

fn adapter(name: &str, auth: Value) -> crate::correlation::WebhookAdapter {
    serde_json::from_value(json!({
        "name": name,
        "auth": auth,
        "fields": { "victim_ip": "$.ip", "vector": "$.vector", "source_id": "$.id" }
    }))
    .unwrap()
}

/// One ban on each automatic route. `target` is the last host octet; the
/// hostgroup ban uses its own /28 so that no two routes share a rule.
async fn route_ban(app: &axum::Router, route: &str, id: &str, target: u8) -> (StatusCode, Value) {
    use tower::ServiceExt;
    let host = format!("203.0.113.{target}");
    let event = || {
        let mut event = udp_event(id, &host);
        event["source"] = json!(route);
        event
    };
    let webhook = json!({ "id": id, "ip": host, "vector": "udp_flood" });
    match route {
        "events" => post(app, "/v1/events", event()).await,
        "batch" => {
            let (status, answer) =
                post(app, "/v1/events/batch", json!({ "events": [event()] })).await;
            (status, answer["results"][0].clone())
        }
        "alertmanager" => {
            let mut body = alertmanager_firing(id, &host);
            body["alerts"][0]["labels"]["vector"] = json!("udp_flood");
            body["alerts"][0]["startsAt"] = json!("2026-12-20T00:00:00Z");
            let (status, answer) = post(app, "/v1/signals/alertmanager", body).await;
            (status, answer["results"][0].clone())
        }
        "fastnetmon" => {
            let body = json!({
                "action": "ban", "ip": host, "alert_scope": "host",
                "attack_details": {
                    "attack_uuid": id, "incoming_udp_pps": 50000, "incoming_udp_traffic_bits": 9000000
                }
            });
            post(app, "/v1/signals/fastnetmon", body).await
        }
        "hostgroup" => {
            let mut body: Value = serde_json::from_str(include_str!(
                "../../tests/fixtures/fastnetmon/total-hostgroup-ban.json"
            ))
            .unwrap();
            body["hostgroup_networks"] = json!([format!("203.0.113.{}/28", target & 0xf0)]);
            body["attack_details"]["attack_uuid"] = json!(id);
            post(app, "/v1/signals/fastnetmon", body).await
        }
        "bearer" => {
            let (status, answer) = post(app, "/v1/signals/webhook/bearer", webhook).await;
            (status, answer["results"][0].clone())
        }
        "signed" => {
            use hmac::{KeyInit, Mac};
            let body = webhook.to_string();
            // The adapter reads its secret from PATH, which every process has.
            let secret = std::env::var("PATH").unwrap();
            let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
            mac.update(body.as_bytes());
            let request = axum::http::Request::post("/v1/signals/webhook/signed")
                .header("content-type", "application/json")
                .header(
                    "x-signature-sha256",
                    hex::encode(mac.finalize().into_bytes()),
                )
                .body(axum::body::Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let answer: Value = serde_json::from_slice(&bytes).unwrap();
            (status, answer["results"][0].clone())
        }
        other => panic!("{other}"),
    }
}

const ROUTES: [&str; 7] = [
    "events",
    "batch",
    "alertmanager",
    "fastnetmon",
    "hostgroup",
    "bearer",
    "signed",
];

async fn route_fixture() -> Ban {
    let mut settings = ban_settings();
    settings
        .guardrails
        .detector_prefix_sources
        .push("fastnetmon-hostgroup".into());
    settings.correlation.webhook_adapters = vec![
        adapter("bearer", json!({ "type": "bearer" })),
        adapter("signed", json!({ "type": "hmac", "secret_env": "PATH" })),
    ];
    let mut ban = fixture(settings.clone()).await;
    ban.state = ban_state(
        &ban.single,
        ban.speaker.clone(),
        settings,
        police_playbooks(),
    );
    ban.app = crate::api::create_test_router(ban.state.clone());
    ban
}

/// Bars 1 and 3. The same ban creates a rule before the pause, creates and
/// extends nothing during it, and its ID stays used up after resume.
#[tokio::test]
async fn every_automatic_route_records_paused_and_a_resend_after_resume_is_a_duplicate() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = route_fixture().await;
    for (index, route) in ROUTES.into_iter().enumerate() {
        let target = 16 * (index as u8 + 1);
        // The stored ID can carry a route's prefix or suffix.
        let stored = |id: String| {
            let pool = ban.pool.clone();
            async move {
                sqlx::query_as::<_, (Option<String>, Vec<Uuid>, Option<String>)>(
                    "SELECT outcome, outcome_mitigation_ids, outcome_reason FROM events
                     WHERE external_event_id LIKE '%' || $1 || '%' AND customer_id = 'owner'",
                )
                .bind(id)
                .fetch_all(&pool)
                .await
                .unwrap()
            }
        };
        let open = format!("{route}-open");
        let (status, answer) = route_ban(&ban.app, route, &open, target).await;
        assert!(status.is_success(), "{route}: {answer}");
        let rows = stored(open).await;
        assert_eq!(rows.len(), 1, "{route}");
        assert_eq!(rows[0].0.as_deref(), Some("mitigated"), "{route}: {answer}");
        let before = row_counts(&ban.pool).await;
        let adds = ban.speaker.all_adds();
        let expiry = expiries(&ban).await;

        set(&ban, true).await;
        // One would extend the rule above, the other would create a new one.
        for (suffix, target) in [("extend", target), ("create", target + 128)] {
            let id = format!("{route}-{suffix}");
            let (status, answer) = route_ban(&ban.app, route, &id, target).await;
            assert!(status.is_success(), "{route}: {status} {answer}");
            assert_eq!(answer["status"], "paused", "{route}: {answer}");
            let rows = stored(id.clone()).await;
            assert_eq!(rows.len(), 1, "{route}");
            assert_eq!(
                (rows[0].0.as_deref(), rows[0].1.len()),
                (Some("paused"), 0),
                "{route}"
            );
            assert!(
                rows[0].2.as_deref().unwrap().contains("were paused"),
                "{route}"
            );
        }
        let during = row_counts(&ban.pool).await;
        assert_eq!((during.0, during.1), (before.0 + 2, before.1), "{route}");
        assert_eq!(expiries(&ban).await, expiry, "{route}");

        set(&ban, false).await;
        for (suffix, target) in [("extend", target), ("create", target + 128)] {
            let id = format!("{route}-{suffix}");
            let (_, answer) = route_ban(&ban.app, route, &id, target).await;
            assert_ne!(answer["status"], "accepted", "{route}: {answer}");
            assert_eq!(stored(id).await.len(), 1, "{route}");
        }
        assert_eq!(row_counts(&ban.pool).await.1, before.1, "{route}");
        assert_eq!(expiries(&ban).await, expiry, "{route}");
        assert_eq!(ban.speaker.all_adds(), adds, "{route}");
        // A new ID acts again.
        let fresh = format!("{route}-fresh");
        route_ban(&ban.app, route, &fresh, target + 128).await;
        assert_eq!(
            stored(fresh).await[0].0.as_deref(),
            Some("mitigated"),
            "{route}"
        );
        assert_eq!(ban.speaker.all_adds(), adds + 1, "{route}");
    }
}

/// A ban that a safelist refuses or that no playbook matches names its customer
/// on every route: in its row, and in the audit entry of a refusal, which is all
/// that is left of a refused network.
#[tokio::test]
async fn every_automatic_route_keeps_the_customer_of_a_ban_without_a_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = route_fixture().await;
    let repo = Repository::new(ban.pool.clone());
    let safe = "203.0.113.0/24";
    repo.insert_safelist(safe, "test", None).await.unwrap();
    let customers = "SELECT outcome, customer_id FROM events
        WHERE external_event_id LIKE '%' || $1 || '%'
        UNION ALL SELECT 'refused', details_json::jsonb->>'customer_id' FROM audit_log
        WHERE action = 'reject' AND details_json LIKE '%' || $1 || '%'
        ORDER BY 1";
    for (case, expected) in [
        ("safe", &["refused", "safelisted"][..]),
        ("unmatched", &["no_playbook"][..]),
    ] {
        for (index, route) in ROUTES.into_iter().enumerate() {
            let id = format!("{route}-{case}");
            let (_, answer) = route_ban(&ban.app, route, &id, 16 * (index as u8 + 1)).await;
            let rows: Vec<(Option<String>, Option<String>)> = sqlx::query_as(customers)
                .bind(&id)
                .fetch_all(&ban.pool)
                .await
                .unwrap();
            // A refused network is never stored.
            let expected = match (route, case) {
                ("hostgroup", "safe") => &expected[..1],
                _ => expected,
            };
            let expected: Vec<_> = (expected.iter())
                .map(|outcome| (Some((*outcome).into()), Some("owner".into())))
                .collect();
            assert_eq!(rows, expected, "{id}: {answer}");
        }
        sqlx::raw_sql("DELETE FROM safelist")
            .execute(&ban.pool)
            .await
            .unwrap();
        ban.state.playbooks.write().await.value.playbooks.clear();
    }
}

async fn expiries(ban: &Ban) -> Vec<(Uuid, jiff_sqlx::Timestamp)> {
    sqlx::query_as("SELECT mitigation_id, expires_at FROM mitigations ORDER BY mitigation_id")
        .fetch_all(&ban.pool)
        .await
        .unwrap()
}

/// Bar 4, pause first: the ban read "active", then a pause commits while the
/// admission or the extension waits for the control row.
#[tokio::test]
async fn pause_that_commits_first_refuses_a_waiting_create_and_extend() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    let (status, answer) = post(&ban.app, "/v1/events", udp_event("seed", "203.0.113.60")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let expiry = expiries(&ban).await;
    for (case, host) in [("extend", "203.0.113.60"), ("create", "203.0.113.61")] {
        let (held, pid) = hold_control(&ban, PAUSE_SQL).await;
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", udp_event(case, host)));
        until_blocked(&ban, &mut call, pid, ADMISSION_GATE).await;
        held.commit().await.unwrap();
        let (status, answer) = finish(&mut call).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{case}: {answer}");
        assert_eq!(answer["status"], "paused", "{case}: {answer}");
        is_paused(case, outcome(&ban, case).await);
        assert_eq!(expiries(&ban).await, expiry, "{case}");
        assert_eq!(ban.speaker.all_adds(), 1, "{case}");
        settled(&ban).await;
        set(&ban, false).await;
        let (status, answer) = post(&ban.app, "/v1/events", udp_event(case, host)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{case}: {answer}");
    }
}

/// Bar 4, admission first: a pause waits for the admission that holds the
/// control row, and a withdrawal and a manual rule never wait for the pause.
#[tokio::test]
async fn pause_waits_for_an_admission_and_deadlocks_with_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    let (_, seed) = post(&ban.app, "/v1/events", udp_event("seed", "203.0.113.62")).await;
    let seed: Uuid = serde_json::from_value(seed["mitigation_id"].clone()).unwrap();
    for (case, host, lock, waits) in [
        (
            "create",
            "203.0.113.63",
            ADMISSION_LOCK,
            "%pg_advisory_xact_lock(1886545528%",
        ),
        (
            "extend",
            "203.0.113.62",
            "SELECT * FROM mitigations FOR UPDATE",
            "%FROM mitigations WHERE mitigation_id%FOR UPDATE%",
        ),
    ] {
        let (held, pid) = hold(&ban.pool, lock).await;
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", udp_event(case, host)));
        until_blocked(&ban, &mut call, pid, waits).await;
        let other = Repository::new(ban.pool.clone());
        let mut pause = std::pin::pin!(other.set_automation(
            POP,
            true,
            "fixture-admin",
            Some(REASON),
            None,
            None
        ));
        tokio::select! {
            result = &mut pause => panic!("{case}: the pause passed an admission: {result:?}"),
            _ = lock_waiter(&ban.pool, PAUSE_LOCK) => {}
        }
        held.rollback().await.unwrap();
        // Both ways finish: the admission first, then the pause.
        let ((status, answer), paused) = tokio::join!(finish(&mut call), finish(&mut pause));
        assert_eq!(status, StatusCode::ACCEPTED, "{case}: {answer}");
        assert!(paused.unwrap().1, "{case}");
        assert_eq!(
            answer["mitigation_ids"].as_array().unwrap().len(),
            1,
            "{case}: {answer}"
        );
        assert_eq!(outcome(&ban, case).await.1, 1, "{case}");
        settled(&ban).await;
        set(&ban, false).await;
    }

    // A pause in its transaction delays neither a withdrawal nor a manual rule.
    let (held, _) = hold_control(&ban, PAUSE_SQL).await;
    let path = format!("/v1/mitigations/{seed}/withdraw");
    let (status, answer) = post(&ban.app, &path, json!({ "reason": "done" })).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = post(&ban.app, "/v1/mitigations", manual("203.0.113.64")).await;
    assert!(status.is_success(), "{answer}");
    held.rollback().await.unwrap();
}

fn manual(host: &str) -> Value {
    json!({
        "victim_ip": host, "protocol": "udp", "dst_ports": [53], "action": "discard",
        "ttl_seconds": 300, "reason": "by hand"
    })
}

/// A pause and a resume between the ban's read and its write change only the
/// revision. The ban is refused with a retryable answer and its resend acts.
#[tokio::test]
async fn pause_and_resume_during_a_ban_reject_its_old_revision() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    post(&ban.app, "/v1/events", udp_event("seed", "203.0.113.65")).await;
    let expiry = expiries(&ban).await;
    for (case, host) in [("extend", "203.0.113.65"), ("create", "203.0.113.66")] {
        let (held, pid) = hold_control(&ban, FLICKER_SQL).await;
        let mut call = std::pin::pin!(post(&ban.app, "/v1/events", udp_event(case, host)));
        until_blocked(&ban, &mut call, pid, ADMISSION_GATE).await;
        held.commit().await.unwrap();
        let (status, answer) = finish(&mut call).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{case}: {answer}");
        assert!(answer["error"].as_str().unwrap().contains("retry"));
        assert_eq!(outcome(&ban, case).await, (Some("failed".into()), 0));
        assert_eq!(expiries(&ban).await, expiry, "{case}");
    }
    let (status, answer) = post(&ban.app, "/v1/events", udp_event("create", "203.0.113.66")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(outcome(&ban, "create").await.1, 1);
}

/// Bar 5. The first rule commits, then a pause, then the second rule's gate.
#[tokio::test]
async fn pause_between_two_rules_keeps_the_admitted_rule_and_says_why_the_rest_is_missing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_rule() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 9); RETURN NEW; END $$;
         CREATE TRIGGER hold_rule BEFORE INSERT ON mitigations
           FOR EACH ROW EXECUTE FUNCTION hold_rule();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (held, pid) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 9)").await;
    let body = amplification_event("split", "203.0.113.70", &[123, 389, 1900]);
    let (logs, _capture) = capture_timeouts();
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    until_blocked(&ban, &mut call, pid, "%INSERT INTO mitigations%").await;
    // Queued behind the first rule's transaction and granted at its COMMIT, so
    // the ban cannot read quotas for its second rule before the pause commits.
    let mut table = ban.pool.begin().await.unwrap();
    {
        let mut lock = std::pin::pin!(
            sqlx::raw_sql("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE").execute(&mut *table)
        );
        tokio::select! {
            _ = &mut lock => panic!("the first rule did not hold the table"),
            _ = &mut call => panic!("the first rule did not wait"),
            _ = lock_waiter(&ban.pool, "LOCK TABLE mitigations%") => {}
        }
        held.rollback().await.unwrap();
        tokio::select! {
            locked = &mut lock => { locked.unwrap(); }
            result = &mut call => panic!("the ban passed the table lock: {result:?}"),
        }
    }
    set(&ban, true).await;
    table.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "accepted", "{answer}");
    let outcomes: Vec<&str> = answer["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["created", "rejected", "rejected"], "{answer}");
    let notice = "2 rule(s) not created or extended because automatic mitigations were paused during this event; a resend of the same event does not create them; create them by hand, or send a new event ID after resume";
    assert_eq!(answer["warning"], notice);
    let ids: Vec<Uuid> = serde_json::from_value(answer["mitigation_ids"].clone()).unwrap();
    let (_, stored, reason, stored_ids) = event_row(&ban.pool, "split").await.unwrap();
    assert_eq!(stored.as_deref(), Some("mitigated"));
    assert_eq!((stored_ids.len(), &stored_ids), (1, &ids));
    assert_eq!(reason.as_deref(), Some(notice));
    // A pause is neither a server failure nor a warning in the log.
    assert!(
        !logs.text().contains("after a server error"),
        "{}",
        logs.text()
    );
    set(&ban, false).await;
    let (status, _) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(row_counts(&ban.pool).await.1, 1);
}

/// Bar 2. The reply of a paused event's COMMIT is lost, or its caller is gone.
/// The row is already final, and nothing turns it into a ban.
#[tokio::test]
async fn paused_event_survives_a_lost_commit_reply_and_a_dropped_caller() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for dropped in [false, true] {
        let ban = fixture(ban_settings()).await;
        set(&ban, true).await;
        require_missing_standby(&ban).await;
        let body = udp_event("lost", "203.0.113.71");
        {
            let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
            let pid = tokio::select! {
                result = &mut call => panic!("the COMMIT never waited: {result:?}"),
                pid = wait_sync_rep(&ban.pool, BAN_APP) => pid,
            };
            if !dropped {
                lose_commit_reply(&ban, pid).await;
                let (status, answer) = finish(&mut call).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
            }
        }
        if dropped {
            let pid = wait_sync_rep(&ban.pool, BAN_APP).await;
            lose_commit_reply(&ban, pid).await;
        }
        is_paused("lost", outcome(&ban, "lost").await);
        set(&ban, false).await;
        let (status, answer) = post(&ban.app, "/v1/events", body).await;
        assert_eq!(status, StatusCode::CONFLICT, "dropped {dropped}: {answer}");
        is_paused("lost", outcome(&ban, "lost").await);
        assert_eq!(row_counts(&ban.pool).await.1, 0);
    }
}

/// Bar 2. The event row and its outcome are one transaction: when the outcome
/// cannot be written, no bare row stays behind, and the resend is still paused.
#[tokio::test]
async fn paused_event_is_stored_with_its_outcome_or_not_at_all() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    set(&ban, true).await;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_paused() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION 'seeded outcome failure'; END $$;
         CREATE TRIGGER refuse_paused BEFORE UPDATE OF outcome ON events
           FOR EACH ROW EXECUTE FUNCTION refuse_paused();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let body = udp_event("atomic", "203.0.113.72");
    let (status, answer) = post(&ban.app, "/v1/events", body.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(event_row(&ban.pool, "atomic").await.is_none());
    sqlx::raw_sql("DROP TRIGGER refuse_paused ON events")
        .execute(&ban.pool)
        .await
        .unwrap();
    let (status, answer) = post(&ban.app, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    is_paused("atomic", outcome(&ban, "atomic").await);
}

/// A ban that failed before the pause is finished as paused by its resend, with
/// its first payload, and the review lists it although it is older.
#[tokio::test]
async fn failed_event_resent_during_a_pause_is_finished_and_reviewed() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    sqlx::raw_sql("ALTER TABLE mitigations ADD CONSTRAINT seeded CHECK (false) NOT VALID")
        .execute(&ban.pool)
        .await
        .unwrap();
    let body = udp_event("older", "203.0.113.73");
    let (status, _) = post(&ban.app, "/v1/events", body.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(outcome(&ban, "older").await, (Some("failed".into()), 0));
    let coverage = "SELECT port_coverage FROM events WHERE external_event_id = 'older'";
    let failed: Value = sqlx::query_scalar(coverage)
        .fetch_one(&ban.pool)
        .await
        .unwrap();
    assert_eq!(failed["unknown"], json!([53]));
    let first: (String, jiff_sqlx::Timestamp) = sqlx::query_as(
        "SELECT victim_ip, ingested_at FROM events WHERE external_event_id = 'older'",
    )
    .fetch_one(&ban.pool)
    .await
    .unwrap();

    let control = set(&ban, true).await;
    assert!(first.1.to_jiff() < control.paused_at.unwrap());
    let changed = udp_event("older", "203.0.113.74");
    let (status, answer) = post(&ban.app, "/v1/events", changed).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "paused");
    is_paused("older", outcome(&ban, "older").await);
    let paused: Option<Value> = sqlx::query_scalar(coverage)
        .fetch_one(&ban.pool)
        .await
        .unwrap();
    assert_eq!(paused, None, "paused retry retained stale admission gaps");
    let kept: (String, jiff_sqlx::Timestamp) = sqlx::query_as(
        "SELECT victim_ip, ingested_at FROM events WHERE external_event_id = 'older'",
    )
    .fetch_one(&ban.pool)
    .await
    .unwrap();
    assert_eq!(kept, first);

    let (status, review) = get(&ban.app, "/v1/automation/review").await;
    assert_eq!(status, StatusCode::OK, "{review}");
    assert_eq!(review["state"], "paused");
    assert_eq!(review["paused_events_total"], 1);
    assert_eq!(review["paused_events"][0]["external_event_id"], "older");
    let notice = review["notice"].as_str().unwrap();
    assert!(
        notice.contains("does not come back by itself") && notice.contains("startsAt"),
        "{notice}"
    );
}

/// Bar 2 and 8. A controller that loses its fence while it waits for the
/// control row stores neither a paused event nor a pause.
#[tokio::test]
async fn lost_fence_stores_no_paused_event_no_admission_and_no_pause() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;

    // Unpaused: the admission waits, the fence goes, nothing is admitted.
    let (held, pid) = hold_control(&ban, "SELECT 1 FROM automation_controls FOR UPDATE").await;
    let body = udp_event("fenced-admit", "203.0.113.75");
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body));
    until_blocked(&ban, &mut call, pid, ADMISSION_GATE).await;
    lose_and_regain_fence(&ban);
    held.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(row_counts(&ban.pool).await.1, 0);

    // The pause itself.
    let (held, pid) = hold_control(&ban, "SELECT 1 FROM automation_controls FOR UPDATE").await;
    let audits = row_counts(&ban.pool).await.2;
    let mut call = std::pin::pin!(post(
        &ban.app,
        "/v1/automation/pause",
        json!({ "reason": REASON })
    ));
    until_blocked(&ban, &mut call, pid, PAUSE_LOCK).await;
    lose_and_regain_fence(&ban);
    held.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    let (_, state) = get(&ban.app, "/v1/automation").await;
    assert_eq!(state["state"], "active", "{state}");
    assert_eq!(row_counts(&ban.pool).await.2, audits);

    // Paused: the event waits, the fence goes, no row is stored.
    set(&ban, true).await;
    let (held, pid) = hold_control(&ban, "SELECT 1 FROM automation_controls FOR UPDATE").await;
    let body = udp_event("fenced-paused", "203.0.113.76");
    let mut call = std::pin::pin!(post(&ban.app, "/v1/events", body.clone()));
    until_blocked(&ban, &mut call, pid, ADMISSION_GATE).await;
    lose_and_regain_fence(&ban);
    held.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(event_row(&ban.pool, "fenced-paused").await.is_none());

    // Bar 9. Another controller on the same database honors the pause at its
    // first event.
    let next = ban_state(
        &ban.single,
        ban.speaker.clone(),
        ban_settings(),
        default_playbooks(),
    );
    let next = crate::api::create_test_router(next);
    let (status, answer) = post(&next, "/v1/events", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "paused", "{answer}");
    assert_eq!(ban.speaker.all_adds(), 0);
}

/// Bar 7. Without a readable control row nothing is admitted, stored or called
/// "active".
#[tokio::test]
async fn unreadable_control_row_fails_closed_everywhere() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = route_fixture().await;
    let scrape = || {
        crate::observability::metrics::gather_controller_metrics(
            &ban.state,
            Some(ban.state.fence.epoch().unwrap()),
        )
    };
    let turn = ban.state.fence.begin_turn().unwrap();
    let series = format!("prefixd_automation_paused{{pop=\"{POP}\"}} ");
    assert!(!scrape().contains("prefixd_automation_paused"));
    crate::scheduler::operations::sample_automation(&ban.state, &turn).await;
    assert!(scrape().contains(&format!("{series}0")), "{}", scrape());

    sqlx::raw_sql("ALTER TABLE automation_controls RENAME TO hidden")
        .execute(&ban.pool)
        .await
        .unwrap();
    for route in ROUTES {
        let (status, answer) = route_ban(&ban.app, route, &format!("{route}-x"), 80).await;
        assert!(
            status == StatusCode::SERVICE_UNAVAILABLE
                || answer.to_string().contains("database could not complete"),
            "{route}: {status} {answer}"
        );
    }
    let (status, _) = post(&ban.app, "/v1/events", {
        let mut event = udp_event("unused", "203.0.113.80");
        event.as_object_mut().unwrap().remove("event_id");
        event
    })
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(row_counts(&ban.pool).await, (0, 0, 0));
    assert_eq!(ban.speaker.all_adds(), 0);

    let (status, state) = get(&ban.app, "/v1/automation").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        state,
        json!({
            "state": "unknown",
            "code": "automation_state_unavailable"
        })
    );
    let (status, _) = get(&ban.app, "/v1/automation/review").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, health) = get(&ban.app, "/v1/health/detail").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["automation"], json!({ "state": "unknown" }));
    let (status, answer) = post(
        &ban.app,
        "/v1/automation/pause",
        json!({ "reason": REASON }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(answer["error"].as_str().unwrap().contains("not confirmed"));
    crate::scheduler::operations::sample_automation(&ban.state, &turn).await;
    assert!(!scrape().contains("prefixd_automation_paused"));

    sqlx::raw_sql("ALTER TABLE hidden RENAME TO automation_controls")
        .execute(&ban.pool)
        .await
        .unwrap();
    let (status, answer) = post(
        &ban.app,
        "/v1/automation/pause",
        json!({ "reason": REASON }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["local_drain"], "finished", "{answer}");
    assert!(scrape().contains(&format!("{series}1")), "{}", scrape());
    let (_, health) = get(&ban.app, "/v1/health/detail").await;
    assert_eq!(health["automation"]["state"], "paused");
    assert_eq!(health["automation"]["reason"], REASON);

    // A failed sample, then the late reply of an older resume: the gauge stays
    // unknown instead of reporting the older "active".
    let paused = Repository::new(ban.pool.clone())
        .automation_control(POP)
        .await
        .unwrap();
    let older = AutomationControl {
        revision: paused.revision - 1,
        ..AutomationControl::never_paused(POP)
    };
    crate::scheduler::operations::automation(&ban.state, &turn, None);
    crate::scheduler::operations::automation(&ban.state, &turn, Some((&older).into()));
    assert!(
        !scrape().contains("prefixd_automation_paused"),
        "{}",
        scrape()
    );
    crate::scheduler::operations::automation(&ban.state, &turn, Some((&paused).into()));
    assert!(scrape().contains(&format!("{series}1")), "{}", scrape());
}

/// Bar 8. The row and its audit entry commit together; a repeat writes nothing;
/// the answer separates the committed pause from the local drain.
#[tokio::test]
async fn pause_api_commits_row_and_audit_then_waits_for_the_local_ban() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    let pause = || {
        post(
            &ban.app,
            "/v1/automation/pause",
            json!({ "reason": REASON }),
        )
    };

    // The audit entry fails, so the pause does too.
    sqlx::raw_sql("ALTER TABLE audit_log ADD CONSTRAINT seeded CHECK (action <> 'pause_automation') NOT VALID")
        .execute(&ban.pool).await.unwrap();
    let (status, answer) = pause().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(get(&ban.app, "/v1/automation").await.1["state"], "active");
    sqlx::raw_sql("ALTER TABLE audit_log DROP CONSTRAINT seeded")
        .execute(&ban.pool)
        .await
        .unwrap();

    // A ban that holds the lifecycle lock delays the drain, not the pause.
    let guard = ban.state.mitigation_lock.clone().lock_owned().await;
    let mut call = std::pin::pin!(pause());
    let paused = async {
        while !Repository::new(ban.pool.clone())
            .automation_control(POP)
            .await
            .unwrap()
            .paused
        {
            tokio::task::yield_now().await;
        }
        wait_app_idle(&ban.pool, BAN_APP).await;
    };
    tokio::select! {
        result = &mut call => panic!("the pause did not wait for the drain: {result:?}"),
        committed = tokio::time::timeout(Duration::from_secs(5), paused) => committed.unwrap(),
    }
    let (status, answer) = match advance(&mut call, Duration::from_millis(10_001)).await {
        Poll::Ready(output) => output,
        Poll::Pending => finish(&mut call).await,
    };
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["changed"], true, "{answer}");
    assert_eq!(answer["durable"], true, "{answer}");
    assert_eq!(answer["local_drain"], "unknown", "{answer}");

    drop(guard);

    let (_, again) = post(
        &ban.app,
        "/v1/automation/pause",
        json!({ "reason": "another reason" }),
    )
    .await;
    assert_eq!(again["changed"], false, "{again}");
    assert_eq!(again["durable"], true, "{again}");
    assert_eq!(again["local_drain"], "finished", "{again}");
    for field in ["revision", "paused_at", "paused_by", "reason"] {
        assert_eq!(again[field], answer[field], "{field}");
    }
    let (_, resumed) = post(&ban.app, "/v1/automation/resume", json!({})).await;
    assert_eq!(resumed["state"], "active", "{resumed}");
    assert_eq!(resumed["changed"], true, "{resumed}");
    assert!(resumed.get("local_drain").is_none(), "{resumed}");
    let (_, again) = post(&ban.app, "/v1/automation/resume", json!({})).await;
    assert_eq!(again["changed"], false, "{again}");
    assert_eq!(again["revision"], 2, "{again}");
    let audit: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT action, actor_type, actor_id, target_id FROM audit_log ORDER BY timestamp",
    )
    .fetch_all(&ban.pool)
    .await
    .unwrap();
    let entry = |action: &str| {
        (
            action.into(),
            "operator".into(),
            "anonymous".into(),
            POP.into(),
        )
    };
    assert_eq!(
        audit,
        [entry("pause_automation"), entry("resume_automation")]
    );

    // A resume that commits while the drain waits makes the drain unknown,
    // although the lifecycle lock is then free.
    let guard = ban.state.mitigation_lock.clone().lock_owned().await;
    let mut call = std::pin::pin!(pause());
    tokio::select! {
        result = &mut call => panic!("the pause did not wait for the drain: {result:?}"),
        committed = tokio::time::timeout(Duration::from_secs(5), async {
            while !Repository::new(ban.pool.clone()).automation_control(POP).await.unwrap().paused {
                tokio::task::yield_now().await;
            }
            wait_app_idle(&ban.pool, BAN_APP).await;
        }) => committed.unwrap(),
    }
    set(&ban, false).await;
    drop(guard);
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["local_drain"], "unknown", "{answer}");
}

/// An outdated expected revision writes nothing anywhere, and a stale change
/// ordered after another admin sees that admin's row and audit entry untouched.
#[tokio::test]
async fn expected_revision_refuses_a_stale_change_without_writing_or_auditing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    let repo = || Repository::new(ban.pool.clone());
    let pause_audits = || async {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE action IN ('pause_automation', 'resume_automation')",
        )
        .fetch_one(&ban.pool)
        .await
        .unwrap();
        count
    };
    let conflict = |error: PrefixdError| {
        assert_eq!(
            error.code(),
            crate::error::ApiErrorCode::ConflictAutomationRevision,
            "{error}"
        );
        assert_eq!(error.status_code(), StatusCode::CONFLICT, "{error}");
    };

    let stale = repo()
        .set_automation(POP, true, "alice", Some("stale"), Some(99), None)
        .await
        .unwrap_err();
    conflict(stale);
    assert_eq!(
        repo().automation_control(POP).await.unwrap(),
        AutomationControl::never_paused(POP)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM automation_controls")
            .fetch_one(&ban.pool)
            .await
            .unwrap(),
        0,
        "a refused change created a control row"
    );
    assert_eq!(pause_audits().await, 0);

    // Alice waits first for the row lock, then Bob queues behind her. PostgreSQL
    // grants them in that order, so Bob reads Alice's committed revision.
    let (held, _) = hold_control(&ban, "SELECT 1 FROM automation_controls FOR UPDATE").await;
    let alice = {
        let repo = repo();
        tokio::spawn(async move {
            repo.set_automation(POP, true, "alice", Some("first pause"), Some(0), None)
                .await
        })
    };
    wait_control_waiters(&ban.pool, 1).await;
    let bob = {
        let repo = repo();
        tokio::spawn(async move {
            repo.set_automation(POP, true, "bob", Some("second pause"), Some(0), None)
                .await
        })
    };
    wait_control_waiters(&ban.pool, 2).await;
    held.commit().await.unwrap();
    let (alice, changed) = alice.await.unwrap().unwrap();
    assert!(changed);
    assert_eq!(alice.revision, 1);
    conflict(bob.await.unwrap().unwrap_err());
    let stored = repo().automation_control(POP).await.unwrap();
    assert_eq!(stored.revision, 1);
    assert_eq!(stored.paused_by.as_deref(), Some("alice"));
    assert_eq!(stored.reason.as_deref(), Some("first pause"));
    assert_eq!(pause_audits().await, 1);

    // A stale resume waits on the row, sees revision 1, and writes nothing.
    conflict(
        repo()
            .set_automation(POP, false, "bob", Some("late resume"), Some(0), None)
            .await
            .unwrap_err(),
    );
    assert!(repo().automation_control(POP).await.unwrap().paused);
    assert_eq!(pause_audits().await, 1);

    // Two admins resume from the same reviewed revision; only Carol writes.
    let (held, _) = hold_control(&ban, "SELECT 1 FROM automation_controls FOR UPDATE").await;
    let carol = {
        let repo = repo();
        tokio::spawn(async move {
            repo.set_automation(POP, false, "carol", Some("first resume"), Some(1), None)
                .await
        })
    };
    wait_control_waiters(&ban.pool, 1).await;
    let dave = {
        let repo = repo();
        tokio::spawn(async move {
            repo.set_automation(POP, false, "dave", Some("second resume"), Some(1), None)
                .await
        })
    };
    wait_control_waiters(&ban.pool, 2).await;
    held.commit().await.unwrap();
    let (resumed, changed) = carol.await.unwrap().unwrap();
    assert!(changed);
    assert_eq!((resumed.paused, resumed.revision), (false, 2));
    conflict(dave.await.unwrap().unwrap_err());
    let stored = repo().automation_control(POP).await.unwrap();
    assert_eq!((stored.paused, stored.revision), (false, 2));
    assert_eq!(pause_audits().await, 2);
    let actors: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, actor_id FROM audit_log WHERE action IN ('pause_automation', 'resume_automation') ORDER BY action",
    )
    .fetch_all(&ban.pool)
    .await
    .unwrap();
    assert_eq!(
        actors,
        [
            ("pause_automation".into(), "alice".into()),
            ("resume_automation".into(), "carol".into())
        ]
    );

    // A revision can also be stale while the POP is already active.
    conflict(
        repo()
            .set_automation(POP, true, "bob", Some("stale pause"), Some(1), None)
            .await
            .unwrap_err(),
    );
    assert!(!repo().automation_control(POP).await.unwrap().paused);
    assert_eq!(pause_audits().await, 2);

    // Omitted expected_revision keeps the previous behavior, including repeats.
    let (paused, changed) = repo()
        .set_automation(POP, true, "eve", Some("no revision"), None, None)
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(paused.revision, 3);
    let (again, changed) = repo()
        .set_automation(POP, true, "mallory", Some("another reason"), None, None)
        .await
        .unwrap();
    assert!(!changed);
    assert_eq!(again, paused);
    assert_eq!(pause_audits().await, 3);

    // The HTTP refusal carries the code and still writes nothing.
    let (status, answer) = post(
        &ban.app,
        "/v1/automation/pause",
        json!({"reason": "late pause", "expected_revision": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "conflict_automation_revision", "{answer}");
    assert_eq!(
        repo().automation_control(POP).await.unwrap(),
        paused,
        "the refused API change altered the row"
    );
    assert_eq!(pause_audits().await, 3);
}

/// The reply of the pause's COMMIT is lost: the answer claims nothing, the pause
/// holds, and the repeat confirms it.
#[tokio::test]
async fn pause_with_a_lost_commit_reply_is_unconfirmed_and_repeatable() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    require_missing_standby(&ban).await;
    let pause = || {
        post(
            &ban.app,
            "/v1/automation/pause",
            json!({ "reason": REASON }),
        )
    };
    let mut call = std::pin::pin!(pause());
    let pid = tokio::select! {
        result = &mut call => panic!("the COMMIT never waited: {result:?}"),
        pid = wait_sync_rep(&ban.pool, BAN_APP) => pid,
    };
    lose_commit_reply(&ban, pid).await;
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(answer.get("durable").is_none(), "{answer}");
    let (status, answer) = pause().await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        (&answer["changed"], &answer["state"]),
        (&json!(false), &json!("paused"))
    );
    assert_eq!(row_counts(&ban.pool).await.2, 1);
}

/// Bar 6. What a pause must not touch, with the detector blackhole it must.
#[tokio::test]
async fn manual_work_unbans_expiry_and_reconciliation_continue_during_a_pause() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let mut settings = ban_settings();
    settings.timers.unban_hold_seconds = 0;
    let ban = fixture(settings).await;
    let mut ids = Vec::new();
    for (id, host) in [("unban-me", 90), ("expire-me", 91), ("repair-me", 92)] {
        let (status, answer) = post(
            &ban.app,
            "/v1/events",
            udp_event(id, &format!("203.0.113.{host}")),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        ids.push(serde_json::from_value::<Uuid>(answer["mitigation_id"].clone()).unwrap());
    }
    set(&ban, true).await;

    // Detector blackholes are automatic.
    let mut blackhole = udp_event("blackhole", "203.0.113.93");
    blackhole["source"] = json!("bh-detector");
    blackhole["vector"] = json!("syn_flood");
    let (_, answer) = post(&ban.app, "/v1/events", blackhole.clone()).await;
    assert_eq!(answer["status"], "paused", "{answer}");
    is_paused("blackhole", outcome(&ban, "blackhole").await);

    let mut unban = udp_event("unban-me", "203.0.113.90");
    unban["action"] = json!("unban");
    let (status, answer) = post(&ban.app, "/v1/events", unban).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "withdrawn", "{answer}");

    let (status, created) = post(&ban.app, "/v1/mitigations", manual("203.0.113.94")).await;
    assert!(status.is_success(), "{created}");
    let id = created["mitigation_id"].as_str().unwrap();
    let (status, answer) = post(
        &ban.app,
        &format!("/v1/mitigations/{id}/extend"),
        json!({ "ttl_seconds": 600, "reason": "longer" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = post(
        &ban.app,
        &format!("/v1/mitigations/{id}/withdraw"),
        json!({ "reason": "done" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = post(
        &ban.app,
        "/v1/mitigations",
        json!({
            "victim_ip": "203.0.113.95", "action": "blackhole", "confirm_victim_ip": "203.0.113.95",
            "ttl_seconds": 300, "reason": "by hand"
        }),
    )
    .await;
    assert!(status.is_success(), "{answer}");
    let (status, answer) = post(
        &ban.app,
        "/v1/safelist",
        json!({ "prefix": "203.0.113.96/32", "reason": "ours" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");

    // One rule is overdue, another one was lost by the speaker.
    sqlx::query(
        "UPDATE mitigations SET expires_at = now() - interval '1 minute' WHERE mitigation_id = $1",
    )
    .bind(ids[1])
    .execute(&ban.pool)
    .await
    .unwrap();
    {
        use crate::bgp::{FlowSpecReader, FlowSpecWriter};
        let turn = ban.state.fence.begin_turn().unwrap();
        let speaker = &ban.speaker.inner;
        let rules = speaker.list_active().await.unwrap();
        let lost = rules
            .iter()
            .find(|rule| rule.nlri.dst_prefix == "203.0.113.92/32")
            .unwrap();
        speaker.withdraw(lost, &turn).await.unwrap();
    }
    let adds = ban.speaker.all_adds();
    let reconciler = crate::scheduler::ReconciliationLoop::new(
        Arc::new(Repository::new(ban.pool.clone())),
        ban.speaker.clone(),
        30,
        false,
        ban.state.fence.clone(),
    );
    reconciler.reconcile().await.unwrap();
    let status = |id: Uuid| {
        let pool = ban.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT status FROM mitigations WHERE mitigation_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(status(ids[1]).await, "expired");
    assert_eq!(status(ids[2]).await, "active");
    assert!(
        ban.speaker.all_adds() > adds,
        "the lost rule is announced again"
    );

    // The same detector blackhole acts without the pause.
    set(&ban, false).await;
    blackhole["event_id"] = json!("blackhole-open");
    let (_, answer) = post(&ban.app, "/v1/events", blackhole).await;
    assert_eq!(answer["status"], "accepted", "{answer}");
}

async fn corroborated(ban: &Ban) -> (bool, i32) {
    sqlx::query_as("SELECT corroboration_met, source_count FROM signal_groups")
        .fetch_one(&ban.pool)
        .await
        .unwrap()
}

fn corroborator() -> Value {
    json!({ "source": "telemetry-b", "vector": "udp_flood", "customer_id": "owner", "confidence": 0.95 })
}

/// Bar 10. A signal during a pause joins the open group and the cache, but the
/// group is not corroborated until a ban after resume.
#[tokio::test]
async fn corroborator_during_a_pause_counts_only_after_resume() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for paused in [true, false] {
        let ban = fixture(correlated_settings()).await;
        let (_, answer) = post(&ban.app, "/v1/events", udp_event("first", "203.0.113.97")).await;
        assert_eq!(answer["mitigation_ids"], json!([]), "{answer}");
        if paused {
            set(&ban, true).await;
        }
        let (status, answer) = post(&ban.app, "/v1/signals/corroborator", corroborator()).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["status"], "attached", "{answer}");
        // The same signal does corroborate the group without a pause.
        assert_eq!(corroborated(&ban).await, (!paused, 2));
        if !paused {
            continue;
        }
        // A paused primary ban does not touch the group either.
        let (_, answer) = post(&ban.app, "/v1/events", udp_event("second", "203.0.113.97")).await;
        assert_eq!(answer["status"], "paused", "{answer}");
        assert_eq!(corroborated(&ban).await, (false, 2));
        set(&ban, false).await;
        let (_, answer) = post(&ban.app, "/v1/events", udp_event("third", "203.0.113.97")).await;
        assert_eq!(
            answer["mitigation_ids"].as_array().unwrap().len(),
            1,
            "{answer}"
        );
        assert!(corroborated(&ban).await.0);
    }
}

/// A paused POP answers `paused` before correlation runs, also for a ban that
/// is below its corroboration minimum: the pause is what an operator can act
/// on, and nothing is created either way. The ban leaves no signal group.
#[tokio::test]
async fn paused_pop_answers_paused_before_awaiting_corroboration() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    set(&ban, true).await;
    let (status, answer) = post(&ban.app, "/v1/events", udp_event("lone", "203.0.113.94")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "paused", "{answer}");
    assert!(answer.get("reason").is_none(), "{answer}");
    is_paused("lone", outcome(&ban, "lone").await);
    let groups: i64 = sqlx::query_scalar("SELECT count(*) FROM signal_groups")
        .fetch_one(&ban.pool)
        .await
        .unwrap();
    assert_eq!(groups, 0);
    // The same ban after resume is below the minimum of two sources.
    set(&ban, false).await;
    let (status, answer) = post(&ban.app, "/v1/events", udp_event("alone", "203.0.113.94")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "awaiting_corroboration", "{answer}");
    assert!(answer["reason"].is_string(), "{answer}");
    assert_eq!(
        outcome(&ban, "alone").await,
        (Some("awaiting_corroboration".into()), 0)
    );
}

async fn group_pops(ban: &Ban) -> Value {
    sqlx::query_scalar("SELECT primary_dimensions->'pops' FROM signal_groups")
        .fetch_one(&ban.pool)
        .await
        .unwrap()
}

/// A signal gates the POPs of each group it joins, not the POP that received
/// it: a pause here holds no group that only another POP's bans formed.
#[tokio::test]
async fn corroborator_at_a_paused_pop_corroborates_a_group_of_another_pop() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    let (_, answer) = post(&ban.app, "/v1/events", udp_event("first", "203.0.113.96")).await;
    assert_eq!(answer["mitigation_ids"], json!([]), "{answer}");
    sqlx::query(
        "UPDATE signal_groups
         SET primary_dimensions = jsonb_set(primary_dimensions, '{pops}', '[\"pop-a\"]')",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    set(&ban, true).await;
    let (status, answer) = post(&ban.app, "/v1/signals/corroborator", corroborator()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "attached", "{answer}");
    assert_eq!(corroborated(&ban).await, (true, 2));
    assert_eq!(group_pops(&ban).await, json!(["pop-a"]));
}

/// A POP that joins a group, already paused, after the signal read the group
/// is still gated: its place in the group survives and the group stays open.
#[tokio::test]
async fn pop_that_joins_after_the_read_keeps_its_place_and_holds_the_group() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    let (_, answer) = post(&ban.app, "/v1/events", udp_event("first", "203.0.113.95")).await;
    assert_eq!(answer["mitigation_ids"], json!([]), "{answer}");
    sqlx::query(
        "INSERT INTO automation_controls (pop, paused, revision, paused_at, paused_by, reason)
         VALUES ('pop-c', true, 1, now(), 'other', 'race')",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (joined, pid) = hold(
        &ban.pool,
        "UPDATE signal_groups SET primary_dimensions =
           jsonb_set(primary_dimensions, '{pops}', primary_dimensions->'pops' || '[\"pop-c\"]')",
    )
    .await;
    let mut call = std::pin::pin!(post(&ban.app, "/v1/signals/corroborator", corroborator()));
    // The signal read the group without pop-c and now waits to write it.
    until_blocked(&ban, &mut call, pid, "%primary_dimensions%").await;
    joined.commit().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "attached", "{answer}");
    assert_eq!(group_pops(&ban).await, json!(["budget-pop", "pop-c"]));
    assert_eq!(corroborated(&ban).await, (false, 2));
}

/// The paused fallback writes a group read before a POP joined it. That POP
/// keeps its place, so after the first POP resumes it still holds the group.
#[tokio::test]
async fn paused_fallback_keeps_a_pop_that_joined_after_the_read() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    let (_, answer) = post(&ban.app, "/v1/events", udp_event("first", "203.0.113.93")).await;
    assert_eq!(answer["mitigation_ids"], json!([]), "{answer}");
    set(&ban, true).await;
    sqlx::query(
        "INSERT INTO automation_controls (pop, paused, revision, paused_at, paused_by, reason)
         VALUES ('pop-c', true, 1, now(), 'other', 'race')",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (joined, pid) = hold(
        &ban.pool,
        "UPDATE signal_groups SET primary_dimensions =
           jsonb_set(primary_dimensions, '{pops}', primary_dimensions->'pops' || '[\"pop-c\"]')",
    )
    .await;
    let mut call = std::pin::pin!(post(&ban.app, "/v1/signals/corroborator", corroborator()));
    // Refused at budget-pop, the signal writes the group it read without pop-c.
    // Match the fallback UPDATE itself: pg_stat_activity truncates long queries.
    until_blocked(&ban, &mut call, pid, "%UPDATE signal_groups SET%").await;
    joined.commit().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(group_pops(&ban).await, json!(["budget-pop", "pop-c"]));
    assert_eq!(corroborated(&ban).await, (false, 2));
    // Only budget-pop resumes: pop-c still holds the group.
    set(&ban, false).await;
    let (status, answer) = post(&ban.app, "/v1/signals/corroborator", corroborator()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "attached", "{answer}");
    assert_eq!(group_pops(&ban).await, json!(["budget-pop", "pop-c"]));
    assert!(!corroborated(&ban).await.0);
}

async fn group_dimensions(ban: &Ban) -> Value {
    sqlx::query_scalar("SELECT primary_dimensions FROM signal_groups")
        .fetch_one(&ban.pool)
        .await
        .unwrap()
}

async fn dimension_that_joins_after_the_read_keeps_its_place(
    ban: &Ban,
    field: &str,
    added: &str,
    sql: &'static str,
) {
    let (_, answer) = post(&ban.app, "/v1/events", udp_event("first", "203.0.113.81")).await;
    assert_eq!(answer["mitigation_ids"], json!([]), "{answer}");
    let (joined, pid) = hold(&ban.pool, sql).await;
    let mut call = std::pin::pin!(post(&ban.app, "/v1/signals/corroborator", corroborator()));
    // The signal read the group without the added value and now waits to write it.
    until_blocked(ban, &mut call, pid, "%primary_dimensions%").await;
    joined.commit().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "attached", "{answer}");
    let dimensions = group_dimensions(ban).await;
    let values: Vec<&str> = dimensions[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} missing from {dimensions}"))
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(values.contains(&added), "{dimensions}");
    let mut sorted = values.clone();
    sorted.sort();
    assert_eq!(values, sorted, "{dimensions}");
}

#[tokio::test]
async fn signal_group_keeps_customer_ids_that_join_after_the_read() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    dimension_that_joins_after_the_read_keeps_its_place(
        &ban,
        "customer_ids",
        "race-customer",
        "UPDATE signal_groups SET primary_dimensions =
           jsonb_set(primary_dimensions, '{customer_ids}',
             COALESCE(primary_dimensions->'customer_ids', '[]'::jsonb) || '[\"race-customer\"]'::jsonb)",
    )
    .await;
}

#[tokio::test]
async fn signal_group_keeps_service_ids_that_join_after_the_read() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    dimension_that_joins_after_the_read_keeps_its_place(
        &ban,
        "service_ids",
        "race-service",
        "UPDATE signal_groups SET primary_dimensions =
           jsonb_set(primary_dimensions, '{service_ids}',
             COALESCE(primary_dimensions->'service_ids', '[]'::jsonb) || '[\"race-service\"]'::jsonb)",
    )
    .await;
}

#[tokio::test]
async fn signal_group_keeps_interfaces_that_join_after_the_read() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    dimension_that_joins_after_the_read_keeps_its_place(
        &ban,
        "interfaces",
        "race-interface",
        "UPDATE signal_groups SET primary_dimensions =
           jsonb_set(primary_dimensions, '{interfaces}',
             COALESCE(primary_dimensions->'interfaces', '[]'::jsonb) || '[\"race-interface\"]'::jsonb)",
    )
    .await;
}

/// Bar 10. A pause commits while a ban waits to mark its group corroborated.
#[tokio::test]
async fn pause_before_a_ban_corroborates_its_group_keeps_the_group_open() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(correlated_settings()).await;
    cache_signals(&ban, 1).await;
    let (held, pid) = hold_control(&ban, PAUSE_SQL).await;
    let mut call = std::pin::pin!(post(
        &ban.app,
        "/v1/events",
        udp_event("flip", "203.0.113.98")
    ));
    until_blocked(&ban, &mut call, pid, ADMISSION_GATE).await;
    held.commit().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "paused", "{answer}");
    is_paused("flip", outcome(&ban, "flip").await);
    assert!(!corroborated(&ban).await.0);
    assert_eq!(row_counts(&ban.pool).await.1, 0);
    // The pause decides admission, not evidence: the paused event stays in its
    // group and counts like any other after resume.
    let members = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM signal_group_events m JOIN events e USING (event_id)
             WHERE e.external_event_id IN ('flip', 'flip-2')",
        )
        .fetch_one(&ban.pool)
        .await
        .unwrap()
    };
    assert_eq!(members().await, 1);
    set(&ban, false).await;
    let (_, answer) = post(&ban.app, "/v1/events", udp_event("flip-2", "203.0.113.98")).await;
    assert_eq!(
        answer["mitigation_ids"].as_array().unwrap().len(),
        1,
        "{answer}"
    );
    assert_eq!(members().await, 2);
    assert!(corroborated(&ban).await.0);
}

/// A pause of one POP holds no other POP's admissions, and a group that spans
/// both is not corroborated by a signal while either is paused.
#[tokio::test]
async fn pause_of_another_pop_holds_only_shared_groups() {
    let (_container, pool) = postgres().await;
    let repo = Repository::new(pool);
    repo.set_automation("other-pop", true, "fixture-admin", Some(REASON), None, None)
        .await
        .unwrap();
    repo.admit_mitigation(
        &mitigation(POP, 20),
        &ban_settings().quotas,
        &Default::default(),
        &CreationActor::detector("detector-a"),
        None,
    )
    .await
    .unwrap();
    let group = CorrelationEngine::create_group("203.0.113.20", "udp_flood", 300);
    let mut group = repo.insert_signal_group(&group, None).await.unwrap();
    group.corroboration_met = true;
    let gate = |pop| AutomationGate {
        pop,
        revision: None,
    };
    let both = [gate(POP), gate("other-pop")];
    let refused = repo
        .corroborate_signal_group(&group, &[1; 32], &both, false, None)
        .await;
    assert!(
        matches!(refused, Err(PrefixdError::AutomationPaused)),
        "{refused:?}"
    );
    let stored = repo
        .get_signal_group(group.group_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.corroboration_met);
    repo.corroborate_signal_group(&group, &[1; 32], &[gate(POP)], false, None)
        .await
        .unwrap();
    let stored = repo
        .get_signal_group(group.group_id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.corroboration_met);
    // A write based on an older read, such as the corroborator's fallback after
    // a refused gate, never clears it.
    group.corroboration_met = false;
    repo.update_signal_group(&group, None).await.unwrap();
    let stored = repo
        .get_signal_group(group.group_id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.corroboration_met);
}

/// A row with a final outcome or a committed mitigation never becomes `paused`,
/// whatever a caller believes about it.
#[tokio::test]
async fn pause_never_overwrites_a_final_outcome_or_a_committed_mitigation() {
    let ban = fixture(ban_settings()).await;
    let (status, answer) = post(&ban.app, "/v1/events", udp_event("acted", "203.0.113.90")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    set(&ban, true).await;
    let repo = Repository::new(ban.pool.clone());
    let input = crate::domain::AttackEvent::from_input(
        serde_json::from_value(udp_event("acted", "203.0.113.90")).unwrap(),
    );
    let admission = repo.begin_ban_admission(POP, &input).await.unwrap();
    assert!(admission.control.paused);
    let event = admission.previous.expect("the stored ban");
    for (seeded, ids) in [("mitigated", 1), ("failed", 1), ("no_playbook", 0)] {
        sqlx::query(
            "UPDATE events SET outcome = $1,
                 outcome_mitigation_ids = outcome_mitigation_ids[1:$2]
             WHERE event_id = $3",
        )
        .bind(seeded)
        .bind(ids)
        .bind(event.event_id)
        .execute(&ban.pool)
        .await
        .unwrap();
        let refused = repo.store_paused_ban(&event, true, None).await;
        assert!(
            matches!(refused, Err(PrefixdError::BanAdmissionChanged)),
            "{seeded}: {refused:?}"
        );
        let expected = (Some(seeded.into()), usize::try_from(ids).unwrap());
        assert_eq!(outcome(&ban, "acted").await, expected);
    }
}

/// A paused event whose COMMIT finished keeps its answer when the fence goes
/// right after it: the row is final, and a resend is only a duplicate.
#[tokio::test]
async fn paused_answer_stands_when_the_fence_goes_after_its_commit() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let ban = fixture(ban_settings()).await;
    set(&ban, true).await;
    sqlx::raw_sql(
        "CREATE FUNCTION hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(743, 6); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hold_commit AFTER INSERT ON automation_paused_events
           DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_commit();",
    )
    .execute(&ban.pool)
    .await
    .unwrap();
    let (held, _) = hold(&ban.pool, "SELECT pg_advisory_xact_lock(743, 6)").await;
    let mut call = std::pin::pin!(post(
        &ban.app,
        "/v1/events",
        udp_event("late", "203.0.113.91")
    ));
    tokio::select! {
        result = &mut call => panic!("the COMMIT never waited: {result:?}"),
        _ = lock_waiter(&ban.pool, "COMMIT%") => {}
    }
    lose_and_regain_fence(&ban);
    held.rollback().await.unwrap();
    let (status, answer) = finish(&mut call).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "paused", "{answer}");
    is_paused("late", outcome(&ban, "late").await);
}
