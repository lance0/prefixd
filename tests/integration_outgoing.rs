mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use prefixd::{AppState, api::create_test_router, bgp::MockAnnouncer, db::MockRepository};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn mock() -> Arc<AppState> {
    AppState::new(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        Arc::new(MockRepository::new()),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
}

fn sample(id: &str, direction: Option<&str>) -> Value {
    json!({"source":"test","event_id":id,"timestamp":"2026-12-22T00:00:00Z",
        "victim_ip":"203.0.113.10","vector":"syn_flood","direction":direction,
        "top_dst_ports":[443],
        "pps":300,"bps":240000,"outgoing_pps":200000,"outgoing_bps":160000000,"confidence":0.95})
}

async fn post(state: &Arc<AppState>, body: Value) -> Value {
    let batch = body.get("events").is_some();
    let path = if batch {
        "/v1/events/batch"
    } else {
        "/v1/events"
    };
    let response = create_test_router(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::ACCEPTED, "{result}");
    if batch {
        result["results"][0].clone()
    } else {
        result
    }
}

async fn release(state: &Arc<AppState>, id: &str, direction: Option<&str>) -> Value {
    let mut unban = sample(id, direction);
    unban["action"] = json!("unban");
    post(state, unban).await
}

async fn lifecycle(state: &Arc<AppState>) {
    let incoming = sample("victim", Some("incoming"));
    let id = post(state, incoming).await["mitigation_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let before = state.repo.get_mitigation(id).await.unwrap().unwrap();
    let mut skipped = sample("skip", Some("outgoing"));
    skipped["raw_details"] = json!({"extra":7,"_prefixd":{"direction":"incoming"}});
    let answer = post(state, skipped.clone()).await;
    assert_eq!(answer["status"], "outgoing_only");
    assert_eq!(answer, post(state, skipped).await);
    let stored = state
        .repo
        .find_ban_event_by_external_id("test", "skip")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.outcome.outcome_reason.as_deref(),
        Some("incoming 300 pps, 240000 bps; outgoing 200000 pps, 160000000 bps")
    );
    let raw = stored.raw_details.unwrap();
    assert_eq!(raw["extra"], 7);
    assert_eq!(raw["_prefixd"]["direction"], "outgoing");
    assert_eq!(
        release(state, "skip-end", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    let after = state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(after.last_event_id, before.last_event_id);
    assert_eq!(after.status, before.status);
    let mut mixed = sample("mixed", Some("outgoing"));
    mixed["pps"] = json!(200000);
    assert_eq!(post(state, mixed.clone()).await["status"], "extended");
    assert_eq!(
        post(state, sample("next", Some("incoming"))).await["status"],
        "extended"
    );
    assert_eq!(
        release(state, "late", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        release(state, "incoming-end", Some("incoming")).await["status"],
        "withdrawn"
    );
    mixed["event_id"] = json!("another");
    assert_eq!(post(state, mixed).await["status"], "accepted");
    assert_eq!(
        release(state, "late", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        release(state, "another-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
}

fn mixed(id: &str) -> Value {
    let mut ban = sample(id, Some("outgoing"));
    ban["pps"] = json!(200000);
    ban
}

async fn shared_pops(state: &Arc<AppState>) {
    let mut settings = common::test_settings();
    settings.pop = "second-pop".into();
    let peer = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        state.repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    // Neither a skip nor a successful admission on the other POP has a vote.
    assert_eq!(post(state, mixed("local")).await["status"], "accepted");
    assert_eq!(
        post(&peer, sample("peer-skip", Some("outgoing"))).await["status"],
        "outgoing_only"
    );
    assert_eq!(
        release(state, "local-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
    assert_eq!(
        post(state, sample("protected", Some("incoming"))).await["status"],
        "accepted"
    );
    assert_eq!(post(&peer, mixed("peer")).await["status"], "accepted");
    assert_eq!(
        release(state, "local-late", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        release(&peer, "peer-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
    assert_eq!(
        release(state, "protected-end", None).await["status"],
        "withdrawn"
    );
}

async fn untouched(state: &Arc<AppState>) {
    let pop = &state.settings.pop;
    // One victim-wide release must distinguish two live rules at the same POP.
    let kept = post(state, sample("keep-syn", Some("incoming"))).await;
    let mut udp = mixed("remove-udp");
    udp["vector"] = json!("udp_flood");
    udp["top_dst_ports"] = json!([]);
    let removed = post(state, udp).await;
    assert_eq!(removed["status"], "accepted", "{removed}");
    let mut wide = sample("end-udp", Some("outgoing"));
    wide["action"] = json!("unban");
    wide["vector"] = json!("unknown");
    let result = post(state, wide).await;
    assert_eq!(result["mitigation_ids"], json!([removed["mitigation_id"]]));
    assert_eq!(
        release(state, "end-syn", None).await["mitigation_id"],
        kept["mitigation_id"]
    );

    assert_eq!(
        post(state, mixed("before-pause")).await["status"],
        "accepted"
    );
    state
        .repo
        .set_automation(pop, true, "admin", Some("maintenance"), None, None)
        .await
        .unwrap();
    assert_eq!(post(state, mixed("paused")).await["status"], "paused");
    assert_eq!(
        release(state, "paused-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
    state
        .repo
        .set_automation(pop, false, "admin", Some("resume"), None, None)
        .await
        .unwrap();

    // A different detector can extend the rule but cannot change which of
    // the creating detector's releases applies to it.
    for (id, ban, mut extension, expected) in [
        (
            "first-out-end",
            sample("first-in", Some("incoming")),
            mixed("other-out"),
            "no_active_mitigation",
        ),
        (
            "ordinary",
            mixed("first-out"),
            sample("other-in", Some("incoming")),
            "withdrawn",
        ),
    ] {
        assert_eq!(post(state, ban).await["status"], "accepted");
        extension["source"] = json!("other");
        assert_eq!(post(state, extension).await["status"], "extended");
        assert_eq!(
            release(state, id, Some("outgoing")).await["status"],
            expected
        );
        if expected != "withdrawn" {
            assert_eq!(
                release(state, "first-in-end", None).await["status"],
                "withdrawn"
            );
        }
    }
    assert_eq!(
        post(state, sample("undirected", None)).await["status"],
        "accepted"
    );
    assert_eq!(
        release(state, "undirected-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
}

async fn incoming_extension_wins(state: &Arc<AppState>) {
    let answer = post(state, mixed("original")).await;
    let id = answer["mitigation_id"].as_str().unwrap().parse().unwrap();
    let original = state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(
        post(state, sample("extends", Some("incoming"))).await["status"],
        "extended"
    );
    let extended = state.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_ne!(extended.last_event_id, original.last_event_id);
    assert_eq!(
        release(state, "racing", Some("outgoing")).await["status"],
        "no_active_mitigation"
    );
    assert_eq!(
        state.repo.get_mitigation(id).await.unwrap().unwrap(),
        extended
    );
}

#[tokio::test]
async fn outgoing_per_rule_mock() {
    shared_pops(&mock()).await;
    untouched(&mock()).await;
    incoming_extension_wins(&mock()).await;
}

#[tokio::test]
async fn outgoing_per_rule_postgres() {
    let ctx = common::TestContext::new().await;
    shared_pops(&ctx.state).await;
    untouched(&ctx.state).await;
    incoming_extension_wins(&ctx.state).await;
}

#[tokio::test]
async fn outgoing_unban_and_replay_mock() {
    lifecycle(&mock()).await;
}

#[tokio::test]
async fn outgoing_unban_and_replay_postgres() {
    let ctx = common::TestContext::new().await;
    lifecycle(&ctx.state).await;
    let ban = sample("legacy", None);
    post(&ctx.state, ban).await;
    sqlx::query("UPDATE events SET schema_version=1, raw_details=' {\"_prefixd\":{\"direction\":\"incoming\"}}' WHERE external_event_id='legacy'").execute(&ctx.pool).await.unwrap();
    assert_eq!(
        release(&ctx.state, "legacy-end", Some("outgoing")).await["status"],
        "withdrawn"
    );
}

#[tokio::test]
async fn outgoing_forged_metadata_cannot_select_or_prevent_withdrawal() {
    for batch in [false, true] {
        for forged in ["incoming", "outgoing"] {
            let state = mock();
            let mut e = sample("legacy", None);
            e.as_object_mut().unwrap().remove("direction");
            e["raw_details"] = json!({"direction":"outgoing","_prefixd":{"direction":forged,"outgoing_pps":200000,"outgoing_bps":160000000}});
            let body = if batch { json!({"events":[e]}) } else { e };
            assert_eq!(post(&state, body).await["status"], "accepted");
            let stored = state
                .repo
                .find_ban_event_by_external_id("test", "legacy")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.raw_details.unwrap(), json!({"direction":"outgoing"}));
            assert_eq!(
                release(&state, "end", Some("outgoing")).await["status"],
                "withdrawn"
            );
        }
    }
}

#[tokio::test]
async fn unclear_outgoing_input_does_not_refuse_bans_or_unbans() {
    for batch in [false, true] {
        let wrap = |v: Value| if batch { json!({"events":[v]}) } else { v };
        for (direction, pps, bps, stored) in [
            (
                json!("inbound"),
                json!(200000),
                json!(160000000),
                Value::Null,
            ),
            (json!(42), json!(200000), json!(160000000), Value::Null),
            (
                json!("Incoming"),
                json!(200000),
                json!(160000000),
                json!("incoming"),
            ),
            (
                json!("outgoing"),
                json!("bad"),
                json!(160000000),
                json!("outgoing"),
            ),
            (
                json!("outgoing"),
                json!(200000),
                json!(true),
                json!("outgoing"),
            ),
            (json!("OUTGOING"), json!(-1), json!(-2), json!("outgoing")),
        ] {
            let state = mock();
            let mut event = sample("ban", None);
            event["direction"] = direction.clone();
            event["outgoing_pps"] = pps;
            event["outgoing_bps"] = bps;
            let created = post(&state, wrap(event.clone())).await;
            assert_eq!(created["status"], "accepted", "{created}");
            let saved = state
                .repo
                .find_ban_event_by_external_id("test", "ban")
                .await
                .unwrap()
                .unwrap();
            let raw = saved.raw_details.unwrap_or_default();
            assert_eq!(raw["_prefixd"]["direction"], stored);
            if stored == "outgoing" {
                for field in ["outgoing_pps", "outgoing_bps"] {
                    let valid = event[field].as_i64().filter(|n| *n >= 0);
                    assert_eq!(raw["_prefixd"][field], json!(valid));
                }
            }
            event["action"] = json!("unban");
            event["event_id"] = json!("end");
            let ended = post(&state, wrap(event)).await;
            assert_eq!(ended["status"], "withdrawn", "{ended}");
            assert_eq!(ended["mitigation_id"], created["mitigation_id"]);
        }
        let answer = post(&mock(), wrap(sample("skip", Some("OuTgOiNg")))).await;
        assert_eq!(answer["status"], "outgoing_only");
    }
}

#[tokio::test]
async fn outgoing_batch_keeps_nonobject_evidence() {
    for raw in [json!("text"), json!([1, 2]), Value::Null] {
        let state = mock();
        let mut e = sample("batch", Some("outgoing"));
        e["raw_details"] = raw.clone();
        assert_eq!(
            post(&state, json!({"events":[e]})).await["status"],
            "outgoing_only"
        );
        let stored = state
            .repo
            .find_ban_event_by_external_id("test", "batch")
            .await
            .unwrap()
            .unwrap();
        let details = stored.raw_details.unwrap();
        assert_eq!(details.get("payload"), Some(&raw));
        assert_eq!(details["_prefixd"]["outgoing_pps"], 200000);
    }
}

async fn row(state: &Arc<AppState>, id: &str) -> prefixd::domain::AttackEvent {
    let row = state.repo.find_ban_event_by_external_id("test", id).await;
    row.unwrap().unwrap_or_else(|| panic!("{id} is not stored"))
}

/// The customer of each refused report's audit entry, by its external ID.
async fn refused_customer(state: &Arc<AppState>, id: &str) -> Value {
    let params = prefixd::db::ListParams {
        limit: 100,
        ..Default::default()
    };
    let entries = state.repo.list_audit(&params).await.unwrap();
    // Newest first.
    let refused = entries
        .into_iter()
        .find(|entry| entry.action == "reject" && entry.details["external_event_id"] == id);
    refused
        .unwrap_or_else(|| panic!("{id} has no entry"))
        .details["customer_id"]
        .clone()
}

async fn try_post(state: &Arc<AppState>, body: Value) -> StatusCode {
    let request = Request::post("/v1/events")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let app = create_test_router(state.clone());
    app.oneshot(request).await.unwrap().status()
}

/// Every ban keeps its customer. The sent rates stand only on a report that
/// passes the one-tenth test, whatever became of it.
async fn records_customer_and_sent_rates(state: &Arc<AppState>) {
    let customer = Some("cust_integration");
    let sent = (Some(160_000_000), Some(200_000));
    let none = (None, None);
    let host = |mut ban: Value, ip: &str| {
        ban["victim_ip"] = json!(ip);
        ban
    };
    let undirected = |id| sample(id, None);
    let safe = "203.0.113.20";
    let safelist = state.repo.insert_safelist(safe, "test", None);
    safelist.await.unwrap();
    let mut no_playbook = sample("no-playbook", Some("incoming"));
    no_playbook["vector"] = json!("icmp_flood");
    let mut batch = sample("batch", Some("outgoing"));
    batch["victim_ip"] = json!("203.0.113.12");
    assert_eq!(
        post(state, json!({"events":[batch]})).await["status"],
        "outgoing_only"
    );
    for (ban, status, outcome, rates, owner) in [
        (
            sample("sent", Some("outgoing")),
            202,
            "outgoing_only",
            sent,
            customer,
        ),
        (
            sample("in", Some("incoming")),
            202,
            "dry_run",
            none,
            customer,
        ),
        (mixed("mixed"), 202, "dry_run", none, customer),
        (
            host(undirected("safe"), safe),
            422,
            "safelisted",
            none,
            customer,
        ),
        (
            host(sample("safe-sent", Some("outgoing")), safe),
            202,
            "outgoing_only",
            sent,
            customer,
        ),
        (no_playbook, 202, "no_playbook", none, customer),
        (
            host(undirected("other"), "198.51.100.1"),
            202,
            "not_owned",
            none,
            None,
        ),
        (
            host(sample("other-sent", Some("outgoing")), "198.51.100.1"),
            202,
            "outgoing_only",
            sent,
            None,
        ),
    ] {
        let id = ban["event_id"].as_str().unwrap().to_string();
        assert_eq!(try_post(state, ban).await.as_u16(), status, "{id}");
        let row = row(state, &id).await;
        assert_eq!(row.outcome.outcome.as_str(), outcome, "{id}");
        assert_eq!((row.sent_bps, row.sent_pps), rates, "{id}");
        assert_eq!(row.customer_id.as_deref(), owner, "{id}");
    }
    assert_eq!(row(state, "batch").await.sent_pps, sent.1);
    assert_eq!(row(state, "batch").await.customer_id.as_deref(), customer);
    assert_eq!(refused_customer(state, "safe").await, "cust_integration");

    // Refused before it is stored: this source may not report a whole network.
    let network = host(undirected("network"), "203.0.113.0/25");
    assert_eq!(
        try_post(state, network).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(refused_customer(state, "network").await, "cust_integration");

    let pop = &state.settings.pop;
    let pause = async |paused| {
        let change = state
            .repo
            .set_automation(pop, paused, "admin", Some("test"), None, None);
        change.await.unwrap();
    };
    pause(true).await;
    for (ban, rates) in [
        (sample("paused-sent", Some("outgoing")), sent),
        (sample("paused-in", Some("incoming")), none),
        (mixed("paused-mixed"), none),
    ] {
        let id = ban["event_id"].as_str().unwrap().to_string();
        assert_eq!(post(state, ban).await["status"], "paused", "{id}");
        let row = row(state, &id).await;
        assert_eq!((row.sent_bps, row.sent_pps), rates, "{id}");
        assert_eq!(row.customer_id.as_deref(), customer, "{id}");
    }
    pause(false).await;
}

/// The address moves to another customer. Every resend leaves the first one,
/// also the resend of a ban that runs again because it never finished.
async fn resend_keeps_the_first_customer(state: &Arc<AppState>) {
    use prefixd::domain::AttackEvent;
    let safe = "203.0.113.20";
    let safelist = state.repo.insert_safelist(safe, "test", None);
    safelist.await.unwrap();
    let sent = sample("sent", Some("outgoing"));
    post(state, sent.clone()).await;
    let mut unfinished = sample("unfinished", None);
    unfinished["victim_ip"] = json!(safe);
    let mut held = unfinished.clone();
    held["event_id"] = json!("held");
    for ban in [&unfinished, &held] {
        // A controller that stopped after it stored the ban leaves this row.
        let mut stored = AttackEvent::from_input(serde_json::from_value(ban.clone()).unwrap());
        stored.ban_admission_pop = Some(state.settings.pop.clone());
        stored.customer_id = Some("cust_integration".into());
        state.repo.insert_event(&stored).await.unwrap();
    }

    let mut inventory = common::test_inventory();
    inventory.customers[0].customer_id = "cust_next".into();
    *state.inventory.write().await = prefixd::config::Inventory::new(inventory.customers);
    let first = Some("cust_integration");
    assert_eq!(post(state, sent).await["status"], "outgoing_only");
    assert_eq!(try_post(state, unfinished).await.as_u16(), 422);
    assert_eq!(
        refused_customer(state, "unfinished").await,
        "cust_integration"
    );
    let pause =
        state
            .repo
            .set_automation(&state.settings.pop, true, "admin", Some("test"), None, None);
    pause.await.unwrap();
    assert_eq!(post(state, held).await["status"], "paused");
    for id in ["sent", "unfinished", "held"] {
        assert_eq!(row(state, id).await.customer_id.as_deref(), first, "{id}");
    }
    let new = sample("new", Some("outgoing"));
    assert_eq!(post(state, new).await["status"], "paused");
    assert_eq!(
        row(state, "new").await.customer_id.as_deref(),
        Some("cust_next")
    );
}

#[tokio::test]
async fn outgoing_record_mock() {
    records_customer_and_sent_rates(&mock()).await;
    resend_keeps_the_first_customer(&mock()).await;
}

#[tokio::test]
async fn outgoing_record_postgres() {
    let ctx = common::TestContext::new().await;
    records_customer_and_sent_rates(&ctx.state).await;
    let ctx = common::TestContext::new().await;
    resend_keeps_the_first_customer(&ctx.state).await;
}
