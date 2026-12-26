mod common;

use prefixd::db::{init_postgres_pool, observation_pool};
use sqlx::{Connection, PgConnection};
use std::time::Duration;
use tokio::time::{Instant, timeout};

async fn limits(connection: &mut PgConnection) -> Vec<i32> {
    sqlx::query_scalar(
        "SELECT setting::int FROM pg_settings WHERE name IN (
         'idle_in_transaction_session_timeout', 'tcp_keepalives_count', 'tcp_keepalives_idle',
         'tcp_keepalives_interval', 'tcp_user_timeout') ORDER BY name",
    )
    .fetch_all(connection)
    .await
    .unwrap()
}

#[tokio::test]
async fn every_pool_session_is_bounded_without_relaxing_stricter_limits() {
    let (_database, url) = common::start_postgres().await;
    let main = init_postgres_pool(&url).await.unwrap();
    let observe = observation_pool(&url).unwrap();
    for pool in [&main, &observe] {
        let mut first = pool.acquire().await.unwrap();
        let mut second = pool.acquire().await.unwrap();
        for connection in [&mut first, &mut second] {
            assert_eq!(limits(connection).await, [25000, 3, 10, 5, 25000]);
        }
    }
    let strict = observation_pool(&format!(
        "{url}?options=-c%20idle_in_transaction_session_timeout%3D9s\
         %20-c%20tcp_user_timeout%3D8s%20-c%20tcp_keepalives_idle%3D4\
         %20-c%20tcp_keepalives_interval%3D2%20-c%20tcp_keepalives_count%3D2"
    ))
    .unwrap();
    let mut connection = strict.acquire().await.unwrap();
    assert_eq!(limits(&mut connection).await, [9000, 2, 4, 2, 8000]);
    // An unacknowledged reply must not keep the controller lock of a lost host.
    let options = url.parse().unwrap();
    let mut fence = prefixd::fence::try_acquire(&options, 1)
        .await
        .unwrap()
        .expect("free lock");
    assert_eq!(limits(&mut fence).await, [0, 3, 10, 5, 25000]);
}

async fn pid(connection: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await
        .unwrap()
}

/// A clean socket close or a stopped container would not exercise keepalives.
/// Drop the controller's packets inside this test's private PostgreSQL network
/// namespace. Keep the observer connected and all client handles alive.
#[tokio::test]
#[ignore = "requires Linux Docker and NET_ADMIN on an isolated sidecar; takes about 30 seconds"]
async fn postgres_reaps_pool_sessions_after_network_loss() {
    let (postgres, url) = common::start_postgres_own().await;
    let main = init_postgres_pool(&url).await.unwrap();
    let observe = observation_pool(&url).unwrap();
    let mut idle = main.acquire().await.unwrap();
    let mut transaction = main.acquire().await.unwrap();
    let mut reply = main.acquire().await.unwrap();
    let mut observer_pool = observe.acquire().await.unwrap();
    let mut control = PgConnection::connect(&url).await.unwrap();
    let mut monitor = PgConnection::connect(&url).await.unwrap();
    let port: i32 = sqlx::query_scalar("SELECT inet_client_port()")
        .fetch_one(&mut monitor)
        .await
        .unwrap();
    let control_id = pid(&mut control).await;
    use std::sync::Arc;
    use tower::ServiceExt;
    let state = prefixd::AppState::with_pool(
        common::test_settings(),
        common::test_inventory(),
        common::test_playbooks(),
        Arc::new(prefixd::db::Repository::new(main.clone())),
        Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
        Some(main.clone()),
    )
    .unwrap();
    let response = prefixd::api::create_test_router(state.clone())
        .oneshot(
            axum::http::Request::get("/v1/audit?q=fixture")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(response.status().is_success());
    let audit_id: i32 = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'prefixd-audit'")
        .fetch_one(&mut monitor).await.unwrap();
    let ids = [
        pid(&mut idle).await,
        pid(&mut transaction).await,
        pid(&mut reply).await,
        pid(&mut observer_pool).await,
        audit_id,
    ];
    eprintln!("idle, transaction, reply, observation, audit: {ids:?}; control: {control_id}");
    sqlx::query("BEGIN")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("LISTEN network_cut")
        .execute(&mut *reply)
        .await
        .unwrap();
    let mut command = tokio::process::Command::new("docker");
    command.kill_on_drop(true).args([
        "run",
        "--rm",
        "--network",
        &format!("container:{}", postgres.id()),
        "--cap-add=NET_ADMIN",
        "nicolaka/netshoot@sha256:7f08c4aff13ff61a35d30e30c5c1ea8396eac6ab4ce19fd02d5a4b3b5d0d09a2",
        "iptables",
        "-I",
        "INPUT",
        "-p",
        "tcp",
        "--dport",
        "5432",
        "!",
        "--sport",
        &port.to_string(),
        "-j",
        "DROP",
    ]);
    assert!(
        timeout(Duration::from_secs(90), command.status())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let cut = Instant::now();
    // The server sends a notification but never receives its TCP ACK.
    sqlx::query("NOTIFY network_cut")
        .execute(&mut monitor)
        .await
        .unwrap();
    timeout(Duration::from_secs(45), async {
        let mut remaining = ids.to_vec();
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tick.tick().await;
            let alive: Vec<i32> = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND (pid = ANY($1) OR pid = $2)")
                .bind(&ids[..]).bind(control_id).fetch_all(&mut monitor).await.unwrap();
            assert!(alive.contains(&control_id), "unconfigured control disconnected");
            remaining.retain(|id| {
                if alive.contains(id) { return true; }
                eprintln!("backend {id} gone after {:?}", cut.elapsed());
                false
            });
            if remaining.is_empty() { break; }
            assert!(cut.elapsed() < Duration::from_secs(40), "still connected: {remaining:?}");
        }
    }).await.unwrap();
}
