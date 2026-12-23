use super::*;
use crate::config::{AuthMode, Inventory, Playbooks, Settings, TlsConfig, parse_yaml};
use crate::db::{
    Repository,
    turn_tests::{lock_waiter, postgres, while_waiting},
};
use crate::domain::{AccessWriter, OperatorRole, TokenScope};
use crate::error::PrefixdError;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use axum_login::AuthnBackend;
use futures_util::future::join_all;
use sqlx::postgres::PgPoolOptions;
use tokio::time::timeout;
use tower::ServiceExt;
use tower_sessions::session::{Id, Record};
use tower_sessions_sqlx_store::PostgresStore;
use uuid::Uuid;

// Exercise the production layers without the periodic session DELETE competing
// for the same table lock.
fn router(pool: &PgPool, mode: AuthMode) -> Router {
    router_with(pool, mode, |_| ())
}

fn router_with(pool: &PgPool, mode: AuthMode, tweak: impl FnOnce(&mut Settings)) -> Router {
    let mut settings: Settings = parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.http.auth.mode = mode;
    tweak(&mut settings);
    if mode == AuthMode::Mtls {
        settings.http.tls = Some(TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            ca_path: Some("ca.pem".into()),
        });
    }
    let repo = Arc::new(Repository::new(pool.clone()));
    let state = AppState::new(
        settings,
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        repo.clone(),
        Arc::new(crate::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let layer = AuthLayer::new(
        BoundedSessionStore::new(pool.clone(), repo.clone()),
        AuthBackend::new(repo, mode),
        SessionCookie::new(false),
    );
    crate::api::create_router(state, layer)
}

async fn small_pool(observer: &PgPool, slots: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(slots)
        .connect_with(observer.connect_options().as_ref().clone())
        .await
        .unwrap()
}

/// Open `slots` connections and wait until all are idle, so no checkout in
/// the test waits on a TCP connect or on another task's release.
async fn warm(pool: &PgPool, slots: usize) {
    drop(join_all((0..slots).map(|_| pool.acquire())).await);
    timeout(Duration::from_secs(2), async {
        while pool.num_idle() < slots {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the pool opens every connection");
}

fn cookie(id: Id) -> Request<Body> {
    Request::get("/v1/auth/me")
        .header(header::COOKIE, format!("id={id}"))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn canceled_session_load_releases_its_connection_before_unlock() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    tokio::select! {
        _ = lock_waiter(&observer, "%tower_sessions%session%") => (),
        answer = app.oneshot(cookie(Id::default())) => panic!("session read did not block: {answer:?}"),
    }
    // Dropping the client leaves one spare slot. Hold it so the next query
    // must use the slot occupied by the canceled request.
    let _spare = pool.acquire().await.unwrap();
    timeout(
        Duration::from_secs(4),
        sqlx::query("SELECT 1").execute(&pool),
    )
    .await
    .expect("canceled session still occupies the pool")
    .unwrap();
    lock.rollback().await.unwrap();
}

#[tokio::test]
async fn credential_deadline_keeps_lookup_unavailable_without_a_cookie_change() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 1).await;
    let _held = pool.acquire().await.unwrap();
    let app = router(&pool, AuthMode::Credentials);
    tokio::time::pause();
    let response = app.oneshot(cookie(Id::default())).await.unwrap();
    tokio::time::resume();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["code"],
        "lookup_unavailable"
    );
}

#[tokio::test]
async fn cookie_storage_timeout_is_unavailable_in_every_mode() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 3).await;
    for mode in [AuthMode::None, AuthMode::Credentials, AuthMode::Mtls] {
        let app = router(&pool, mode);
        let mut lock = observer.begin().await.unwrap();
        sqlx::query("LOCK TABLE tower_sessions.session IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .unwrap();
        // Logout loads the session before its handler runs, so the session
        // layer's generic 500 must become 503 here too.
        let logout = Request::post("/v1/auth/logout")
            .header(header::COOKIE, format!("id={}", Id::default()))
            .body(Body::empty())
            .unwrap();
        for request in [cookie(Id::default()), logout] {
            let path = request.uri().path().to_owned();
            let answer = while_waiting(
                &observer,
                "%tower_sessions%session%",
                app.clone().oneshot(request),
                async {},
            )
            .await
            .unwrap();
            assert_eq!(
                answer.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{mode:?} {path}"
            );
            assert!(!answer.headers().contains_key(header::SET_COOKIE));
        }
        lock.rollback().await.unwrap();
        assert_eq!(
            app.oneshot(cookie(Id::default())).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

/// A Viewer and an unexpired session cookie for it.
async fn local_session(observer: &PgPool) -> Id {
    let hash = "session-fixture";
    let user = Repository::new(observer.clone())
        .create_operator(
            "lookup-test",
            hash,
            OperatorRole::Viewer,
            None,
            &AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let id = Id::default();
    PostgresStore::new(observer.clone())
        .save(&Record {
            id,
            data: [(
                "axum-login.data".into(),
                serde_json::json!({"user_id": user.operator_id, "auth_hash": hash.as_bytes()}),
            )]
            .into(),
            expiry_date: OffsetDateTime::now_utc() + CookieDuration::hours(1),
        })
        .await
        .unwrap();
    id
}

fn logout(id: Id) -> Request<Body> {
    Request::post("/v1/auth/logout")
        .header(header::COOKIE, format!("id={id}"))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn write_bound_canceled_logout_releases_connection_before_unlock() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let id = local_session(&observer).await;
    let app = router(&pool, AuthMode::Credentials);
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    // SHARE lets the session load finish but blocks the DELETE.
    tokio::select! {
        _ = lock_waiter(&observer, "%tower_sessions%session%") => (),
        answer = app.oneshot(logout(id)) => panic!("delete did not block: {answer:?}"),
    }
    let _spare = pool.acquire().await.unwrap();
    timeout(
        Duration::from_secs(4),
        sqlx::query("SELECT 1").execute(&pool),
    )
    .await
    .expect("canceled logout still occupies the pool")
    .unwrap();
    lock.rollback().await.unwrap();
    assert!(
        PostgresStore::new(observer)
            .load(&id)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn write_bound_limits_are_local_and_never_raise_server_limits() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 1).await;
    const LIMITS: &str = "SELECT
        (SELECT setting::int FROM pg_settings WHERE name = 'lock_timeout'),
        (SELECT setting::int FROM pg_settings WHERE name = 'statement_timeout'),
        (SELECT setting::int FROM pg_settings WHERE name = 'idle_in_transaction_session_timeout')";
    let limits = || {
        Repository::credential_write(
            &pool,
            tokio::time::Instant::now() + Duration::from_secs(3),
            async |conn| {
                sqlx::query_as::<_, (i32, i32, i32)>(LIMITS)
                    .fetch_one(conn)
                    .await
            },
        )
    };
    // Control: the same connection without the write transaction is unbounded.
    let unbounded: (i32, i32, i32) = sqlx::query_as(LIMITS).fetch_one(&pool).await.unwrap();
    assert_eq!(unbounded, (0, 0, 0));
    let (lock, statement, idle) = limits().await.unwrap();
    assert!((1..=1000).contains(&lock));
    assert!((1..=2500).contains(&statement));
    assert!((250..=2500).contains(&idle));
    let restored: (i32, i32, i32) = sqlx::query_as(LIMITS).fetch_one(&pool).await.unwrap();
    assert_eq!(restored, unbounded);
    sqlx::raw_sql("SET lock_timeout = 120; SET statement_timeout = 700; SET idle_in_transaction_session_timeout = 200")
        .execute(&pool).await.unwrap();
    assert_eq!(limits().await.unwrap(), (120, 700, 200));
}

async fn password_login(observer: &PgPool, name: &str) -> Request<Body> {
    use argon2::{Argon2, PasswordHasher};
    let hash = Argon2::default()
        .hash_password_with_salt(b"unavailable", b"write-bound-test")
        .unwrap()
        .to_string();
    Repository::new(observer.clone())
        .create_operator(
            name,
            &hash,
            OperatorRole::Viewer,
            None,
            &AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    Request::post("/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"username": name, "password": "unavailable"}).to_string(),
        ))
        .unwrap()
}

async fn assert_storage_failure(answer: Response) {
    assert!(!answer.headers().contains_key(header::SET_COOKIE));
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(answer.into_body(), 4096)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("seeded_store_detail"));
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "storage_unavailable");
}

#[tokio::test]
async fn write_bound_login_final_save_fails_closed_without_a_cookie() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let request = password_login(&observer, "failed-create").await;
    // Rotation deletes successfully; only the middleware INSERT fails.
    sqlx::query(
        "ALTER TABLE tower_sessions.session ADD CONSTRAINT seeded_store_detail CHECK (false)",
    )
    .execute(&observer)
    .await
    .unwrap();
    assert_storage_failure(app.oneshot(request).await.unwrap()).await;
}

#[tokio::test]
async fn write_bound_login_rotation_fails_closed() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let request = password_login(&observer, "failed-rotation").await;
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let answer = timeout(Duration::from_secs(6), app.clone().oneshot(request))
        .await
        .expect("sign-in hung on rotation")
        .unwrap();
    assert_storage_failure(answer).await;
}

#[tokio::test]
async fn write_bound_save_and_logout_refuse_failed_persistence() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let id = Id::default();
    let store = BoundedSessionStore::new(pool.clone(), Arc::new(Repository::new(pool.clone())));
    let record = Record {
        id,
        data: Default::default(),
        expiry_date: OffsetDateTime::now_utc() + CookieDuration::hours(1),
    };
    timeout(Duration::from_secs(4), store.create(&mut record.clone()))
        .await
        .expect("create hung")
        .unwrap_err();
    timeout(Duration::from_secs(4), store.save(&record))
        .await
        .expect("save hung")
        .unwrap_err();
    lock.rollback().await.unwrap();
    store.save(&record).await.unwrap();
    let mut other = record.clone();
    store.create(&mut other).await.unwrap();
    assert_ne!(other.id, id);
    assert_eq!(
        PostgresStore::new(observer.clone())
            .load(&other.id)
            .await
            .unwrap()
            .unwrap()
            .id,
        other.id
    );
    let id = local_session(&observer).await;
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let answer = timeout(Duration::from_secs(4), app.oneshot(logout(id)))
        .await
        .expect("logout hung")
        .unwrap();
    assert_storage_failure(answer).await;
    lock.rollback().await.unwrap();
    assert!(store.load(&id).await.unwrap().is_some());
}

#[tokio::test]
async fn write_bound_login_survives_blocked_last_login() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let request = password_login(&observer, "blocked-stamp").await;
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE operators IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let answer = timeout(Duration::from_secs(5), app.oneshot(request))
        .await
        .expect("last_login blocked sign-in")
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(answer.headers().contains_key(header::SET_COOKIE));
    lock.rollback().await.unwrap();
    let stamped: bool = sqlx::query_scalar(
        "SELECT last_login_at IS NOT NULL FROM operators WHERE username = 'blocked-stamp'",
    )
    .fetch_one(&observer)
    .await
    .unwrap();
    assert!(!stamped);
}

#[tokio::test]
async fn write_bound_refresh_does_not_send_a_cookie_on_timeout() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let id = local_session(&observer).await;
    let store = PostgresStore::new(observer.clone());
    let mut record = store.load(&id).await.unwrap().unwrap();
    record.data.insert(
        SIGNED_IN_AT.into(),
        OffsetDateTime::now_utc().unix_timestamp().into(),
    );
    store.save(&record).await.unwrap();
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let answer = timeout(Duration::from_secs(4), app.clone().oneshot(cookie(id)))
        .await
        .expect("refresh hung")
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(!answer.headers().contains_key(header::SET_COOKIE));
    lock.rollback().await.unwrap();
    let answer = app.oneshot(cookie(id)).await.unwrap();
    assert!(answer.headers().contains_key(header::SET_COOKIE));
}

#[tokio::test]
async fn write_bound_stamp_releases_its_slot_before_unlock() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let repo = Repository::new(pool.clone());
    let (token, _) = operator_token(&observer).await;
    let now = jiff::Timestamp::now();
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE api_tokens IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    timeout(
        Duration::from_secs(2),
        repo.touch_api_token(token.token_id, now, now),
    )
    .await
    .expect("token stamp hung")
    .unwrap_err();
    assert_eq!(pool.num_idle(), 2);
    lock.rollback().await.unwrap();
    assert_eq!(last_used(&observer, token.token_id).await, None);
}

/// A refresh of a session stored an hour ago, due because a day is left.
fn refresh<'a>(
    repo: &'a Repository,
    id: &'a str,
) -> impl Future<Output = crate::error::Result<Option<i64>>> + 'a {
    let cap = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24);
    repo.extend_session(id, SESSION_IDLE, REFRESH_STEP, cap)
}

async fn expiry(observer: &PgPool, id: &str) -> jiff::Timestamp {
    sqlx::query_scalar::<_, jiff_sqlx::Timestamp>(
        "SELECT expiry_date FROM tower_sessions.session WHERE id = $1",
    )
    .bind(id)
    .fetch_one(observer)
    .await
    .unwrap()
    .to_jiff()
}

#[tokio::test]
async fn write_bound_blocked_refreshes_leave_a_slot_for_a_writer() {
    use futures_util::FutureExt;
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let repo = Repository::new(pool.clone());
    let id = local_session(&observer).await.to_string();
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let blocked = refresh(&repo, &id);
    tokio::pin!(blocked);
    tokio::select! {
        _ = lock_waiter(&observer, "%tower_sessions%session%") => (),
        result = &mut blocked => panic!("refresh did not block: {result:?}"),
    }
    // One slot is left, so the next refresh is skipped without queueing.
    assert!(matches!(refresh(&repo, &id).now_or_never(), Some(Ok(None))));
    let writer = pool.try_acquire().expect("a refresh took the last slot");
    drop(writer);
    lock.rollback().await.unwrap();
    let _ = timeout(Duration::from_secs(4), blocked)
        .await
        .expect("refresh finishes after unlock");
}

#[tokio::test]
async fn write_bound_canceled_refresh_releases_its_slot_before_unlock() {
    use futures_util::FutureExt;
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let repo = Repository::new(pool.clone());
    let id = local_session(&observer).await.to_string();
    let before = expiry(&observer, &id).await;
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE tower_sessions.session IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    tokio::select! {
        _ = lock_waiter(&observer, "%tower_sessions%session%") => (),
        result = refresh(&repo, &id) => panic!("refresh did not block: {result:?}"),
    }
    // While the canceled refresh drains, another must not take the last slot.
    assert!(matches!(refresh(&repo, &id).now_or_never(), Some(Ok(None))));
    let both = timeout(Duration::from_secs(4), async {
        (pool.acquire().await.unwrap(), pool.acquire().await.unwrap())
    })
    .await
    .expect("canceled refresh still occupies the pool");
    drop(both);
    lock.rollback().await.unwrap();
    assert_eq!(expiry(&observer, &id).await, before);
}

/// A TCP proxy to PostgreSQL. Once `frozen` is set it stops forwarding
/// server replies but keeps both sockets open, like a black-holed path: no
/// RST, so only a client-side bound ends a wait for a reply.
async fn freezable_proxy(observer: &PgPool) -> (u16, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let options = observer.connect_options();
    let target = (options.get_host().to_owned(), options.get_port());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let frozen = Arc::new(AtomicBool::new(false));
    let flag = frozen.clone();
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            let server = tokio::net::TcpStream::connect(target.clone())
                .await
                .unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
            });
            let frozen = flag.clone();
            tokio::spawn(async move {
                let mut buf = vec![0; 8192];
                while let Ok(n @ 1..) = server_read.read(&mut buf).await {
                    if frozen.load(SeqCst) {
                        // Hold both halves open and never deliver.
                        std::future::pending::<()>().await;
                    }
                    if client_write.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, frozen)
}

/// The release after an advisory write pings, which first waits for any
/// reply still in flight. A black-holed socket must not hold the request
/// past the write's deadline, and closing it frees the slot.
#[tokio::test]
async fn write_bound_black_holed_release_ends_at_the_deadline() {
    let (_container, observer) = postgres().await;
    let (port, frozen) = freezable_proxy(&observer).await;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(
            observer
                .connect_options()
                .as_ref()
                .clone()
                .host("127.0.0.1")
                .port(port),
        )
        .await
        .unwrap();
    warm(&pool, 2).await;
    let repo = Repository::new(pool.clone());
    let id = local_session(&observer).await.to_string();
    frozen.store(true, std::sync::atomic::Ordering::SeqCst);
    // Every reply is now lost. Paused time jumps to each pending timer.
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let refreshed = timeout(Duration::from_secs(30), refresh(&repo, &id))
        .await
        .expect("the release held the refresh past its deadline");
    assert!(refreshed.is_err());
    // Timers fire on the next whole millisecond.
    assert!(
        start.elapsed() <= crate::bgp::GUARDED_RPC_DEADLINE + Duration::from_millis(2),
        "{:?} {refreshed:?}",
        start.elapsed()
    );
    let stamped = timeout(
        Duration::from_secs(30),
        repo.touch_api_token(
            Uuid::new_v4(),
            jiff::Timestamp::now(),
            jiff::Timestamp::now(),
        ),
    )
    .await
    .expect("the release held the stamp past its deadline");
    assert!(stamped.is_err());
    // Both connections were closed, not left draining in the pool.
    assert_eq!(pool.size(), 0);
}

/// Constraint errors name the table and constraint, never the failing row or
/// its ID. Failed sign-in saves, refreshes and stamps log their SQLSTATE.
#[tokio::test]
async fn write_bound_failures_log_sqlstate_without_credentials() {
    use crate::test_support::{CapturedLogs, capture};
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 3).await;
    let app = router(&pool, AuthMode::Credentials);
    let repo = Repository::new(pool.clone());
    let id = local_session(&observer).await;
    let store = PostgresStore::new(observer.clone());
    let mut record = store.load(&id).await.unwrap().unwrap();
    record.data.insert(
        SIGNED_IN_AT.into(),
        OffsetDateTime::now_utc().unix_timestamp().into(),
    );
    store.save(&record).await.unwrap();
    let (token, secret) = operator_token(&observer).await;
    let sign_in = password_login(&observer, "logged-failure").await;
    sqlx::raw_sql(
        "ALTER TABLE tower_sessions.session ADD CONSTRAINT seeded_store_detail CHECK (false) NOT VALID;
         ALTER TABLE operators ADD CONSTRAINT seeded_store_detail CHECK (false) NOT VALID;
         ALTER TABLE api_tokens ADD CONSTRAINT seeded_store_detail CHECK (false) NOT VALID",
    )
    .execute(&observer)
    .await
    .unwrap();

    let logs = CapturedLogs::default();
    let subscriber = capture(
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(logs.clone())
            .finish(),
    );
    assert_storage_failure(app.clone().oneshot(sign_in).await.unwrap()).await;
    let answer = app.oneshot(cookie(id)).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(!answer.headers().contains_key(header::SET_COOKIE));
    token::record_use(&repo, token.token_id, &token.name, jiff::Timestamp::now()).await;
    drop(subscriber);

    let output = logs.text();
    for canary in ["Failing row", &id.to_string(), &secret] {
        assert!(!output.contains(canary), "log named {canary}: {output}");
    }
    assert!(
        output.contains("constraint seeded_store_detail"),
        "constraint name was lost: {output}"
    );
    for message in [
        "session write failed",
        "failed to update last login time",
        "session refresh failed",
        "failed to record API token use",
    ] {
        let warned = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .any(|line| {
                line["fields"]["message"] == message && line["fields"]["sqlstate"] == "23514"
            });
        assert!(warned, "no {message} with its SQLSTATE: {output}");
    }
}

async fn send_request(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method(method).uri(path);
    let mut has_content_type = false;
    for (name, value) in headers {
        has_content_type |= name.eq_ignore_ascii_case("content-type");
        builder = builder.header(*name, *value);
    }
    let body = match body {
        Some(body) => {
            if !has_content_type {
                builder = builder.header("content-type", "application/json");
            }
            Body::from(body.to_owned())
        }
        None => Body::empty(),
    };
    let answer = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = answer.status();
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn database_error_text_hides_seeded_values_from_logs_and_answers() {
    use crate::test_support::{CapturedLogs, capture};
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 4).await;
    let app = router(&pool, AuthMode::Credentials);
    let admin_hash = "admin-fixture";
    let admin = Repository::new(observer.clone())
        .create_operator(
            "admin-fixture",
            admin_hash,
            OperatorRole::Admin,
            None,
            &AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let session_id = Id::default();
    PostgresStore::new(observer.clone())
        .save(&Record {
            id: session_id,
            data: [(
                "axum-login.data".into(),
                serde_json::json!({
                    "user_id": admin.operator_id,
                    "auth_hash": admin_hash.as_bytes(),
                }),
            )]
            .into(),
            expiry_date: OffsetDateTime::now_utc() + CookieDuration::hours(1),
        })
        .await
        .unwrap();
    let cookie = format!("id={session_id}");
    Repository::new(observer.clone())
        .create_operator(
            "seeded-hash-operator",
            "seeded_password_hash_canary",
            OperatorRole::Viewer,
            None,
            &AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    Repository::new(observer.clone())
        .create_operator(
            "seeded-role-operator",
            "seeded-role-password",
            OperatorRole::Viewer,
            None,
            &AccessWriter::LocalCli,
        )
        .await
        .unwrap();

    let logs = CapturedLogs::default();
    let subscriber = capture(
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(logs.clone())
            .finish(),
    );

    sqlx::raw_sql(
        "CREATE FUNCTION seeded_token_insert() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN \
           RAISE EXCEPTION 'seeded_token_insert_canary' USING \
             ERRCODE = 'P0001', TABLE = 'api_tokens', COLUMN = 'name', \
             CONSTRAINT = 'api_tokens_name_check'; \
         END $$;
         CREATE TRIGGER seeded_token_insert BEFORE INSERT ON api_tokens \
         FOR EACH ROW EXECUTE FUNCTION seeded_token_insert()",
    )
    .execute(&observer)
    .await
    .unwrap();
    let (status, answer) = send_request(
        &app,
        "POST",
        "/v1/tokens",
        &[("cookie", &cookie)],
        Some(r#"{"name":"new-token","scope":"operator"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!answer.contains("seeded_token_insert_canary"), "{answer}");

    sqlx::raw_sql(
        "DROP TRIGGER seeded_token_insert ON api_tokens;
         DROP FUNCTION seeded_token_insert();
         ALTER TABLE operators DROP CONSTRAINT operators_role_known;
         UPDATE operators SET role = 'seeded_wrong_role_canary' \
         WHERE username = 'seeded-role-operator'",
    )
    .execute(&observer)
    .await
    .unwrap();
    let (status, answer) = send_request(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        Some(r#"{"username":"seeded-role-operator","password":"seeded-role-password"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!answer.contains("seeded_wrong_role_canary"), "{answer}");

    let (status, answer) = send_request(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        Some(r#"{"username":"seeded-hash-operator","password":"password123"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!answer.contains("seeded_password_hash_canary"), "{answer}");

    drop(subscriber);
    let output = logs.text();
    for canary in [
        "seeded_token_insert_canary",
        "seeded_wrong_role_canary",
        "seeded_password_hash_canary",
    ] {
        assert!(!output.contains(canary), "log named {canary}: {output}");
    }
    for expected in [
        "SQLSTATE P0001",
        "table api_tokens",
        "column name",
        "constraint api_tokens_name_check",
        "undecodable column role",
        "invalid password hash format",
    ] {
        assert!(output.contains(expected), "log lacks {expected}: {output}");
    }
}

fn login() -> Request<Body> {
    Request::post("/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"username":"lookup-test","password":"unavailable"}"#,
        ))
        .unwrap()
}

/// A session restoration reads the session, then its operator. The first
/// read's connection must be back in the pool before the second checks for
/// spare capacity.
#[tokio::test]
async fn session_restoration_succeeds_on_a_healthy_two_slot_pool() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let id = local_session(&observer).await;
    for _ in 0..3 {
        let answer = app.clone().oneshot(cookie(id)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn operator_lookups_distinguish_a_blocked_table_from_invalid_credentials() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let id = local_session(&observer).await;
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE operators IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    for request in [login(), cookie(id)] {
        let response = while_waiting(
            &observer,
            "%FROM operators WHERE%",
            app.clone().oneshot(request),
            async {},
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    lock.rollback().await.unwrap();
    assert_eq!(
        app.oneshot(cookie(id)).await.unwrap().status(),
        StatusCode::OK
    );
}

/// Every ingest route and the operator API refuse with 503, not 401, while
/// the token table cannot be read.
#[tokio::test]
async fn blocked_ingest_and_operator_tokens_return_unavailable() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 3).await;
    let app = router_with(&pool, AuthMode::Credentials, |settings| {
        settings.correlation.webhook_adapters.push(
            serde_json::from_value(serde_json::json!({
                "name": "bearer-hook",
                "auth": {"type": "bearer"},
                "fields": {"victim_ip": "$.ip"},
            }))
            .unwrap(),
        );
    });
    let mut requests = Vec::new();
    for scope in [TokenScope::Ingest, TokenScope::Operator] {
        let ingest = scope == TokenScope::Ingest;
        let (_, secret) = token::create(
            &Repository::new(observer.clone()),
            token::NewToken {
                name: scope.as_str().into(),
                scope,
                source: ingest.then(|| "fixture".into()),
                pop: None,
                expires_at: None,
            },
            "prefixdctl",
            &AccessWriter::LocalCli,
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
        let routes: &[_] = if ingest {
            &[
                "/v1/events",
                "/v1/events/batch",
                "/v1/signals/alertmanager",
                "/v1/signals/fastnetmon",
                "/v1/signals/corroborator",
                "/v1/signals/webhook/bearer-hook",
            ]
        } else {
            &["/v1/mitigations"]
        };
        for route in routes {
            let method = if ingest { "POST" } else { "GET" };
            requests.push((
                *route,
                Request::builder()
                    .method(method)
                    .uri(*route)
                    .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            ));
        }
    }
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE api_tokens IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    for (route, request) in requests {
        let answer = while_waiting(
            &observer,
            "%FROM api_tokens WHERE token_hash%",
            app.clone().oneshot(request),
            async {},
        )
        .await
        .unwrap();
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE, "{route}");
    }
    lock.rollback().await.unwrap();
}

#[tokio::test]
async fn credential_reads_leave_the_last_pool_slot_for_a_writer() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let _busy = pool.acquire().await.unwrap();
    let answer = app.oneshot(cookie(Id::default())).await.unwrap();
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    sqlx::query("SELECT 1").execute(&pool).await.unwrap();
}

async fn lock_waiters(observer: &PgPool, query: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1 AND datname = current_database()",
    )
    .bind(query)
    .fetch_one(observer)
    .await
    .unwrap()
}

/// Two of three slots hold blocked credential reads. A third read waits for
/// a permit instead of failing or taking the last slot, so a writer still gets
/// it, and the third read succeeds once the others finish.
#[tokio::test]
async fn credential_reads_wait_for_capacity_and_leave_the_last_slot() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 3).await;
    warm(&pool, 3).await;
    let repo = Repository::new(pool.clone());
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE operators IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let pattern = "%FROM operators WHERE operator_id%";
    let read = || {
        let repo = repo.clone();
        tokio::spawn(async move { repo.get_operator_by_id(Uuid::new_v4()).await })
    };
    let blocked = [read(), read()];
    timeout(Duration::from_secs(2), async {
        while lock_waiters(&observer, pattern).await < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("two reads wait for the lock");
    let third = read();
    // Let the third read run as far as it can before the writer arrives.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let writer = timeout(Duration::from_millis(500), pool.acquire())
        .await
        .expect("a credential read took the last slot")
        .unwrap();
    assert!(!third.is_finished(), "the third read did not wait");
    assert_eq!(lock_waiters(&observer, pattern).await, 2);
    drop(writer);
    lock.rollback().await.unwrap();
    for read in blocked.into_iter().chain([third]) {
        assert!(read.await.unwrap().unwrap().is_none());
    }
}

/// A row that will not convert, such as an unknown role, is not an outage.
#[tokio::test]
async fn a_corrupt_operator_row_is_an_internal_error_not_unavailable() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let id = local_session(&observer).await;
    sqlx::raw_sql(
        "ALTER TABLE operators DROP CONSTRAINT operators_role_known;
         UPDATE operators SET role = 'unknown' WHERE username = 'lookup-test'",
    )
    .execute(&observer)
    .await
    .unwrap();
    for request in [login(), cookie(id)] {
        let answer = app.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}

/// mTLS authenticates by certificate. A leftover cookie whose user cannot be
/// read is no user, not an outage.
#[tokio::test]
async fn mtls_ignores_an_unreadable_session_user() {
    let unreachable = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(50))
        .connect_lazy("postgres://prefixd@127.0.0.1:1/prefixd")
        .unwrap();
    let repo: Arc<dyn RepositoryTrait> = Arc::new(Repository::new(unreachable));
    let user = SessionId::Local(Uuid::new_v4());
    let mtls = AuthBackend::new(repo.clone(), AuthMode::Mtls);
    assert!(mtls.get_user(&user).await.unwrap().is_none());
    let credentials = AuthBackend::new(repo, AuthMode::Credentials);
    assert!(matches!(
        credentials.get_user(&user).await,
        Err(PrefixdError::CredentialStoreUnavailable)
    ));
}

/// A column that will not decode is a corrupt row, not an outage.
#[tokio::test]
async fn an_undecodable_operator_row_is_an_internal_error_not_unavailable() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let id = local_session(&observer).await;
    sqlx::query("UPDATE operators SET created_at = 'infinity' WHERE username = 'lookup-test'")
        .execute(&observer)
        .await
        .unwrap();
    let error = Repository::new(pool.clone())
        .get_operator_by_username("lookup-test")
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            PrefixdError::Database(sqlx::Error::ColumnDecode { .. })
        ),
        "{error:?}"
    );
    for request in [login(), cookie(id)] {
        let answer = app.clone().oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}

/// A credential read that queued for a full pool before a writer gets the
/// next released connection first. The pool is still full, so it hands the
/// connection to the writer without running SQL, queues again, and succeeds
/// once a connection is spare.
#[tokio::test]
async fn a_queued_credential_read_hands_a_full_pool_back_to_a_writer() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let repo = Repository::new(pool.clone());
    // A read that ran its query would wait here, holding its connection.
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE operators IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let first = pool.acquire().await.unwrap();
    let second = pool.acquire().await.unwrap();
    let mut read = std::pin::pin!(repo.get_operator_by_id(Uuid::new_v4()));
    assert!(futures_util::poll!(&mut read).is_pending());
    let mut writer = std::pin::pin!(pool.acquire());
    assert!(futures_util::poll!(&mut writer).is_pending());
    drop(first);
    let written = timeout(Duration::from_secs(2), async {
        tokio::select! {
            biased;
            written = &mut writer => written.unwrap(),
            result = &mut read => {
                panic!("the read answered before the writer got its connection: {result:?}")
            }
        }
    })
    .await
    .expect("the writer gets the connection");
    assert_eq!(
        lock_waiters(&observer, "%FROM operators WHERE operator_id%").await,
        0,
        "the read ran SQL on the last slot"
    );
    drop((written, second));
    lock.rollback().await.unwrap();
    let result = timeout(Duration::from_secs(2), read)
        .await
        .expect("the read answers once a connection is spare");
    assert!(matches!(result, Ok(None)), "{result:?}");
}

/// Another task takes the spare connection between the read's permit and its
/// checkout. The read must notice after checkout, return the last slot
/// without running SQL, and succeed once a connection is spare.
#[tokio::test]
async fn a_credential_read_returns_a_last_slot_taken_after_its_check() {
    use crate::db::checkout_hook::{HOOK, Hook};
    let (_container, observer) = postgres().await;
    // Count releases, so the test takes the last slot only after the read
    // has had it and handed it back.
    let (released, mut releases) = tokio::sync::watch::channel(0_usize);
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .after_release(move |_, _| {
            released.send_modify(|count| *count += 1);
            Box::pin(async { Ok(true) })
        })
        .connect_with(observer.connect_options().as_ref().clone())
        .await
        .unwrap();
    warm(&pool, 3).await;
    let repo = Repository::new(pool.clone());
    // A read that ran its query would wait here, holding its connection.
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE operators IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let _first = pool.acquire().await.unwrap();
    let hook = Hook::default();
    let read = tokio::spawn(HOOK.scope(hook.clone(), async move {
        repo.get_operator_by_id(Uuid::new_v4()).await
    }));
    timeout(Duration::from_secs(2), hook.paused.notified())
        .await
        .expect("the read reached checkout");
    let second = pool.acquire().await.unwrap();
    let before = *releases.borrow_and_update();
    hook.resume.notify_one();
    timeout(
        Duration::from_secs(2),
        releases.wait_for(|count| *count > before),
    )
    .await
    .expect("the read handed the last slot back")
    .unwrap();
    let third = timeout(Duration::from_secs(2), pool.acquire())
        .await
        .expect("the read returned the last slot")
        .unwrap();
    assert_eq!(
        lock_waiters(&observer, "%FROM operators WHERE operator_id%").await,
        0,
        "the read ran SQL on the last slot"
    );
    assert!(
        !read.is_finished(),
        "the read answered while the pool was full"
    );
    drop((second, third));
    lock.rollback().await.unwrap();
    let result = timeout(Duration::from_secs(2), read)
        .await
        .expect("the read answers once a connection is spare")
        .unwrap();
    assert!(matches!(result, Ok(None)), "{result:?}");
}

/// A pool that stays full answers at the read's deadline, not before. Each
/// time the read gets the last slot it hands it back without running SQL, and
/// it pauses between attempts instead of spinning.
#[tokio::test]
async fn a_credential_read_answers_unavailable_when_the_pool_stays_full() {
    let (_container, observer) = postgres().await;
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = released.clone();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .after_release(move |_, _| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(async { Ok(true) })
        })
        .connect_with(observer.connect_options().as_ref().clone())
        .await
        .unwrap();
    warm(&pool, 2).await;
    let _held = pool.acquire().await.unwrap();
    // Long enough for a statement, so a read that ran one would answer.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    let repo = Arc::new(Repository::new(pool.clone()))
        .for_bounded_reads(deadline)
        .unwrap();
    let before = released.load(std::sync::atomic::Ordering::Relaxed);
    let result = timeout(
        Duration::from_secs(5),
        repo.get_operator_by_id(Uuid::new_v4()),
    )
    .await
    .expect("the read answers within its deadline");
    assert!(
        matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)),
        "the read ran on the last slot: {result:?}"
    );
    assert!(
        tokio::time::Instant::now() >= deadline,
        "the read answered before its deadline"
    );
    // Each attempt hands the slot back, and each release pings PostgreSQL. A
    // paused retry makes a few hundred in 1.5 s; a spin makes thousands.
    let attempts = released.load(std::sync::atomic::Ordering::Relaxed) - before;
    assert!(
        (1..=1000).contains(&attempts),
        "{attempts} releases before the deadline"
    );
    // The read did not keep the slot it was handing back.
    warm(&pool, 1).await;
}

async fn operator_token(observer: &PgPool) -> (crate::domain::ApiToken, String) {
    token::create(
        &Repository::new(observer.clone()),
        token::NewToken {
            name: "automation".into(),
            scope: TokenScope::Operator,
            source: None,
            pop: None,
            expires_at: None,
        },
        "prefixdctl",
        &AccessWriter::LocalCli,
        jiff::Timestamp::now(),
    )
    .await
    .unwrap()
}

async fn last_used(observer: &PgPool, id: Uuid) -> Option<jiff::Timestamp> {
    sqlx::query_scalar::<_, Option<jiff_sqlx::Timestamp>>(
        "SELECT last_used_at FROM api_tokens WHERE token_id = $1",
    )
    .bind(id)
    .fetch_one(observer)
    .await
    .unwrap()
    .map(jiff_sqlx::Timestamp::to_jiff)
}

/// A corrupt token record, here a timestamp that will not decode, is not an
/// outage: retrying will not fix it.
#[tokio::test]
async fn a_corrupt_token_row_is_an_internal_error_not_unavailable() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    let app = router(&pool, AuthMode::Credentials);
    let (token, secret) = operator_token(&observer).await;
    sqlx::query("UPDATE api_tokens SET created_at = 'infinity' WHERE token_id = $1")
        .bind(token.token_id)
        .execute(&observer)
        .await
        .unwrap();
    let request = Request::get("/v1/mitigations")
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .body(Body::empty())
        .unwrap();
    let answer = app.oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

/// A burst of requests for one due token launches one stamp, so stamps
/// cannot fill the pool. Every request still authenticates.
#[tokio::test]
async fn a_token_burst_launches_one_stamp() {
    use crate::api::auth::AuthPrincipal;
    use crate::auth::token::stamp_hook::{HOOKS, Hook};
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 3).await;
    warm(&pool, 3).await;
    let mut settings: Settings = parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        Arc::new(Repository::new(pool.clone())),
        Arc::new(crate::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let (token, secret) = operator_token(&observer).await;
    let hook = Hook::default();
    HOOKS.lock().unwrap().push((token.token_id, hook.clone()));
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {secret}").parse().unwrap(),
    );
    // Six requests on a three-slot pool, all while the first stamp is held.
    let burst = join_all((0..6).map(|_| AuthPrincipal::resolve(&state, &headers, None))).await;
    for principal in burst {
        assert!(principal.unwrap().has_role(OperatorRole::Viewer));
    }
    timeout(Duration::from_secs(2), hook.paused.notified())
        .await
        .expect("a stamp started");
    assert_eq!(hook.started.load(std::sync::atomic::Ordering::SeqCst), 1);
    hook.resume.notify_one();
    timeout(Duration::from_secs(5), async {
        while last_used(&observer, token.token_id).await.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the one stamp lands");
    HOOKS
        .lock()
        .unwrap()
        .retain(|(id, _)| *id != token.token_id);
}

/// A stamp takes only an idle connection and never the last one, so it is
/// skipped, not queued, when the pool is full or at its last slot.
#[tokio::test]
async fn a_stamp_never_waits_for_or_takes_the_last_slot() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let repo = Repository::new(pool.clone());
    let (token, _) = operator_token(&observer).await;
    let now = jiff::Timestamp::now();
    let stamp = || repo.touch_api_token(token.token_id, now, now);
    let first = pool.acquire().await.unwrap();
    let second = pool.acquire().await.unwrap();
    assert!(matches!(
        futures_util::poll!(std::pin::pin!(stamp())),
        std::task::Poll::Ready(Ok(()))
    ));
    drop(second);
    warm(&pool, 1).await;
    stamp().await.unwrap();
    assert_eq!(last_used(&observer, token.token_id).await, None);
    assert_eq!(pool.num_idle(), 1, "the stamp kept the last slot");
    // Control: with a spare connection, the stamp lands.
    drop(first);
    warm(&pool, 2).await;
    stamp().await.unwrap();
    assert!(last_used(&observer, token.token_id).await.is_some());
}
