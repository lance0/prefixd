use super::*;
use crate::config::{AuthMode, Inventory, Playbooks, Settings, TlsConfig, parse_yaml};
use crate::db::{
    Repository,
    turn_tests::{lock_waiter, postgres, while_waiting},
};
use crate::domain::{AccessWriter, OperatorRole, TokenScope};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use sqlx::postgres::PgPoolOptions;
use tokio::time::timeout;
use tower::ServiceExt;
use tower_sessions::session::{Id, Record};

// Exercise the production layers without the periodic session DELETE competing
// for the same table lock.
fn router(pool: &PgPool, mode: AuthMode) -> Router {
    let mut settings: Settings = parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.http.auth.mode = mode;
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
        BoundedSessionStore::new(pool.clone()),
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
        let answer = while_waiting(
            &observer,
            "%tower_sessions%session%",
            app.clone().oneshot(cookie(Id::default())),
            async {},
        )
        .await
        .unwrap();
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE, "{mode:?}");
        assert!(!answer.headers().contains_key(header::SET_COOKIE));
        lock.rollback().await.unwrap();
        assert_eq!(
            app.oneshot(cookie(Id::default())).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn operator_lookups_distinguish_a_blocked_table_from_invalid_credentials() {
    let (_container, observer) = postgres().await;
    // A session restoration performs two successive reads. The first
    // connection may still be rolling back while the second is checked out.
    let pool = small_pool(&observer, 4).await;
    let app = router(&pool, AuthMode::Credentials);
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
    let mut lock = observer.begin().await.unwrap();
    sqlx::query("LOCK TABLE operators IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let login = Request::post("/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"username":"lookup-test","password":"unavailable"}"#,
        ))
        .unwrap();
    for request in [login, cookie(id)] {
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

#[tokio::test]
async fn blocked_ingest_and_operator_tokens_return_unavailable() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 3).await;
    let app = router(&pool, AuthMode::Credentials);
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
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        let request = if ingest {
            Request::post("/v1/events")
        } else {
            Request::get("/v1/mitigations")
        }
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .body(Body::empty())
        .unwrap();
        let mut lock = observer.begin().await.unwrap();
        sqlx::query("LOCK TABLE api_tokens IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .unwrap();
        let answer = while_waiting(
            &observer,
            "%FROM api_tokens WHERE token_hash%",
            app.clone().oneshot(request),
            async {},
        )
        .await
        .unwrap();
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        lock.rollback().await.unwrap();
    }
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
