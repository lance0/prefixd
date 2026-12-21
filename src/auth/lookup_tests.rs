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
            chrono::Utc::now(),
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
        "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1",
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
/// connection to the writer without running SQL.
#[tokio::test]
async fn a_queued_credential_read_hands_a_full_pool_back_to_a_writer() {
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 2).await;
    warm(&pool, 2).await;
    let repo = Repository::new(pool.clone());
    let first = pool.acquire().await.unwrap();
    let _second = pool.acquire().await.unwrap();
    let mut read = std::pin::pin!(repo.get_operator_by_id(Uuid::new_v4()));
    assert!(futures_util::poll!(&mut read).is_pending());
    let mut writer = std::pin::pin!(pool.acquire());
    assert!(futures_util::poll!(&mut writer).is_pending());
    drop(first);
    let result = timeout(Duration::from_secs(2), read)
        .await
        .expect("the read answers");
    assert!(
        matches!(result, Err(PrefixdError::CredentialStoreUnavailable)),
        "the read ran on the last slot: {result:?}"
    );
    timeout(Duration::from_secs(2), writer)
        .await
        .expect("the writer gets the connection")
        .unwrap();
}

/// Another task takes the spare connection between the read's permit and its
/// checkout. The read must notice after checkout, return the last
/// slot and run no SQL.
#[tokio::test]
async fn a_credential_read_returns_a_last_slot_taken_after_its_check() {
    use crate::db::checkout_hook::{HOOK, Hook};
    let (_container, observer) = postgres().await;
    let pool = small_pool(&observer, 3).await;
    warm(&pool, 3).await;
    let repo = Repository::new(pool.clone());
    let _first = pool.acquire().await.unwrap();
    let hook = Hook::default();
    let read = tokio::spawn(HOOK.scope(hook.clone(), async move {
        repo.get_operator_by_id(Uuid::new_v4()).await
    }));
    timeout(Duration::from_secs(2), hook.paused.notified())
        .await
        .expect("the read reached checkout");
    let _second = pool.acquire().await.unwrap();
    hook.resume.notify_one();
    let result = timeout(Duration::from_secs(2), read)
        .await
        .expect("the read answers")
        .unwrap();
    assert!(
        matches!(result, Err(PrefixdError::CredentialStoreUnavailable)),
        "the read ran on the last slot: {result:?}"
    );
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
        chrono::Utc::now(),
    )
    .await
    .unwrap()
}

async fn last_used(observer: &PgPool, id: Uuid) -> Option<chrono::DateTime<chrono::Utc>> {
    sqlx::query_scalar("SELECT last_used_at FROM api_tokens WHERE token_id = $1")
        .bind(id)
        .fetch_one(observer)
        .await
        .unwrap()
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
    let now = chrono::Utc::now();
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
