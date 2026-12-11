//! A password session ends after a week without a request and 30 days after
//! its sign-in. Requests extend it without saving it, so a logout or sign-in
//! that runs during a request stays done. Each race holds one request inside
//! the session layers until the test releases it, which fixes the order.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use prefixd::AppState;
use prefixd::config::AuthMode;
use prefixd::domain::OperatorRole;
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::common::TestContext;
use crate::fixture::{Browser, PASSWORD, Reply, World, issuer_test, router};

const WEEK: i64 = 7 * 86_400;

/// A controller with password sign-in only, and one Viewer.
struct Local {
    ctx: TestContext,
    state: Arc<AppState>,
    app: Router,
    /// Unique, because the sign-in throttle is per username and per process,
    /// and these tests share a process.
    username: String,
}

impl Local {
    async fn new() -> Self {
        Self::with_secure_cookies(None).await
    }

    async fn with_secure_cookies(secure: Option<bool>) -> Self {
        use argon2::PasswordHasher;
        let ctx = TestContext::new().await;
        let username = format!("local-{}", uuid::Uuid::new_v4().simple());
        let hash = argon2::Argon2::default()
            .hash_password(PASSWORD.as_bytes())
            .unwrap()
            .to_string();
        ctx.repo
            .create_operator(
                &username,
                &hash,
                OperatorRole::Viewer,
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
        let mut settings = ctx.state.settings.clone();
        settings.http.auth.mode = AuthMode::Credentials;
        settings.http.secure_cookies = secure;
        assert!(settings.http.auth.oidc.is_none());
        let state = AppState::new(
            settings,
            crate::common::test_inventory(),
            crate::common::test_playbooks(),
            ctx.repo.clone(),
            Arc::new(prefixd::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = router(&ctx, state.clone()).await;
        Self {
            ctx,
            state,
            app,
            username,
        }
    }

    async fn signed_in(&self) -> Browser {
        let mut browser = Browser::default();
        let reply = browser.password(&self.app, &self.username).await;
        assert_eq!(reply.status, StatusCode::OK, "{reply:?}");
        browser
    }

    /// A router with the production session layers around one route, `/hold`.
    /// Its handler reports that the session and user have loaded, then waits
    /// for `go`.
    async fn hold(&self) -> Hold {
        let (loaded_tx, loaded) = oneshot::channel::<()>();
        let (go, go_rx) = oneshot::channel::<()>();
        let pending = Arc::new(Mutex::new(Some((loaded_tx, go_rx))));
        let route = axum::routing::get(move |auth: prefixd::auth::AuthSession| {
            let pending = pending.clone();
            async move {
                assert!(auth.user().await.is_some(), "the held request is signed in");
                let (loaded, go) = pending.lock().unwrap().take().expect("held once");
                loaded.send(()).unwrap();
                go.await.unwrap();
            }
        });
        let layer = prefixd::auth::create_auth_layer(
            self.ctx.pool.clone(),
            self.ctx.repo.clone(),
            self.state.settings.http.auth.clone(),
            self.state.settings.http.secure_cookies(),
        )
        .await;
        let app =
            prefixd::api::with_sessions(Router::new().route("/hold", route), &self.state, layer)
                .with_state(self.state.clone());
        Hold { app, loaded, go }
    }
}

struct Hold {
    app: Router,
    loaded: oneshot::Receiver<()>,
    go: oneshot::Sender<()>,
}

impl Hold {
    /// Send `/hold` as `browser` and return once its session has loaded. Await
    /// the returned task after `go`.
    async fn start(&mut self, browser: &Browser) -> tokio::task::JoinHandle<Reply> {
        let (mut browser, app) = (browser.clone(), self.app.clone());
        let task = tokio::spawn(async move { browser.get(&app, "/hold").await });
        (&mut self.loaded).await.expect("the held request loaded");
        task
    }
}

/// The `Set-Cookie` value for the dashboard session, if the response has one.
fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|set| set.to_str().unwrap().to_owned())
        .find(|set| set.starts_with("id="))
}

fn max_age(cookie: &str) -> i64 {
    cookie
        .split(';')
        .find_map(|attribute| attribute.trim().strip_prefix("Max-Age="))
        .unwrap_or_else(|| panic!("no Max-Age: {cookie}"))
        .parse()
        .unwrap()
}

/// Every part of a cookie but its `Max-Age`, the name and value included.
fn without_max_age(cookie: &str) -> BTreeSet<String> {
    cookie
        .split(';')
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.starts_with("Max-Age="))
        .collect()
}

/// The stored bytes and expiry of a session.
async fn stored(pool: &PgPool, id: &str) -> Option<(Vec<u8>, String)> {
    sqlx::query_as("SELECT data, expiry_date::text FROM tower_sessions.session WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// Seconds until the session expires, by the database clock.
async fn left(pool: &PgPool, id: &str) -> f64 {
    sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM expiry_date - NOW())::float8 \
         FROM tower_sessions.session WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Move the session's expiry earlier by `interval`, as if that much time passed.
async fn age(pool: &PgPool, id: &str, interval: &str) {
    let aged = sqlx::query(
        "UPDATE tower_sessions.session SET expiry_date = expiry_date - $2::interval \
         WHERE id = $1",
    )
    .bind(id)
    .bind(interval)
    .execute(pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(aged, 1);
}

#[tokio::test]
async fn a_request_gives_an_idle_session_another_week() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    assert!(left(&l.ctx.pool, &id).await < 4.0 * 86_400.0 + 5.0);

    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK);
    let cookie = session_cookie(&reply.headers).expect("the cookie is sent again");
    assert!(cookie.starts_with(&format!("id={id};")), "{cookie}");
    assert_eq!(max_age(&cookie), WEEK);
    let left = left(&l.ctx.pool, &id).await;
    assert!((left - WEEK as f64).abs() < 5.0, "{left}s left");
    assert_eq!(browser.session(), Some(id));
}

#[tokio::test]
async fn a_refreshed_cookie_differs_from_the_sign_in_cookie_only_in_max_age() {
    for secure in [true, false] {
        let l = Local::with_secure_cookies(Some(secure)).await;
        let body = json!({"username": l.username, "password": PASSWORD}).to_string();
        let request = Request::post("/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let reply = l.app.clone().oneshot(request).await.unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        let signed_in = session_cookie(reply.headers()).unwrap();
        let pair = signed_in.split(';').next().unwrap().to_owned();
        age(&l.ctx.pool, pair.strip_prefix("id=").unwrap(), "3 days").await;

        let request = Request::get("/v1/auth/me")
            .header(header::COOKIE, &pair)
            .body(Body::empty())
            .unwrap();
        let reply = l.app.clone().oneshot(request).await.unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        let refreshed = session_cookie(reply.headers()).expect("refreshed");
        assert_eq!(
            without_max_age(&signed_in),
            without_max_age(&refreshed),
            "secure={secure}"
        );
        assert_eq!(without_max_age(&refreshed).contains("Secure"), secure);
        assert_eq!((max_age(&signed_in), max_age(&refreshed)), (WEEK, WEEK));
    }
}

#[tokio::test]
async fn a_request_within_the_hour_writes_nothing() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "30 minutes").await;
    let before = stored(&l.ctx.pool, &id).await;
    for path in ["/v1/auth/me", "/v1/mitigations"] {
        let reply = browser.get(&l.app, path).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert_eq!(session_cookie(&reply.headers), None, "{path}");
        assert_eq!(stored(&l.ctx.pool, &id).await, before, "{path}");
    }
}

#[tokio::test]
async fn an_active_session_ends_30_days_after_its_sign_in() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    // Sign-in 29.5 days ago: the cap is 12 hours away.
    let session = tower_sessions::Session::new(
        Some(id.parse().unwrap()),
        Arc::new(tower_sessions_sqlx_store::PostgresStore::new(
            l.ctx.pool.clone(),
        )),
        None,
    );
    let signed_in = tower_sessions::cookie::time::OffsetDateTime::now_utc().unix_timestamp()
        - (29 * 86_400 + 12 * 3_600);
    session
        .insert(prefixd::auth::SIGNED_IN_AT, signed_in)
        .await
        .unwrap();
    session.save().await.unwrap();
    sqlx::query(
        "UPDATE tower_sessions.session SET expiry_date = NOW() + INTERVAL '1 hour' WHERE id = $1",
    )
    .bind(&id)
    .execute(&l.ctx.pool)
    .await
    .unwrap();

    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK);
    let cookie = session_cookie(&reply.headers).expect("extended to the cap");
    let cap = 12.0 * 3_600.0;
    assert!((max_age(&cookie) as f64 - cap).abs() < 5.0, "{cookie}");
    let left = left(&l.ctx.pool, &id).await;
    assert!(
        (left - cap).abs() < 5.0,
        "{left}s left, not the 12 hours to the cap"
    );
    // At the cap, a later request extends nothing.
    let before = stored(&l.ctx.pool, &id).await;
    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_eq!(session_cookie(&reply.headers), None);
    assert_eq!(stored(&l.ctx.pool, &id).await, before);
}

#[tokio::test]
async fn a_session_stored_before_the_sign_in_time_is_not_extended() {
    let ctx = TestContext::new().await;
    let operator = ctx
        .repo
        .create_operator(
            "released",
            "$argon2id$released",
            OperatorRole::Operator,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let mut browser =
        crate::sessions::released_session(&ctx.pool, operator.operator_id, "$argon2id$released")
            .await;
    let id = browser.session().unwrap();
    age(&ctx.pool, &id, "3 days").await;
    let before = stored(&ctx.pool, &id).await;
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = AuthMode::Credentials;
    let state = AppState::new(
        settings,
        crate::common::test_inventory(),
        crate::common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = router(&ctx, state).await;

    let reply = browser.get(&app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK, "the released session loads");
    assert_eq!(session_cookie(&reply.headers), None);
    assert_eq!(stored(&ctx.pool, &id).await, before);
}

#[tokio::test]
async fn a_logout_during_a_request_stays_done() {
    let l = Local::new().await;
    // The held request loads the session, the logout deletes it, and only
    // then does the held request finish.
    let browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    let mut hold = l.hold().await;
    let held = hold.start(&browser).await;
    let mut other_tab = browser.clone();
    assert_eq!(other_tab.logout(&l.app).await.status, StatusCode::OK);
    assert_eq!(other_tab.session(), None);
    hold.go.send(()).unwrap();
    let reply = held.await.unwrap();
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        session_cookie(&reply.headers),
        None,
        "a cookie for a logged-out session"
    );
    assert_eq!(
        stored(&l.ctx.pool, &id).await,
        None,
        "the logout was undone"
    );
    assert!(browser.clone().me(&l.app).await.is_none());

    // The other order: the request extends the session, then the logout
    // deletes it. The cookie it sent names a session that no longer exists.
    let browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    let mut hold = l.hold().await;
    let held = hold.start(&browser).await;
    hold.go.send(()).unwrap();
    let reply = held.await.unwrap();
    assert!(session_cookie(&reply.headers).is_some(), "extended first");
    let mut other_tab = browser.clone();
    assert_eq!(other_tab.logout(&l.app).await.status, StatusCode::OK);
    assert_eq!(stored(&l.ctx.pool, &id).await, None);
    assert!(browser.clone().me(&l.app).await.is_none());
}

#[tokio::test]
async fn a_sign_in_during_a_request_stays_done() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let old = browser.session().unwrap();
    age(&l.ctx.pool, &old, "3 days").await;
    let mut hold = l.hold().await;
    let held = hold.start(&browser).await;
    // Signing in again in another tab rotates the session.
    assert_eq!(
        browser.password(&l.app, &l.username).await.status,
        StatusCode::OK
    );
    let new = browser.session().unwrap();
    assert_ne!(new, old);
    hold.go.send(()).unwrap();
    let reply = held.await.unwrap();
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        session_cookie(&reply.headers),
        None,
        "the old cookie came back"
    );
    assert_eq!(
        stored(&l.ctx.pool, &old).await,
        None,
        "the old session came back"
    );
    assert!(browser.me(&l.app).await.is_some(), "the new session works");
    let mut stale = Browser::default();
    stale.cookies.insert("id".into(), old);
    assert!(stale.me(&l.app).await.is_none());
}

#[tokio::test]
async fn a_session_that_expires_during_a_request_is_not_extended() {
    let l = Local::new().await;
    let browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    let mut hold = l.hold().await;
    let held = hold.start(&browser).await;
    sqlx::query(
        "UPDATE tower_sessions.session SET expiry_date = NOW() - INTERVAL '1 second' \
         WHERE id = $1",
    )
    .bind(&id)
    .execute(&l.ctx.pool)
    .await
    .unwrap();
    hold.go.send(()).unwrap();
    let reply = held.await.unwrap();
    assert_eq!(session_cookie(&reply.headers), None);
    // Cleanup may already have deleted it.
    let live: Option<bool> =
        sqlx::query_scalar("SELECT expiry_date > NOW() FROM tower_sessions.session WHERE id = $1")
            .bind(&id)
            .fetch_optional(&l.ctx.pool)
            .await
            .unwrap();
    assert_ne!(live, Some(true), "an expired session was extended");
}

#[tokio::test]
async fn token_requests_and_refused_sessions_extend_nothing() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    let before = stored(&l.ctx.pool, &id).await;

    // A Bearer request never loads the session beside it.
    let request = Request::get("/v1/mitigations")
        .header(header::AUTHORIZATION, "Bearer prefixd_anything")
        .body(Body::empty())
        .unwrap();
    let reply = browser.send(&l.app, request).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(session_cookie(&reply.headers), None);
    assert_eq!(stored(&l.ctx.pool, &id).await, before);

    // A session whose account is gone is refused, and kept as it was.
    sqlx::query("DELETE FROM operators")
        .execute(&l.ctx.pool)
        .await
        .unwrap();
    assert!(browser.me(&l.app).await.is_none());
    assert_eq!(stored(&l.ctx.pool, &id).await, before);
}

// A directory session ends with its grant, so a request never extends it.
issuer_test!(a_directory_session_is_not_extended, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    browser.sign_in(&app, &w.issuer).await;
    let id = browser.session().unwrap();
    age(&w.ctx.pool, &id, "2 hours").await;
    let before = stored(&w.ctx.pool, &id).await;
    let reply = browser.get(&app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(session_cookie(&reply.headers), None);
    assert_eq!(stored(&w.ctx.pool, &id).await, before);
    let (row, grant): (f64, f64) = sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM s.expiry_date - NOW())::float8, \
         EXTRACT(EPOCH FROM g.expires_at - NOW())::float8 \
         FROM tower_sessions.session s, oidc_grants g WHERE s.id = $1",
    )
    .bind(&id)
    .fetch_one(&w.ctx.pool)
    .await
    .unwrap();
    assert!(
        row < grant,
        "the row outlives its grant: {row}s, grant {grant}s"
    );
});
