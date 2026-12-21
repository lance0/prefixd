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
use prefixd::auth::{AuthBackend, AuthLayer, BoundedSessionStore, SessionCookie};
use prefixd::config::AuthMode;
use prefixd::domain::OperatorRole;
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::common::TestContext;
use crate::fixture::{Browser, PASSWORD, Reply, World, issuer_test, router};

const WEEK: i64 = 7 * 86_400;

/// Controller state on `ctx`'s database. `standby` installs a fence this
/// controller does not hold.
fn state(ctx: &TestContext, mode: AuthMode, secure: Option<bool>, standby: bool) -> Arc<AppState> {
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = mode;
    settings.http.secure_cookies = secure;
    assert!(settings.http.auth.oidc.is_none());
    if mode == AuthMode::Mtls {
        // Router-level requests stand for requests after native TLS verified
        // the client certificate; the paths are never opened here.
        settings.http.tls = Some(prefixd::config::TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            ca_path: Some("ca.pem".into()),
        });
    }
    let state = AppState::new(
        settings,
        crate::common::test_inventory(),
        crate::common::test_playbooks(),
        ctx.repo.clone(),
        Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    if standby {
        let fence = Arc::new(prefixd::fence::ControllerFence::new(false));
        return state.with_fence(fence).unwrap();
    }
    state
}

/// The production auth layer without its cleanup task, which deletes expired
/// sessions at unpredictable points. Tests here load expired rows and assert
/// on what each request left behind, so nothing else may delete them.
fn layer(ctx: &TestContext, state: &AppState) -> AuthLayer<BoundedSessionStore> {
    AuthLayer::new(
        BoundedSessionStore::new(ctx.pool.clone(), ctx.repo.clone()),
        AuthBackend::new(ctx.repo.clone(), state.settings.http.auth.clone()),
        SessionCookie::new(state.settings.http.secure_cookies()),
    )
}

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
        Self::with(None, false).await
    }

    async fn with(secure: Option<bool>, standby: bool) -> Self {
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
        let state = state(&ctx, AuthMode::Credentials, secure, standby);
        assert_eq!(state.fence.is_active(), !standby);
        let app = prefixd::api::create_router(state.clone(), layer(&ctx, &state));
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
        let layer = layer(&self.ctx, &self.state);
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

/// The response's dashboard session `Set-Cookie`, if any. A response never
/// sets that cookie twice.
fn session_cookie(headers: &HeaderMap) -> Option<String> {
    let cookies: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|set| set.to_str().unwrap().to_owned())
        .filter(|set| set.starts_with("id="))
        .collect();
    assert!(
        cookies.len() <= 1,
        "more than one session cookie: {cookies:?}"
    );
    cookies.into_iter().next()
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

/// Set the session to expire `interval` from now, by the database clock.
async fn expire_in(pool: &PgPool, id: &str, interval: &str) {
    let set = sqlx::query(
        "UPDATE tower_sessions.session SET expiry_date = NOW() + $2::interval WHERE id = $1",
    )
    .bind(id)
    .bind(interval)
    .execute(pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(set, 1);
}

/// Assert that `reply` extended the session to a week from now.
async fn assert_extended(pool: &PgPool, id: &str, reply: &Reply, case: &str) {
    let cookie = session_cookie(&reply.headers)
        .unwrap_or_else(|| panic!("{case}: the cookie is not sent again: {reply:?}"));
    assert!(cookie.starts_with(&format!("id={id};")), "{case}: {cookie}");
    assert_eq!(max_age(&cookie), WEEK, "{case}");
    let left = left(pool, id).await;
    assert!((left - WEEK as f64).abs() < 5.0, "{case}: {left}s left");
}

#[tokio::test]
async fn a_request_gives_an_idle_session_another_week() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    assert!(left(&l.ctx.pool, &id).await < 4.0 * 86_400.0 + 5.0);
    let (data, _) = stored(&l.ctx.pool, &id).await.unwrap();

    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_extended(&l.ctx.pool, &id, &reply, "me").await;
    assert_eq!(browser.session(), Some(id.clone()));
    // Only the expiry moved. A request that changed the session would have it
    // saved with a fresh week, past the 30-day limit.
    assert_eq!(stored(&l.ctx.pool, &id).await.unwrap().0, data);
}

#[tokio::test]
async fn a_denied_or_failed_request_still_extends_the_session() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    let missing = format!("/v1/mitigations/{}", uuid::Uuid::new_v4());
    for (path, status) in [
        ("/v1/operators", StatusCode::FORBIDDEN),
        (missing.as_str(), StatusCode::NOT_FOUND),
    ] {
        age(&l.ctx.pool, &id, "3 days").await;
        let reply = browser.get(&l.app, path).await;
        assert_eq!(reply.status, status, "{path}");
        assert_extended(&l.ctx.pool, &id, &reply, path).await;
    }
}

#[tokio::test]
async fn a_websocket_upgrade_extends_the_session() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = Local::new().await;
    let browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = l.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "GET /v1/ws/feed HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: id={id}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let mut headers = HeaderMap::new();
    for line in head.lines().skip(1).filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').unwrap();
        headers.append(
            header::HeaderName::from_bytes(name.trim().as_bytes()).unwrap(),
            value.trim().parse().unwrap(),
        );
    }
    let reply = Reply {
        status: StatusCode::SWITCHING_PROTOCOLS,
        headers,
        body: String::new(),
    };
    assert_extended(&l.ctx.pool, &id, &reply, "upgrade").await;
}

#[tokio::test]
async fn a_standby_controller_extends_sessions_too() {
    let l = Local::with(None, true).await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_extended(&l.ctx.pool, &id, &reply, "standby").await;
}

#[tokio::test]
async fn a_refreshed_cookie_differs_from_the_sign_in_cookie_only_in_max_age() {
    for secure in [true, false] {
        let l = Local::with(Some(secure), false).await;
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
async fn the_refresh_writes_at_most_once_an_hour() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    // Just inside the hour: nothing is written, whatever the route.
    expire_in(&l.ctx.pool, &id, "6 days 23 hours 1 minute").await;
    let before = stored(&l.ctx.pool, &id).await;
    for path in ["/v1/auth/me", "/v1/mitigations"] {
        let reply = browser.get(&l.app, path).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert_eq!(session_cookie(&reply.headers), None, "{path}");
        assert_eq!(stored(&l.ctx.pool, &id).await, before, "{path}");
    }
    // Just past it: extended.
    expire_in(&l.ctx.pool, &id, "6 days 22 hours 59 minutes").await;
    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_extended(&l.ctx.pool, &id, &reply, "past the hour").await;
}

#[tokio::test]
async fn an_active_session_ends_30_days_after_its_sign_in() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    // Signed in 29.5 days ago by the database clock, so every check below
    // uses that one clock.
    let signed_in: i64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM NOW() - INTERVAL '29 days 12 hours')::bigint",
    )
    .fetch_one(&l.ctx.pool)
    .await
    .unwrap();
    let session = tower_sessions::Session::new(
        Some(id.parse().unwrap()),
        Arc::new(tower_sessions_sqlx_store::PostgresStore::new(
            l.ctx.pool.clone(),
        )),
        None,
    );
    session
        .insert(prefixd::auth::SIGNED_IN_AT, signed_in)
        .await
        .unwrap();
    session.save().await.unwrap();
    expire_in(&l.ctx.pool, &id, "1 hour").await;

    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK);
    let cookie = session_cookie(&reply.headers).expect("extended to the cap");
    let (expiry, left): (f64, f64) = sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM expiry_date)::float8, \
         EXTRACT(EPOCH FROM expiry_date - NOW())::float8 \
         FROM tower_sessions.session WHERE id = $1",
    )
    .bind(&id)
    .fetch_one(&l.ctx.pool)
    .await
    .unwrap();
    assert_eq!(
        expiry,
        (signed_in + 30 * 86_400) as f64,
        "not sign-in + 30 days"
    );
    let twelve_hours = 12.0 * 3_600.0;
    assert!((left - twelve_hours).abs() < 5.0, "{left}s left");
    assert!(
        (max_age(&cookie) as f64 - left).abs() < 5.0,
        "{cookie}, {left}s left"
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
    let app = router(&ctx, state(&ctx, AuthMode::Credentials, None, false)).await;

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
    let reply = browser.password(&l.app, &l.username).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(session_cookie(&reply.headers).is_some());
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
    expire_in(&l.ctx.pool, &id, "-1 second").await;
    let before = stored(&l.ctx.pool, &id).await;
    assert!(before.is_some());
    hold.go.send(()).unwrap();
    let reply = held.await.unwrap();
    assert_eq!(session_cookie(&reply.headers), None);
    assert_eq!(
        stored(&l.ctx.pool, &id).await,
        before,
        "an expired session was extended"
    );
}

/// A new request with a session past its expiry is refused, extends nothing
/// and removes the cookie, whether the session sat idle for a week or its expiry is simply
/// behind it. One with an hour left still works.
#[tokio::test]
async fn local_session_past_expiry_is_refused_and_not_extended() {
    let l = Local::new().await;
    let pool = &l.ctx.pool;
    for (case, idle) in [("idle a week", true), ("expired", false)] {
        let id = l.signed_in().await.session().unwrap();
        if idle {
            age(pool, &id, "7 days 1 second").await;
        } else {
            expire_in(pool, &id, "-1 second").await;
        }
        let before = stored(pool, &id).await;
        assert!(before.is_some(), "{case}");
        // The old cookie stays refused.
        for _ in 0..2 {
            let mut stale = Browser::default();
            stale.cookies.insert("id".into(), id.clone());
            let reply = stale.get(&l.app, "/v1/auth/me").await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{case}: {reply:?}");
            // The only cookie sent removes the dead one; nothing renews it.
            let removal = session_cookie(&reply.headers).unwrap_or_default();
            assert!(removal.starts_with("id=;"), "{case}: {removal}");
            assert_eq!(max_age(&removal), 0, "{case}");
            // Still there and unchanged, so this request loaded it.
            assert_eq!(stored(pool, &id).await, before, "{case}: extended");
        }
    }

    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    expire_in(pool, &id, "1 hour").await;
    let reply = browser.get(&l.app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::OK, "{reply:?}");
    assert_extended(pool, &id, &reply, "an hour left").await;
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

/// `mtls` mode authenticates by client certificate and ignores sessions, but
/// a cookie left from an earlier `credentials` deployment still loads its user.
#[tokio::test]
async fn an_mtls_controller_extends_no_leftover_session() {
    let l = Local::new().await;
    let mut browser = l.signed_in().await;
    let id = browser.session().unwrap();
    age(&l.ctx.pool, &id, "3 days").await;
    let before = stored(&l.ctx.pool, &id).await;
    let mtls = router(&l.ctx, state(&l.ctx, AuthMode::Mtls, None, false)).await;
    for path in ["/v1/mitigations", "/v1/auth/me"] {
        let reply = browser.get(&mtls, path).await;
        assert!(reply.status.is_success(), "{path}: {reply:?}");
        assert_eq!(session_cookie(&reply.headers), None, "{path}");
        assert_eq!(stored(&l.ctx.pool, &id).await, before, "{path}");
    }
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
