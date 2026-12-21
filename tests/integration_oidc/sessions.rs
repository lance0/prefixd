//! Roles, grants, deadlines, session rotation and logout.

use axum::http::StatusCode;
use prefixd::domain::OperatorRole;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::fixture::{Browser, World, issuer_test, router};

issuer_test!(roles_come_from_the_highest_mapped_group, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    for (groups, role) in [
        (&["viewers"][..], "viewer"),
        (&["operators"], "operator"),
        (&["admins"], "admin"),
        (&["viewers", "admins", "operators"], "admin"),
        (&["operators", "viewers"], "operator"),
        (&["unmapped", "viewers"], "viewer"),
    ] {
        w.user(role, groups);
        let mut browser = Browser::default();
        let me = browser.sign_in(&app, &w.issuer).await;
        assert_eq!(me["role"], role, "{groups:?}");
        assert_eq!(
            me["username"],
            format!("oidc:{}", me["operator_id"].as_str().unwrap())
        );
        // Role checks, token management and account management agree.
        for (path, allowed) in [
            ("/v1/mitigations", true),
            ("/v1/audit", role != "viewer"),
            ("/v1/operators", role == "admin"),
            ("/v1/tokens", role == "admin"),
            ("/v1/sso-accounts", role == "admin"),
        ] {
            let status = browser.get(&app, path).await.status;
            let expected = if allowed {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(status, expected, "{groups:?} {path}");
        }
    }
});

issuer_test!(incomplete_malformed_and_unmapped_roles_are_denied, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    let before = browser.sign_in(&app, &w.issuer).await;
    for (claims, reason) in [
        (json!({"groups": []}), "no_mapped_role"),
        (
            json!({"groups": ["other", "VIEWERS", "viewers "]}),
            "no_mapped_role",
        ),
        (json!({"groups": null}), "missing_claim"),
        (json!({"groups": {"$json": null}}), "malformed_claim"),
        (json!({"groups": "admins"}), "malformed_claim"),
        (json!({"groups": ["admins", 42]}), "malformed_claim"),
        (
            json!({"groups": ["admins", ["viewers"]]}),
            "malformed_claim",
        ),
        (
            json!({"groups": ["admins"], "_claim_names": {"groups": "src1"}}),
            "incomplete_claim",
        ),
        (
            json!({"groups": ["admins"], "hasgroups": true}),
            "incomplete_claim",
        ),
    ] {
        w.issuer.behavior().claims = claims.clone();
        w.logs.clear();
        let reply = browser.attempt(&app, &w.issuer).await;
        assert_eq!(reply.sso_error(), "no_role", "{claims}");
        let failures = w.logs.failures();
        assert_eq!(failures.len(), 1, "{claims}");
        assert_eq!(failures[0]["stage"], "role", "{claims}");
        assert_eq!(failures[0]["reason"], reason, "{claims}");
        assert_eq!(browser.me(&app).await.unwrap(), before, "{claims}");
        assert_eq!(w.count("oidc_grants").await, 1, "{claims}");
    }
    // Another claim's overage marker says nothing about this one.
    w.issuer.behavior().claims = json!({"_claim_names": {"roles": "src1"}});
    browser.sign_in(&app, &w.issuer).await;
    // `hasgroups` is about the `groups` claim only.
    let mut config = w.config();
    config.role_claim = "roles".into();
    let roles = w.controller(config).await;
    w.issuer.behavior().claims = json!({"roles": ["operators"], "hasgroups": true});
    let me = Browser::default().sign_in(&roles, &w.issuer).await;
    assert_eq!(me["role"], "operator");
});

issuer_test!(a_sign_in_never_changes_another_sessions_role, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let (mut laptop, mut phone) = (Browser::default(), Browser::default());
    w.user("ann", &["admins"]);
    let first = laptop.sign_in(&app, &w.issuer).await;
    assert_eq!(first["role"], "admin");

    // Every mapped group is removed: no new sign-in, the old grant stands.
    w.user("ann", &["other"]);
    assert_eq!(phone.attempt(&app, &w.issuer).await.sso_error(), "no_role");
    assert_eq!(laptop.me(&app).await.unwrap()["role"], "admin");

    // A lower role on a second device leaves the first device alone.
    w.user("ann", &["viewers"]);
    let second = phone.sign_in(&app, &w.issuer).await;
    assert_eq!(second["role"], "viewer");
    assert_eq!(second["operator_id"], first["operator_id"]);
    assert_eq!(laptop.me(&app).await.unwrap()["role"], "admin");
    assert_eq!(laptop.get(&app, "/v1/tokens").await.status, StatusCode::OK);
    assert_eq!(
        phone.get(&app, "/v1/tokens").await.status,
        StatusCode::FORBIDDEN
    );

    // And raising it on a third does not raise the second.
    w.user("ann", &["admins"]);
    Browser::default().sign_in(&app, &w.issuer).await;
    assert_eq!(phone.me(&app).await.unwrap()["role"], "viewer");
    assert_eq!(w.count("oidc_identities").await, 1);
    assert_eq!(w.count("oidc_grants").await, 3);
});

issuer_test!(
    controllers_with_other_mappings_refuse_but_keep_a_session,
    |env| {
        let w = World::new(&env).await;
        let mut other = w.config();
        other.role_mappings = [("viewers".to_owned(), OperatorRole::Admin)].into();
        let pop_a = w.app().await;
        let pop_a_peer = w.app().await;
        let pop_b = w.controller(other).await;

        let (mut at_a, mut at_b) = (Browser::default(), Browser::default());
        assert_eq!(at_a.sign_in(&pop_a, &w.issuer).await["role"], "viewer");
        assert_eq!(at_b.sign_in(&pop_b, &w.issuer).await["role"], "admin");

        // The B sign-in did not raise or end the A session, or the reverse.
        for _ in 0..2 {
            assert!(at_a.clone().me(&pop_b).await.is_none());
            assert!(at_b.clone().me(&pop_a).await.is_none());
            assert_eq!(at_a.me(&pop_a).await.unwrap()["role"], "viewer");
            assert_eq!(at_b.me(&pop_b).await.unwrap()["role"], "admin");
        }
        // A controller with the same configuration accepts the same grant.
        assert_eq!(at_a.me(&pop_a_peer).await.unwrap()["role"], "viewer");
    }
);

issuer_test!(changing_the_block_refuses_a_session_but_keeps_it, |env| {
    let w = World::new(&env).await;
    let mut browser = Browser::default();
    let me = browser.sign_in(&w.app().await, &w.issuer).await;
    let account = me["operator_id"].as_str().unwrap();

    // Each controller here starts again with the same database, and the same
    // browser keeps whatever cookies it is sent.
    let mut changed = w.config();
    changed.max_session_seconds -= 1;
    let changed = w.controller(changed).await;
    assert!(browser.me(&changed).await.is_none());
    assert_eq!(w.count("oidc_grants").await, 1);
    let restored = w.app().await;
    assert_eq!(browser.me(&restored).await, Some(me.clone()));

    // Deleting the account ends it, even for the old block.
    w.local("root", OperatorRole::Admin).await;
    let mut root = Browser::default();
    root.password(&changed, "root").await;
    let uri = format!("/v1/sso-accounts/{account}");
    let deleted = root.call(&changed, "DELETE", &uri, Value::Null).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(w.count("oidc_grants").await, 0);
    assert!(browser.me(&w.app().await).await.is_none());
});

issuer_test!(a_matching_local_username_is_never_linked, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    w.local("ann", OperatorRole::Viewer).await;
    w.issuer.behavior().claims = json!({
        "sub": "ann", "preferred_username": "ann", "email": "ann@example.org",
        "email_verified": true, "groups": ["admins"],
    });
    let (mut sso, mut local) = (Browser::default(), Browser::default());
    let me = sso.sign_in(&app, &w.issuer).await;
    assert_eq!(
        (&me["role"], &me["display_name"]),
        (&json!("admin"), &json!("ann"))
    );
    assert_eq!(local.password(&app, "ann").await.status, StatusCode::OK);
    let local_me = local.me(&app).await.unwrap();
    assert_eq!(
        (&local_me["role"], &local_me["username"]),
        (&json!("viewer"), &json!("ann"))
    );
    assert_ne!(local_me["operator_id"], me["operator_id"]);
    assert!(local_me.get("display_name").is_none());
    let operators = sso.get(&app, "/v1/operators").await.json();
    assert_eq!(operators["count"], 1);
    assert_eq!(operators["operators"][0]["username"], "ann");
    // No password reaches a directory account, whoever asks.
    let id = me["operator_id"].as_str().unwrap();
    let body = json!({"current_password": "", "new_password": "a-new-password"});
    let reply = sso
        .call(&app, "PUT", &format!("/v1/operators/{id}/password"), body)
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let username = me["username"].as_str().unwrap();
    assert_eq!(
        Browser::default().password(&app, username).await.status,
        StatusCode::BAD_REQUEST
    );
});

/// Seconds from a grant's creation to its deadline.
async fn lifetimes(w: &World) -> Vec<f64> {
    sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM expires_at - created_at)::float8 FROM oidc_grants ORDER BY created_at",
    )
    .fetch_all(&w.ctx.pool)
    .await
    .unwrap()
}

// The row and cookie of a directory session expire with its grant, not after
// the layer's week of inactivity. Only cleanup: the grant ends the session.
issuer_test!(a_directory_session_expires_with_its_grant, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    let reply = browser.attempt(&app, &w.issuer).await;
    assert_eq!(reply.location(), "/", "{reply:?}");
    assert_eq!(lifetimes(&w).await, [28_800.0]);
    let id = browser.session().expect("signed in");
    let cookie = reply
        .headers
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .map(|set| set.to_str().unwrap())
        .find(|set| set.starts_with(&format!("id={id};")))
        .expect("session cookie");
    let max_age: f64 = cookie
        .split(';')
        .find_map(|attribute| attribute.trim().strip_prefix("Max-Age="))
        .unwrap_or_else(|| panic!("no Max-Age: {cookie}"))
        .parse()
        .unwrap();
    let (row, left): (f64, f64) = sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM s.expiry_date - g.expires_at)::float8, \
         EXTRACT(EPOCH FROM g.expires_at - NOW())::float8 \
         FROM tower_sessions.session s, oidc_grants g WHERE s.id = $1",
    )
    .bind(&id)
    .fetch_one(&w.ctx.pool)
    .await
    .unwrap();
    assert!(row.abs() < 5.0, "row expires {row}s after the grant");
    assert!(
        (max_age - left).abs() < 5.0,
        "cookie Max-Age {max_age}s, grant ends in {left}s: {cookie}"
    );
});

issuer_test!(the_grant_deadline_is_absolute, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    // The fixture's ID token lasts 5 minutes.
    browser.sign_in(&app, &w.issuer).await;
    assert_eq!(lifetimes(&w).await, [28_800.0]);

    // Move the whole grant back, as if 10 minutes passed.
    let age = |interval: &str| {
        format!(
            "UPDATE oidc_grants SET created_at = created_at - INTERVAL '{interval}', \
             expires_at = expires_at - INTERVAL '{interval}'"
        )
    };
    w.execute(&age("10 minutes")).await;
    assert!(browser.me(&app).await.is_some(), "ended with the ID token");

    let deadline = "SELECT expires_at::text FROM oidc_grants";
    let before: String = sqlx::query_scalar(deadline)
        .fetch_one(&w.ctx.pool)
        .await
        .unwrap();
    for _ in 0..3 {
        assert_eq!(
            browser.get(&app, "/v1/mitigations").await.status,
            StatusCode::OK
        );
    }
    // A later save of the session restores the layer's longer expiry.
    let id = browser.session().unwrap().parse().unwrap();
    let store = std::sync::Arc::new(tower_sessions_sqlx_store::PostgresStore::new(
        w.ctx.pool.clone(),
    ));
    let week =
        tower_sessions::Expiry::OnInactivity(tower_sessions::cookie::time::Duration::days(7));
    let session = tower_sessions::Session::new(Some(id), store, Some(week));
    session.insert("unrelated", true).await.unwrap();
    session.save().await.unwrap();
    let saved: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM expiry_date - NOW())::float8 FROM tower_sessions.session",
    )
    .fetch_one(&w.ctx.pool)
    .await
    .unwrap();
    assert!(
        saved > 6.0 * 86_400.0,
        "precondition: the save extended the row"
    );
    let after: String = sqlx::query_scalar(deadline)
        .fetch_one(&w.ctx.pool)
        .await
        .unwrap();
    assert_eq!(before, after);

    w.execute(&age("7 hours 49 minutes")).await;
    assert!(
        browser.me(&app).await.is_some(),
        "ended before its deadline"
    );
    w.execute(&age("2 minutes")).await;
    assert!(browser.me(&app).await.is_none(), "outlived its deadline");
    for path in ["/v1/mitigations", "/v1/ws/feed"] {
        let status = browser.get(&app, path).await.status;
        assert!(!status.is_success() && status != StatusCode::SWITCHING_PROTOCOLS);
    }
    assert_eq!(
        browser.get(&app, "/v1/mitigations").await.status,
        StatusCode::UNAUTHORIZED
    );
});

issuer_test!(
    both_ends_of_the_session_limit_create_working_grants,
    |env| {
        let w = World::new(&env).await;
        for limit in [300, 86_400] {
            let mut config = w.config();
            config.max_session_seconds = limit;
            let app = w.controller(config).await;
            Browser::default().sign_in(&app, &w.issuer).await;
        }
        assert_eq!(lifetimes(&w).await, [300.0, 86_400.0]);
        // The table refuses a longer grant even if the configuration check fails.
        let error = sqlx::query(
            "INSERT INTO oidc_grants (identity_id, role, config_hash, expires_at) \
         SELECT identity_id, 'viewer', sha256('x'), NOW() + INTERVAL '86401 seconds' \
         FROM oidc_identities",
        )
        .execute(&w.ctx.pool)
        .await
        .unwrap_err();
        assert_eq!(error.as_database_error().unwrap().code().unwrap(), "23514");
    }
);

/// A raw WebSocket client: connect, then read until `needle` or the end.
struct Socket(tokio::net::TcpStream);

impl Socket {
    async fn open(address: std::net::SocketAddr, browser: &Browser) -> Self {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "GET /v1/ws/feed HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: id={}\r\n\r\n",
            browser.session().unwrap()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        Self(stream)
    }

    /// Read one frame. `None` when the server closed the connection.
    async fn frame(&mut self) -> Option<String> {
        let mut buffer = vec![0; 4096];
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(20), self.0.read(&mut buffer))
                .await
                .expect("no frame and no close");
        match read {
            Ok(0) | Err(_) => None,
            Ok(length) => Some(String::from_utf8_lossy(&buffer[..length]).into_owned()),
        }
    }
}

/// Whether the grant has expired or is about to. The controller measures from
/// before it reads the grant, so a slow read closes the feed that much early.
/// The second allowed here covers that and nothing clearly early.
async fn near_deadline(w: &World) -> bool {
    let near: Option<bool> = sqlx::query_scalar(
        "SELECT bool_and(expires_at <= clock_timestamp() + INTERVAL '1 second') FROM oidc_grants",
    )
    .fetch_one(&w.ctx.pool)
    .await
    .unwrap();
    // Cleanup may already have removed it.
    near.unwrap_or(true)
}

issuer_test!(an_open_websocket_closes_at_the_grant_deadline, |env| {
    let w = World::new(&env).await;
    let state = w.state(w.config());
    let app = router(&w.ctx, state.clone()).await;
    w.local("local", OperatorRole::Viewer).await;
    let (mut sso, mut local) = (Browser::default(), Browser::default());
    sso.sign_in(&app, &w.issuer).await;
    local.password(&app, "local").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    w.execute("UPDATE oidc_grants SET expires_at = NOW() + INTERVAL '8 seconds'")
        .await;
    let mut sso_socket = Socket::open(address, &sso).await;
    let mut local_socket = Socket::open(address, &local).await;
    // Both feeds have subscribed, so both receive this.
    let subscribed = async {
        while state.ws_broadcast.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(6), subscribed)
        .await
        .expect("both sockets subscribe before the deadline");
    let send = || {
        state
            .ws_broadcast
            .send(prefixd::ws::WsMessage::ResyncRequired {})
            .unwrap()
    };
    send();
    for socket in [&mut sso_socket, &mut local_socket] {
        assert!(socket.frame().await.unwrap().contains("resync_required"));
    }
    // The only thing left for the directory feed is its deadline. The local
    // feed has none and still works after it.
    assert_eq!(sso_socket.frame().await, None);
    assert!(near_deadline(&w).await, "closed early");
    send();
    assert!(
        local_socket
            .frame()
            .await
            .unwrap()
            .contains("resync_required")
    );
});

issuer_test!(
    a_client_that_stops_reading_cannot_outlive_its_deadline,
    |env| {
        let w = World::new(&env).await;
        let state = w.state(w.config());
        let app = router(&w.ctx, state.clone()).await;
        let mut browser = Browser::default();
        browser.sign_in(&app, &w.issuer).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        w.execute("UPDATE oidc_grants SET expires_at = NOW() + INTERVAL '8 seconds'")
            .await;
        // Kept open, and never read again.
        let _socket = Socket::open(address, &browser).await;
        let feed = &state.ws_broadcast;
        let wait = std::time::Duration::from_secs(20);
        let subscribed = async {
            while feed.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(wait, subscribed).await.unwrap();

        // Fill the socket's buffers until the feed stops taking messages, which
        // means it is stuck sending one.
        let blocked = async {
            loop {
                for _ in 0..100 {
                    let _ = feed.send(prefixd::ws::WsMessage::MitigationExpired {
                        mitigation_id: "x".repeat(60_000),
                    });
                }
                let drained = async {
                    while !feed.is_empty() && feed.receiver_count() > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                let half_second = std::time::Duration::from_millis(500);
                if tokio::time::timeout(half_second, drained).await.is_err() {
                    return;
                }
                assert!(feed.receiver_count() > 0, "closed before it blocked");
            }
        };
        tokio::time::timeout(wait, blocked).await.unwrap();
        assert!(!near_deadline(&w).await, "blocked too late to prove it");
        assert_eq!(feed.receiver_count(), 1);

        let closed = async {
            while feed.receiver_count() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(wait, closed)
            .await
            .expect("a stalled client outlived its deadline");
        assert!(near_deadline(&w).await, "closed early");
    }
);

/// Every stored byte of this browser's session.
async fn stored(w: &World, id: &str) -> Option<(Vec<u8>, String)> {
    sqlx::query_as("SELECT data, expiry_date::text FROM tower_sessions.session WHERE id = $1")
        .bind(id)
        .fetch_optional(&w.ctx.pool)
        .await
        .unwrap()
}

issuer_test!(every_sign_in_rotates_the_session, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    w.local("local", OperatorRole::Viewer).await;

    #[derive(Clone, Copy, Debug)]
    enum How {
        Password,
        Sso,
    }
    async fn sign_in(how: How, browser: &mut Browser, app: &axum::Router, w: &World) -> Value {
        match how {
            How::Password => {
                assert_eq!(browser.password(app, "local").await.status, StatusCode::OK);
                browser.me(app).await.unwrap()
            }
            How::Sso => browser.sign_in(app, &w.issuer).await,
        }
    }

    for (first, second) in [
        (How::Password, How::Password),
        (How::Password, How::Sso),
        (How::Sso, How::Password),
        (How::Sso, How::Sso),
    ] {
        // With the old user still valid, and with it gone, when axum-login
        // keeps the old auth hash but loads no user.
        for gone in [false, true] {
            w.execute("DELETE FROM oidc_grants; DELETE FROM tower_sessions.session")
                .await;
            let mut browser = Browser::default();
            sign_in(first, &mut browser, &app, &w).await;
            let old = browser.clone();
            if gone {
                match first {
                    How::Sso => w.execute("DELETE FROM oidc_grants").await,
                    How::Password => w.execute("DELETE FROM operators").await,
                };
                assert!(browser.clone().me(&app).await.is_none());
                if matches!(first, How::Password) {
                    w.local("local", OperatorRole::Viewer).await;
                }
            }
            let case = format!("{first:?} then {second:?}, gone={gone}");
            sign_in(second, &mut browser, &app, &w).await;
            let (before, after) = (old.session().unwrap(), browser.session().unwrap());
            assert_ne!(before, after, "{case}");
            assert_eq!(stored(&w, &before).await, None, "{case}");
            assert!(old.clone().me(&app).await.is_none(), "{case}");
            // The replaced grant went with its session.
            let grants = i64::from(matches!(second, How::Sso));
            assert_eq!(w.count("oidc_grants").await, grants, "{case}");
        }
    }
});

issuer_test!(
    a_failed_or_abandoned_sign_in_leaves_the_session_alone,
    |env| {
        let w = World::new(&env).await;
        let app = w.app().await;
        w.local("local", OperatorRole::Viewer).await;
        let mut password = Browser::default();
        password.password(&app, "local").await;
        let mut directory = Browser::default();
        directory.sign_in(&app, &w.issuer).await;

        for browser in [&mut password, &mut directory] {
            let id = browser.session().unwrap();
            let me = browser.me(&app).await;
            let row = stored(&w, &id).await;
            let check = async |browser: &mut Browser, case: &str| {
                assert_eq!(browser.session().as_ref(), Some(&id), "{case}");
                assert_eq!(stored(&w, &id).await, row, "{case}");
                assert_eq!(browser.me(&app).await, me, "{case}");
            };
            // Abandoned.
            let authorize = browser.start(&app).await;
            check(browser, "abandoned").await;
            // Canceled at the issuer.
            let state = &crate::fixture::query(&authorize)["state"];
            let canceled = format!(
                "{}?state={state}&error=access_denied",
                crate::fixture::CALLBACK
            );
            let reply = browser.get(&app, &canceled).await;
            assert_eq!(reply.sso_error(), "provider_error");
            check(browser, "canceled").await;
            // Refused after the whole exchange.
            w.user("user-1", &["other"]);
            assert_eq!(
                browser.attempt(&app, &w.issuer).await.sso_error(),
                "no_role"
            );
            check(browser, "no role").await;
            w.issuer.behavior().corrupt_signature = true;
            let reply = browser.attempt(&app, &w.issuer).await;
            assert_eq!(reply.sso_error(), "invalid_response");
            check(browser, "bad signature").await;
            w.issuer.behavior().corrupt_signature = false;
            // The grant cannot be stored, the last step before rotation.
            w.user("user-1", &["viewers"]);
            w.execute(
            "ALTER TABLE oidc_grants ADD CONSTRAINT refuse CHECK (created_at IS NULL) NOT VALID",
        )
        .await;
            let reply = browser.attempt(&app, &w.issuer).await;
            assert_eq!(reply.sso_error(), "internal_error");
            w.execute("ALTER TABLE oidc_grants DROP CONSTRAINT refuse")
                .await;
            check(browser, "grant refused").await;
        }
    }
);

issuer_test!(logout_ends_one_session_and_its_resolved_grant, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let (mut laptop, mut phone) = (Browser::default(), Browser::default());
    laptop.sign_in(&app, &w.issuer).await;
    phone.sign_in(&app, &w.issuer).await;
    let old = laptop.clone();
    w.execute("CREATE TABLE copy AS SELECT * FROM tower_sessions.session")
        .await;
    assert_eq!(laptop.logout(&app).await.status, StatusCode::OK);
    assert_eq!(laptop.session(), None);
    assert_eq!(stored(&w, &old.session().unwrap()).await, None);
    assert_eq!(w.count("oidc_grants").await, 1);
    assert!(phone.me(&app).await.is_some());
    // A request that saved the old session again cannot restore it.
    w.execute("INSERT INTO tower_sessions.session SELECT * FROM copy ON CONFLICT DO NOTHING")
        .await;
    assert!(stored(&w, &old.session().unwrap()).await.is_some());
    assert!(old.clone().me(&app).await.is_none());
    assert!(phone.me(&app).await.is_some());
});

issuer_test!(
    grant_lookup_failure_preserves_the_session_but_configuration_mismatch_allows_replacement,
    |env| {
        let w = World::new(&env).await;
        let app = w.app().await;
        let mut other = w.config();
        other.extra_scopes = vec!["other".into()];
        let mismatched = w.controller(other).await;
        w.local("local", OperatorRole::Admin).await;

        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Cause {
            Configuration,
            FailedLookup,
        }
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Action {
            Logout,
            Password,
        }
        for cause in [Cause::Configuration, Cause::FailedLookup] {
            for action in [Action::Logout, Action::Password] {
                let case = format!("{cause:?} {action:?}");
                let mut browser = Browser::default();
                let me = browser.sign_in(&app, &w.issuer).await;
                let old = browser.clone();
                let at = match cause {
                    Cause::Configuration => &mismatched,
                    Cause::FailedLookup => {
                        w.execute("ALTER TABLE oidc_grants RENAME TO hidden").await;
                        &app
                    }
                };
                let status = match action {
                    Action::Logout => browser.logout(at).await.status,
                    Action::Password => browser.password(at, "local").await.status,
                };
                if cause == Cause::FailedLookup {
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{case}");
                    w.execute("ALTER TABLE hidden RENAME TO oidc_grants").await;
                    assert_eq!(browser.session(), old.session(), "{case}");
                    assert_eq!(browser.me(&app).await, Some(me.clone()), "{case}");
                } else {
                    assert_eq!(status, StatusCode::OK, "{case}");
                    assert_eq!(stored(&w, &old.session().unwrap()).await, None, "{case}");
                    assert!(old.clone().me(&app).await.is_none(), "{case}");
                }
                assert_eq!(w.count("oidc_grants").await, 1, "{case}");

                let mut admin = Browser::default();
                admin.password(&mismatched, "local").await;
                let path = format!("/v1/sso-accounts/{}", me["operator_id"].as_str().unwrap());
                let reply = admin.call(&mismatched, "DELETE", &path, Value::Null).await;
                assert_eq!(reply.status, StatusCode::NO_CONTENT, "{case}");
                assert_eq!(w.count("oidc_grants").await, 0, "{case}");
            }
        }
    }
);

/// The released user type: the operator UUID and its password hash.
mod released {
    use axum_login::{AuthUser, AuthnBackend, UserId};
    use uuid::Uuid;

    #[derive(Clone, Debug)]
    pub struct User(pub Uuid, pub Vec<u8>);

    impl AuthUser for User {
        type Id = Uuid;
        fn id(&self) -> Uuid {
            self.0
        }
        fn session_auth_hash(&self) -> &[u8] {
            &self.1
        }
    }

    #[derive(Clone, Debug)]
    pub struct Backend(pub User);

    impl AuthnBackend for Backend {
        type User = User;
        type Credentials = ();
        type Error = std::convert::Infallible;
        async fn authenticate(&self, (): ()) -> Result<Option<User>, Self::Error> {
            Ok(Some(self.0.clone()))
        }
        async fn get_user(&self, id: &UserId<Self>) -> Result<Option<User>, Self::Error> {
            Ok((*id == self.0.0).then(|| self.0.clone()))
        }
    }
}

/// A browser holding a session stored exactly as v0.28.0 stores it: the same
/// libraries, PostgreSQL store and session layer, with that release's UUID ID.
pub async fn released_session(
    pool: &sqlx::PgPool,
    operator: uuid::Uuid,
    password_hash: &str,
) -> Browser {
    let backend = released::Backend(released::User(operator, password_hash.into()));
    let sessions = prefixd::auth::SessionCookie::new(true)
        .layer(tower_sessions_sqlx_store::PostgresStore::new(pool.clone()));
    let app = axum::Router::new()
        .route(
            "/login",
            axum::routing::get(async |auth: axum_login::AuthSession<released::Backend>| {
                let user = auth.authenticate(()).await.unwrap().unwrap();
                auth.login(&user).await.unwrap();
            }),
        )
        .layer(axum_login::AuthManagerLayerBuilder::new(backend, sessions).build());
    let mut browser = Browser::default();
    assert_eq!(browser.get(&app, "/login").await.status, StatusCode::OK);
    browser
}

#[tokio::test]
async fn a_session_stored_by_v0_28_0_still_works() {
    let ctx = crate::common::TestContext::new().await;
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
    let mut browser = released_session(&ctx.pool, operator.operator_id, "$argon2id$released").await;
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = prefixd::config::AuthMode::Credentials;
    let state = prefixd::AppState::new(
        settings,
        crate::common::test_inventory(),
        crate::common::test_playbooks(),
        ctx.repo.clone(),
        std::sync::Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = router(&ctx, state).await;
    let me = browser.me(&app).await.expect("the released session loads");
    assert_eq!(
        (&me["username"], &me["role"]),
        (&json!("released"), &json!("operator"))
    );
    assert_eq!(browser.get(&app, "/v1/audit").await.status, StatusCode::OK);
    // A changed password still ends it.
    sqlx::query("UPDATE operators SET password_hash = '$argon2id$changed' WHERE operator_id = $1")
        .bind(operator.operator_id)
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert!(browser.me(&app).await.is_none());
}
