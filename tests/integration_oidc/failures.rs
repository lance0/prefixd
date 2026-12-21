//! Failure codes, log stages, seeded secrets, startup checks and outages.

use std::process::Stdio;
use std::time::Duration;

use axum::http::{StatusCode, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use prefixd::config::{AuthMode, Settings};
use prefixd::domain::OperatorRole;
use serde_json::json;

use crate::common;
use crate::fixture::{Browser, LOGIN, SECRET, SECRET_ENV, World, issuer_test, leak, query, router};

issuer_test!(
    storage_session_and_request_failures_have_fixed_codes,
    |env| {
        let w = World::new(&env).await;
        let app = w.app().await;
        let check = |reply: &crate::fixture::Reply, stage: &str, reason: &str| {
            assert_eq!(reply.sso_error(), "internal_error", "{stage}");
            let failures = w.logs.failures();
            assert_eq!(failures.len(), 1, "{failures:?}");
            assert_eq!(failures[0]["stage"], stage);
            assert_eq!(failures[0]["reason"], reason);
            w.logs.clear();
            failures[0].clone()
        };
        let correlated = |reply: &crate::fixture::Reply, message: &str| {
            let id = reply.headers["x-request-id"].to_str().unwrap();
            assert!(
                w.logs
                    .text()
                    .lines()
                    .any(|line| { line.contains(message) && line.contains(id) }),
                "missing request ID {id} on {message}"
            );
        };
        // Each stage's own table is missing.
        w.execute("ALTER TABLE oidc_logins RENAME TO hidden").await;
        w.logs.clear();
        let reply = Browser::default().get(&app, LOGIN).await;
        assert_eq!(
            check(&reply, "store_login", "database")["sqlstate"],
            "42P01"
        );
        assert!(reply.headers.get(header::SET_COOKIE).is_none());
        w.execute("ALTER TABLE hidden RENAME TO oidc_logins").await;

        let mut browser = Browser::default();
        let callback = w.issuer.approve(&browser.start(&app).await);
        w.execute("ALTER TABLE oidc_logins RENAME TO hidden").await;
        w.logs.clear();
        let reply = browser.get(&app, &callback).await;
        assert_eq!(
            check(&reply, "claim_login", "database")["sqlstate"],
            "42P01"
        );
        w.execute("ALTER TABLE hidden RENAME TO oidc_logins").await;

        // A callback that matches no pending sign-in never reaches the
        // session store, but its handler failure still carries the ID.
        w.logs.clear();
        let reply = Browser::default()
            .get(
                &app,
                "/v1/auth/oidc/callback?state=seed-state&code=seed-code",
            )
            .await;
        assert_eq!(reply.sso_error(), "login_expired");
        correlated(&reply, "SSO sign-in failed");
        w.logs.clear();

        w.execute("ALTER TABLE oidc_grants RENAME TO hidden").await;
        w.logs.clear();
        let reply = Browser::default().attempt(&app, &w.issuer).await;
        assert_eq!(check(&reply, "grant", "database")["sqlstate"], "42P01");
        assert_eq!(w.count("oidc_identities").await, 0, "rolled back together");
        w.execute("ALTER TABLE hidden RENAME TO oidc_grants").await;

        // The session store fails inside the handler, then outside it: with a
        // session cookie, the layer fails before the handler runs.
        w.execute("ALTER TABLE tower_sessions.session RENAME TO hidden")
            .await;
        w.logs.clear();
        let reply = Browser::default().attempt(&app, &w.issuer).await;
        check(&reply, "session", "session_store");
        let mut browser = Browser::default();
        let callback = w.issuer.approve(&browser.start(&app).await);
        let id = tower_sessions::session::Id::default().to_string();
        browser.cookies.insert("id".into(), id);
        w.logs.clear();
        let reply = browser.get(&app, &callback).await;
        correlated(&reply, "SSO sign-in failed");
        assert_eq!(check(&reply, "request", "http_status")["http_status"], 503);
        assert_eq!(
            reply.headers["x-frame-options"], "DENY",
            "other headers are kept"
        );
        assert!(
            reply
                .headers
                .get(header::CONTENT_LENGTH)
                .is_none_or(|v| v == "0")
        );
        // Every other route keeps its own failure.
        assert_eq!(
            browser.get(&app, "/v1/auth/me").await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        w.execute("ALTER TABLE tower_sessions.hidden RENAME TO session")
            .await;

        // Allow session rotation, but fail the middleware's final write of the
        // signed-in session. The earlier pre-handler 503 must not mask either one.
        w.execute(
            "ALTER TABLE tower_sessions.session ADD CONSTRAINT reject_sign_in
                   CHECK (position('prefixd.signed_in_at'::bytea in data) = 0) NOT VALID",
        )
        .await;
        for _ in 0..2 {
            w.logs.clear();
            let reply = Browser::default().attempt(&app, &w.issuer).await;
            assert!(!w.logs.text().contains("SSO sign-in succeeded"));
            correlated(&reply, "SSO sign-in failed");
            assert_eq!(
                check(&reply, "session", "session_store")["http_status"],
                500
            );
        }
        w.execute("ALTER TABLE tower_sessions.session DROP CONSTRAINT reject_sign_in")
            .await;
        let mut recovered = Browser::default();
        let reply = recovered.attempt(&app, &w.issuer).await;
        assert_eq!(reply.location(), "/");
        correlated(&reply, "SSO sign-in succeeded");
        assert!(recovered.me(&app).await.is_some());

        // Startup refuses a missing secret. If one is missing anyway, so does this.
        let mut config = w.config();
        config.client_secret_env = "PREFIXD_OIDC_TEST_UNSET".into();
        let unset = w.controller(config).await;
        w.logs.clear();
        let reply = Browser::default().get(&unset, LOGIN).await;
        check(&reply, "configuration", "client_secret");
    }
);

issuer_test!(account_audit_failure_cannot_grant_access, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    w.user("audit-subject", &["admins"]);
    let mut browser = Browser::default();
    let reject = "ALTER TABLE audit_log ADD CONSTRAINT reject_activation \
                  CHECK (action NOT IN ('sso_account.create', 'sso_account.restore')) NOT VALID";
    let allow = "ALTER TABLE audit_log DROP CONSTRAINT reject_activation";
    w.execute(reject).await;
    let reply = browser.attempt(&app, &w.issuer).await;
    assert_eq!(reply.sso_error(), "internal_error");
    assert!(browser.me(&app).await.is_none());
    assert_eq!(w.count("oidc_identities").await, 0);
    assert_eq!(w.count("oidc_grants").await, 0);

    w.execute(allow).await;
    let me = browser.sign_in(&app, &w.issuer).await;
    let id = me["operator_id"].as_str().unwrap().parse().unwrap();
    w.execute(reject).await;
    // No account transition, so a normal sign-in needs no activation row.
    assert_eq!(
        browser.sign_in(&app, &w.issuer).await["operator_id"],
        me["operator_id"]
    );
    assert!(w.ctx.repo.delete_sso_account(id, "admin").await.unwrap());
    let state = || async {
        sqlx::query_scalar::<_, String>("SELECT row_to_json(i)::text FROM oidc_identities i")
            .fetch_one(&w.ctx.pool)
            .await
            .unwrap()
    };
    let deleted = state().await;
    let mut retry = Browser::default();
    let reply = retry.attempt(&app, &w.issuer).await;
    assert_eq!(reply.sso_error(), "internal_error");
    assert!(retry.me(&app).await.is_none());
    assert_eq!(state().await, deleted);
    assert_eq!(w.count("oidc_grants").await, 0);
    w.execute(allow).await;
    assert_eq!(
        retry.sign_in(&app, &w.issuer).await["operator_id"],
        me["operator_id"]
    );
});

issuer_test!(a_rate_limited_sign_in_returns_to_the_login_page, |env| {
    let w = World::new(&env).await;
    let state = w.state(w.config());
    let mut settings = state.settings.clone();
    settings.http.rate_limit.events_per_second = 1;
    settings.http.rate_limit.burst = 1;
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        w.ctx.repo.clone(),
        std::sync::Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = router(&w.ctx, state).await;
    let mut browser = Browser::default();
    // Both requests arrive together, so the single token serves only one.
    let mut other = Browser::default();
    let (one, two) = tokio::join!(browser.get(&app, LOGIN), other.get(&app, LOGIN));
    let limited = [&one, &two]
        .into_iter()
        .filter(|reply| reply.location() == "/login?sso_error=rate_limited")
        .count();
    assert_eq!(limited, 1, "{one:?} {two:?}");
    let failures = w.logs.failures();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["stage"], "request");
    assert_eq!(failures[0]["reason"], "rate_limited");
});

issuer_test!(a_websocket_does_not_hold_the_request_span, |env| {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let w = World::new(&env).await;
    w.local("ws-user", OperatorRole::Admin).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    assert_eq!(
        browser.password(&app, "ws-user").await.status,
        StatusCode::OK
    );
    let cookie = browser.session().unwrap();
    w.logs.clear();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let served = app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!(
                "GET /v1/ws/feed HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 X-Request-Id: seed-ws-lifetime\r\nCookie: id={cookie}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    drop(stream);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !w.logs.text().contains("WebSocket connection closed") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the WebSocket connection never closed");
    server.abort();
    let _ = server.await;

    let text = w.logs.text();
    let line = |message: &str| {
        text.lines()
            .find(|line| line.contains(message))
            .unwrap_or_else(|| panic!("no {message}: {text}"))
            .to_owned()
    };
    assert!(
        line("WebSocket connection established").contains("seed-ws-lifetime"),
        "the handshake is outside the request span"
    );
    assert!(
        !line("WebSocket connection closed").contains("seed-ws-lifetime"),
        "the connection kept the request span"
    );
});

issuer_test!(no_seeded_secret_reaches_logs_or_responses, |env| {
    let w = World::new(&env).await;
    let state = w.state(w.config());
    let app = router(&w.ctx, state.clone()).await;
    w.local("local", OperatorRole::Admin).await;
    w.issuer.behavior().claims = json!({
        "preferred_username": "seed-display-name-12", "groups": ["admins"],
    });
    w.logs.clear();

    let mut secrets = vec![
        SECRET.to_owned(),
        STANDARD.encode(format!("{}:{SECRET}", crate::fixture::CLIENT)),
        "seed-access-token-91ac".into(),
        "seed-refresh-token-3d20".into(),
        crate::fixture::PASSWORD.into(),
    ];
    let mut replies = Vec::new();
    let mut browser = Browser::default();
    // Over a local session, then over a directory one, then each kind of
    // refusal. Collect every value the flow creates.
    replies.push(browser.password(&app, "local").await);
    for step in 0..5 {
        secrets.extend(browser.session());
        match step {
            2 => w.issuer.behavior().corrupt_signature = true,
            3 => {
                w.issuer.behavior().corrupt_signature = false;
                w.issuer.behavior().claims = json!({"name": ["seed-claim-text-13"]});
            }
            4 => {
                w.issuer.behavior().token_body =
                    Some("{\"access_token\": \"seed-body-text-14\"".into());
            }
            _ => (),
        }
        let authorize = browser.start(&app).await;
        let query = query(&authorize);
        let callback = w.issuer.approve(&authorize);
        secrets.extend([query["state"].clone(), query["nonce"].clone()]);
        secrets.push(callback.split_once("&code=").unwrap().1.to_owned());
        secrets.extend(browser.cookies.values().cloned());
        // Protocol use: only the authorization URL carries state and nonce.
        replies.push(browser.get(&app, &callback).await);
        let request = w.issuer.behavior().token_requests.pop().unwrap();
        secrets.push(request["code_verifier"].clone());
        replies.push(browser.get(&app, "/v1/auth/me").await);
    }
    for path in [
        "/v1/operators",
        "/v1/sso-accounts",
        "/v1/audit",
        "/v1/config/settings",
        "/v1/health",
        "/v1/health/detail",
        "/openapi.json",
        "/metrics",
    ] {
        let reply = browser.get(&app, path).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        replies.push(reply);
    }
    // A WebSocket, its broadcast and its close.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let served = app.clone();
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "GET /v1/ws/feed HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: id={}\r\n\r\n",
            browser.session().unwrap()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = [0; 12];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 101");
        // The callback again, this time through a real connection.
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "GET /v1/auth/oidc/callback?state=seed-raw-state-15&code=seed-raw-code-16 HTTP/1.1\r\n\
             Host: {address}\r\nCookie: __Host-prefixd-oidc=seed-raw-cookie-17\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        assert!(reply.contains("/login?sso_error=login_expired"), "{reply}");
        assert!(!reply.contains("seed-raw"), "{reply}");
    }
    replies.push(browser.logout(&app).await);

    tracing::trace!("seed-control-18");
    let logs = w.logs.text();
    secrets.extend(
        [
            "seed-code-",
            "seed-claim-text-13",
            "seed-body-text-14",
            "seed-raw-state-15",
            "seed-raw-code-16",
            "seed-raw-cookie-17",
            // Never logged, although it is not a credential.
            "seed-display-name-12",
        ]
        .map(String::from),
    );
    assert!(
        logs.contains("seed-control-18"),
        "control: trace is captured"
    );
    for target in [
        "axum_login",
        "tower_sessions",
        "reqwest",
        "rustls",
        "sqlx",
        "h2",
    ] {
        assert!(
            logs.contains(&format!("\"target\":\"{target}")),
            "{target} logged nothing"
        );
    }
    for secret in &secrets {
        assert!(secret.len() >= 10, "too short to search for: {secret}");
        if let Some(line) = leak(&logs, secret) {
            panic!("{secret} was logged: {line}");
        }
    }
    let session_cookies: Vec<_> = secrets.iter().filter(|s| s.len() == 22).collect();
    for reply in &replies {
        for secret in &secrets {
            let allowed = secret == "seed-display-name-12" || session_cookies.contains(&secret);
            assert!(
                allowed || !reply.body.contains(secret),
                "{secret}: {reply:?}"
            );
            if !allowed {
                assert!(
                    !format!("{:?}", reply.headers).contains(secret),
                    "{reply:?}"
                );
            }
        }
        for session in &session_cookies {
            assert!(!reply.body.contains(*session), "{reply:?}");
        }
    }
});

issuer_test!(local_sign_in_works_while_the_issuer_is_down, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    w.local("local", OperatorRole::Admin).await;
    let mut sso = Browser::default();
    sso.sign_in(&app, &w.issuer).await;

    // Nothing listens here once the listener is dropped.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = w.config();
    config.issuer = format!("https://{}", closed.local_addr().unwrap());
    drop(closed);
    let down = w.controller(config).await;
    let mut browser = Browser::default();
    w.logs.clear();
    let reply = browser.get(&down, LOGIN).await;
    assert_eq!(reply.sso_error(), "provider_unavailable");
    assert_eq!(w.logs.failures()[0]["reason"], "connect");
    assert_eq!(
        browser.password(&down, "local").await.status,
        StatusCode::OK
    );
    assert_eq!(browser.me(&down).await.unwrap()["role"], "admin");
    assert_eq!(
        browser.get(&down, "/v1/operators").await.status,
        StatusCode::OK
    );

    // The issuer fails for the first controller too. Its grants still work.
    let fault = crate::fixture::Fault::Status(503, String::new());
    w.issuer.behavior().faults.insert("discovery", fault);
    assert_eq!(
        Browser::default().get(&app, LOGIN).await.sso_error(),
        "provider_unavailable"
    );
    assert!(sso.me(&app).await.is_some());
    assert_eq!(browser.password(&app, "local").await.status, StatusCode::OK);
});

fn oidc_settings(issuer: &str) -> Settings {
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    settings.http.auth.oidc = Some(
        serde_json::from_value(json!({
            "issuer": issuer,
            "client_id": "prefixd",
            "client_secret_env": SECRET_ENV,
            "redirect_uri": "https://prefixd.example.org/api/prefixd/v1/auth/oidc/callback",
            "role_claim": "groups",
            "role_mappings": {"admins": "admin"},
        }))
        .unwrap(),
    );
    settings
}

fn write(directory: &std::path::Path, settings: &Settings) {
    for (name, yaml) in [
        ("prefixd.yaml", serde_saphyr::to_string(settings).unwrap()),
        (
            "inventory.yaml",
            serde_saphyr::to_string(&common::test_inventory()).unwrap(),
        ),
        (
            "playbooks.yaml",
            serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
        ),
    ] {
        common::write_yaml(directory, name, &yaml);
    }
}

#[tokio::test]
async fn a_missing_secret_fails_check_and_startup_without_contacting_the_issuer() {
    use std::os::unix::ffi::OsStrExt;
    let issuer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let database = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let database_url = format!("postgres://u:p@{}/d", database.local_addr().unwrap());
    let directory = tempfile::tempdir().unwrap();
    let url = format!("https://{}", issuer.local_addr().unwrap());
    write(directory.path(), &oidc_settings(&url));
    let command = |check: bool, secret: Option<&std::ffi::OsStr>| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"));
        if check {
            command.arg("--check");
        }
        command
            .arg("--config")
            .arg(directory.path())
            .env("DATABASE_URL", &database_url)
            .env_remove(SECRET_ENV)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        if let Some(secret) = secret {
            command.env(SECRET_ENV, secret);
        }
        command
    };
    let not_utf8 = std::ffi::OsStr::from_bytes(b"seed-\xff-secret");
    for secret in [
        None,
        Some("".as_ref()),
        Some(" \t".as_ref()),
        Some(not_utf8),
    ] {
        for check in [true, false] {
            let output = tokio::select! {
                output = tokio::time::timeout(
                    Duration::from_secs(20), command(check, secret).output()
                ) => output.expect("refuses promptly").unwrap(),
                _ = issuer.accept() => panic!("contacted the issuer"),
                _ = database.accept() => panic!("reached the database"),
            };
            assert!(!output.status.success(), "check={check} {secret:?}");
            let text = String::from_utf8_lossy(&output.stderr).into_owned()
                + &String::from_utf8_lossy(&output.stdout);
            assert!(text.contains("http.auth.oidc.client_secret_env"), "{text}");
            assert!(text.contains(SECRET_ENV), "{text}");
            assert!(!text.contains("seed-"), "{text}");
        }
    }
    // With the secret, the check passes and startup goes on to the database.
    // Neither contacts the issuer.
    let output = tokio::select! {
        output = command(true, Some(SECRET.as_ref())).output() => output.unwrap(),
        _ = issuer.accept() => panic!("the check contacted the issuer"),
    };
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{text}");
    assert!(!text.contains(SECRET));
    let mut child = command(false, Some(SECRET.as_ref()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    tokio::select! {
        connected = tokio::time::timeout(Duration::from_secs(20), database.accept()) => {
            connected.expect("startup reaches the database").unwrap();
        }
        _ = issuer.accept() => panic!("startup contacted the issuer"),
    }
    child.kill().await.unwrap();
}

#[tokio::test]
async fn a_redirect_uri_with_a_trailing_slash_fails_check_and_startup() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = oidc_settings("https://sso.example.org");
    settings.http.auth.oidc.as_mut().unwrap().redirect_uri =
        "https://prefixd.example.org/v1/auth/oidc/callback/".into();
    write(directory.path(), &settings);
    for check in [true, false] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"));
        if check {
            command.arg("--check");
        }
        command
            .arg("--config")
            .arg(directory.path())
            .env("DATABASE_URL", "postgres://u:p@127.0.0.1:1/d")
            .env(SECRET_ENV, SECRET)
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(20), command.output())
            .await
            .expect("refuses promptly")
            .unwrap();
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "check={check}: {text}");
        assert!(
            text.contains("http.auth.oidc.redirect_uri"),
            "check={check}: {text}"
        );
    }
}

#[test]
fn each_invalid_setting_is_refused_by_name() {
    let directory = tempfile::tempdir().unwrap();
    let load = |settings: &Settings| {
        write(directory.path(), settings);
        Settings::load(directory.path().join("prefixd.yaml")).map_err(|error| error.to_string())
    };
    let valid = oidc_settings("https://sso.example.org/realms/network");
    let loaded = load(&valid).unwrap().http.auth.oidc.unwrap();
    assert_eq!(loaded.max_session_seconds, 28_800, "the default");

    let refused = |key: &str, change: &dyn Fn(&mut Settings)| {
        let mut settings = valid.clone();
        change(&mut settings);
        let error = load(&settings).expect_err(key);
        assert!(error.contains(key), "{key}: {error}");
        assert!(!error.contains("seed-value"), "{error}");
    };
    macro_rules! oidc {
        ($key:literal, $field:ident = $value:expr) => {
            refused(concat!("http.auth.oidc.", $key), &|settings| {
                settings.http.auth.oidc.as_mut().unwrap().$field = $value;
            })
        };
    }
    for url in [
        "http://sso.example.org",
        "https://seed-value:seed-value@sso.example.org",
        "https://sso.example.org?seed-value",
        "https://sso.example.org#seed-value",
        "seed-value",
    ] {
        oidc!("issuer", issuer = url.into());
        oidc!("redirect_uri", redirect_uri = url.into());
    }
    // The path must end exactly in the callback route, as configured and as
    // parsed. Tabs and line breaks are removed by parsing.
    for url in [
        "https://prefixd.example.org",
        "https://prefixd.example.org/v1/auth/oidc/callback/",
        "https://prefixd.example.org/v1/auth/oidc/callback/more",
        "https://prefixd.example.org/v1/auth/oidc/callback\t",
        "https://prefixd.example.org/v1/auth/oidc/callback/.",
        "https://prefixd.example.org/v1/auth/oidc/Callback",
        "https://prefixd.example.org/v1/auth/oidc\\callback",
        "https://prefixd.example.org/x-v1/auth/oidc/callback",
        // Ends in the route as text, but `v1` is parsed as the host.
        "https:///v1/auth/oidc/callback",
    ] {
        oidc!("redirect_uri", redirect_uri = url.into());
    }
    for url in [
        "https://prefixd.example.org/v1/auth/oidc/callback",
        "https://prefixd.example.org:8443/api/prefixd/v1/auth/oidc/callback",
    ] {
        let mut settings = valid.clone();
        settings.http.auth.oidc.as_mut().unwrap().redirect_uri = url.into();
        load(&settings).expect(url);
    }
    let long = |length: usize| {
        let base = "https://sso.example.org/";
        format!("{base}{}", "a".repeat(length - base.len()))
    };
    oidc!("issuer", issuer = long(1025));
    oidc!("client_id", client_id = " ".into());
    oidc!("client_secret_env", client_secret_env = "".into());
    oidc!("client_secret_env", client_secret_env = "seed-value".into());
    oidc!("role_claim", role_claim = "".into());
    oidc!("role_mappings", role_mappings = Default::default());
    oidc!(
        "role_mappings",
        role_mappings = [(" ".into(), OperatorRole::Admin)].into()
    );
    for limit in [0, 299, 86_401, u32::MAX] {
        oidc!("max_session_seconds", max_session_seconds = limit);
    }
    refused("credentials", &|settings| {
        settings.http.auth.mode = AuthMode::None
    });
    refused("secure_cookies", &|settings| {
        settings.http.secure_cookies = Some(false)
    });

    let mut settings = valid.clone();
    settings.http.auth.oidc.as_mut().unwrap().issuer = long(1024);
    load(&settings).unwrap();
    for limit in [300, 86_400] {
        let mut settings = valid.clone();
        settings
            .http
            .auth
            .oidc
            .as_mut()
            .unwrap()
            .max_session_seconds = limit;
        load(&settings).unwrap();
    }
}
