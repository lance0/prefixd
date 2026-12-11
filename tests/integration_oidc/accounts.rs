//! Directory accounts, audit actors, caller checks and authentication modes.

use axum::Router;
use axum::http::StatusCode;
use prefixd::config::AuthMode;
use prefixd::domain::{OperatorRole, TokenScope};
use serde_json::{Value, json};

use crate::common::{self, TestContext};
use crate::fixture::{Browser, CALLBACK, Fault, LOGIN, Reply, World, issuer_test, router};

async fn token(app: &Router, secret: &str, method: &str, uri: &str) -> StatusCode {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {secret}"))
        .body(axum::body::Body::empty())
        .unwrap();
    Browser::default().send(app, request).await.status
}

issuer_test!(only_an_admin_session_manages_directory_accounts, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut target = Browser::default();
    w.user("target", &["viewers"]);
    let id = target.sign_in(&app, &w.issuer).await["operator_id"].clone();
    let one = format!("/v1/sso-accounts/{}", id.as_str().unwrap());
    let routes = [("GET", "/v1/sso-accounts"), ("DELETE", one.as_str())];

    for (method, uri) in routes {
        let reply = Browser::default()
            .call(&app, method, uri, Value::Null)
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method}");
        for (index, (scope, source)) in [
            (TokenScope::Ingest, Some("fastnetmon")),
            (TokenScope::Operator, None),
            (TokenScope::Admin, None),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("{}-{index}", method.to_lowercase());
            let secret = common::mint_token(w.ctx.repo.as_ref(), &name, scope, source).await;
            let status = token(&app, &secret, method, uri).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {scope:?}");
            if scope == TokenScope::Admin {
                let operators = token(&app, &secret, "GET", "/v1/operators").await;
                assert_eq!(operators, StatusCode::OK, "control: the token works");
            }
        }
    }
    for role in [OperatorRole::Viewer, OperatorRole::Operator] {
        w.local(&role.to_string(), role.clone()).await;
        let mut local = Browser::default();
        local.password(&app, &role.to_string()).await;
        w.user(&role.to_string(), &[&format!("{role}s")]);
        let mut sso = Browser::default();
        assert_eq!(sso.sign_in(&app, &w.issuer).await["role"], role.to_string());
        for browser in [&mut local, &mut sso] {
            for (method, uri) in routes {
                let reply = browser.call(&app, method, uri, Value::Null).await;
                assert_eq!(reply.status, StatusCode::FORBIDDEN, "{role} {method}");
            }
        }
    }
    assert!(
        target.me(&app).await.is_some(),
        "a refused delete did nothing"
    );

    // Local and directory Admins can.
    w.local("admin", OperatorRole::Admin).await;
    let mut local = Browser::default();
    local.password(&app, "admin").await;
    let listed = local.get(&app, "/v1/sso-accounts").await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json()["count"], 3);
    w.user("sso-admin", &["admins"]);
    let mut sso = Browser::default();
    sso.sign_in(&app, &w.issuer).await;
    let reply = sso.call(&app, "DELETE", &one, Value::Null).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(target.me(&app).await.is_none());

    // A directory Admin cannot remove the last local one.
    let operators = sso.get(&app, "/v1/operators").await.json();
    let admin = operators["operators"]
        .as_array()
        .unwrap()
        .iter()
        .find(|operator| operator["username"] == "admin")
        .unwrap()["operator_id"]
        .as_str()
        .unwrap();
    let uri = format!("/v1/operators/{admin}");
    let reply = sso.call(&app, "DELETE", &uri, Value::Null).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert!(local.me(&app).await.is_some());
});

issuer_test!(deletion_ends_every_grant_and_the_actor_outlives_it, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut other = w.config();
    other.max_session_seconds = 600;
    let pop_b = w.controller(other).await;
    w.local("root", OperatorRole::Admin).await;
    let mut root = Browser::default();
    root.password(&app, "root").await;

    let name = |name: &str| {
        w.issuer.behavior().claims =
            json!({"sub": "ann", "preferred_username": name, "groups": ["admins"]});
    };
    name("ann");
    let (mut laptop, mut phone, mut remote) =
        (Browser::default(), Browser::default(), Browser::default());
    let me = laptop.sign_in(&app, &w.issuer).await;
    phone.sign_in(&app, &w.issuer).await;
    remote.sign_in(&pop_b, &w.issuer).await;
    let (id, actor) = (
        me["operator_id"].as_str().unwrap().to_owned(),
        me["username"].as_str().unwrap().to_owned(),
    );
    assert_eq!((actor.len(), &actor), (41, &format!("oidc:{id}")));

    // Preferences, a token, a local account and an audited change.
    let prefs = json!({"muted_events": ["mitigation.created"]});
    let reply = laptop.call(&app, "PUT", "/v1/preferences", prefs).await;
    assert_eq!(reply.status, StatusCode::OK);
    let reply = laptop.get(&app, "/v1/preferences").await.json();
    assert_eq!(reply["muted_events"], json!(["mitigation.created"]));
    let created = laptop
        .call(
            &app,
            "POST",
            "/v1/tokens",
            json!({"name": "made-by-sso", "scope": "operator"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let secret = created.json()["token"].as_str().unwrap().to_owned();
    assert_eq!(created.json()["created_by"], actor);
    let body = json!({"username": "made", "password": "a-long-password", "role": "viewer"});
    let reply = laptop.call(&app, "POST", "/v1/operators", body).await;
    assert_eq!(reply.json()["created_by"], actor);
    let body = json!({"prefix": "198.51.100.0/24", "reason": "test"});
    let reply = laptop.call(&app, "POST", "/v1/safelist", body).await;
    assert!(reply.status.is_success(), "{reply:?}");

    let uri = format!("/v1/sso-accounts/{id}");
    let own = laptop.call(&app, "DELETE", &uri, Value::Null).await;
    assert_eq!(own.status, StatusCode::BAD_REQUEST);
    assert_eq!(w.count("oidc_grants").await, 3);
    let deleted = root.call(&app, "DELETE", &uri, Value::Null).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(w.count("oidc_grants").await, 0);
    assert_eq!(w.count("notification_preferences").await, 0);
    for (browser, at) in [
        (&mut laptop, &app),
        (&mut phone, &app),
        (&mut remote, &pop_b),
    ] {
        assert!(browser.me(at).await.is_none());
    }
    for uri in [
        uri.clone(),
        format!("/v1/sso-accounts/{}", uuid::Uuid::new_v4()),
    ] {
        let again = root.call(&app, "DELETE", &uri, Value::Null).await;
        assert_eq!(again.status, StatusCode::NOT_FOUND);
    }

    // The account is still listed, and its token and audit rows still name it.
    let listed = root.get(&app, "/v1/sso-accounts").await.json();
    let account = &listed["accounts"][0];
    assert_eq!(listed["count"], 1);
    assert_eq!(account["account_id"], id);
    assert_eq!(account["actor"], actor);
    assert_eq!(account["issuer"], w.issuer.url);
    assert_eq!(account["subject"], "ann");
    assert_eq!(account["display_name"], "ann");
    assert!(account["deleted_at"].is_string());
    let first_login = account["first_login_at"].clone();
    assert_eq!(
        token(&app, &secret, "GET", "/v1/mitigations").await,
        StatusCode::OK
    );
    let audit = root.get(&app, "/v1/audit").await.json();
    let entries = audit["entries"].as_array().or(audit.as_array()).unwrap();
    assert!(entries.iter().any(|entry| entry["actor_id"] == actor));

    // Deletion is not a ban. The same person gets the same actor back, with
    // the new name and none of the old preferences.
    name("ann.renamed");
    let again = laptop.sign_in(&app, &w.issuer).await;
    assert_eq!(again["username"], actor);
    assert_eq!(again["display_name"], "ann.renamed");
    let listed = root.get(&app, "/v1/sso-accounts").await.json();
    let account = &listed["accounts"][0];
    assert_eq!(listed["count"], 1);
    assert_eq!(account["display_name"], "ann.renamed");
    assert_eq!(account["first_login_at"], first_login);
    assert_eq!(account["deleted_at"], Value::Null);
    let prefs = laptop.get(&app, "/v1/preferences").await.json();
    assert_eq!(prefs["muted_events"], json!([]));
    let audit = root.get(&app, "/v1/audit").await.body;
    assert!(!audit.contains("ann.renamed") && !audit.contains("\"ann\""));
    // Another issuer or subject is another account.
    w.user("bob", &["viewers"]);
    let bob = phone.sign_in(&app, &w.issuer).await;
    assert_ne!(bob["username"], actor);
});

issuer_test!(
    a_standby_accepts_sign_ins_but_refuses_account_deletion,
    |env| {
        let w = World::new(&env).await;
        let fence = std::sync::Arc::new(prefixd::fence::ControllerFence::new(false));
        let state = w.state(w.config()).with_fence(fence).unwrap();
        let app = router(&w.ctx, state).await;
        w.local("local", OperatorRole::Admin).await;

        let (mut sso, mut local) = (Browser::default(), Browser::default());
        let me = sso.sign_in(&app, &w.issuer).await;
        assert_eq!(local.password(&app, "local").await.status, StatusCode::OK);
        assert_eq!(
            local.get(&app, "/v1/sso-accounts").await.status,
            StatusCode::OK
        );
        let uri = format!("/v1/sso-accounts/{}", me["operator_id"].as_str().unwrap());
        let refused = local.call(&app, "DELETE", &uri, Value::Null).await;
        assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(sso.me(&app).await.is_some());
        // Signing out is not an API write either.
        let mut other = Browser::default();
        other.sign_in(&app, &w.issuer).await;
        assert_eq!(other.logout(&app).await.status, StatusCode::OK);
        assert!(other.me(&app).await.is_none());

        // The same request works on an active controller with the same database.
        let active = w.app().await;
        let deleted = local.call(&active, "DELETE", &uri, Value::Null).await;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT);
        assert!(sso.me(&app).await.is_none());
    }
);

#[tokio::test]
async fn every_mode_without_oidc_refuses_the_sign_in_and_account_routes() {
    let ctx = TestContext::new().await;
    for (mode, accounts) in [
        (AuthMode::None, StatusCode::FORBIDDEN),
        (AuthMode::Mtls, StatusCode::FORBIDDEN),
        (AuthMode::Credentials, StatusCode::UNAUTHORIZED),
    ] {
        let mut settings = ctx.state.settings.clone();
        settings.http.auth.mode = mode;
        if mode == AuthMode::Mtls {
            let path = || "fixture.pem".to_owned();
            settings.http.tls = Some(prefixd::config::TlsConfig {
                cert_path: path(),
                key_path: path(),
                ca_path: Some(path()),
            });
        }
        let state = prefixd::AppState::new(
            settings,
            common::test_inventory(),
            common::test_playbooks(),
            ctx.repo.clone(),
            std::sync::Arc::new(prefixd::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = router(&ctx, state).await;
        let mut browser = Browser::default();
        for uri in [LOGIN, CALLBACK, &format!("{CALLBACK}?state=a&code=b")] {
            let reply = browser.get(&app, uri).await;
            assert_eq!(reply.sso_error(), "not_enabled", "{mode:?} {uri}");
            assert!(browser.cookies.is_empty());
        }
        let one = format!("/v1/sso-accounts/{}", uuid::Uuid::new_v4());
        for (method, uri) in [("GET", "/v1/sso-accounts"), ("DELETE", one.as_str())] {
            let status = browser.call(&app, method, uri, Value::Null).await.status;
            assert_eq!(status, accounts, "{mode:?} {method}");
        }
        let health = browser.get(&app, "/v1/health").await.json();
        assert!(health.get("oidc_enabled").is_none(), "{mode:?}");
        assert_eq!(sso_words(&health.to_string()), Vec::<String>::new());
        if mode == AuthMode::None {
            let settings = browser.get(&app, "/v1/config/settings").await;
            assert_eq!(settings.status, StatusCode::OK);
            let text = settings.json().to_string();
            assert_eq!(sso_words(&text), Vec::<String>::new(), "{text}");
        }
    }

    // The control: with an `oidc` block, health reports it and the scan sees it.
    let mut settings = ctx.state.settings.clone();
    settings.http.auth.mode = AuthMode::Credentials;
    settings.http.auth.oidc = Some(prefixd::config::OidcConfig {
        issuer: "https://sso.example.org/realms/network".into(),
        client_id: "prefixd".into(),
        client_secret_env: "PREFIXD_OIDC_SECRET".into(),
        redirect_uri: "https://prefixd.example.org/v1/auth/oidc/callback".into(),
        extra_scopes: vec![],
        role_claim: "groups".into(),
        role_mappings: [("admins".into(), OperatorRole::Admin)].into(),
        max_session_seconds: 28_800,
    });
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        ctx.repo.clone(),
        std::sync::Arc::new(prefixd::bgp::MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = router(&ctx, state).await;
    let health = Browser::default().get(&app, "/v1/health").await.json();
    assert_eq!(health["oidc_enabled"], true);
    assert_eq!(sso_words(&health.to_string()), ["oidc"]);
}

/// Whole words that name single sign-on, in lowercase.
fn sso_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .filter(|word| ["oidc", "sso", "openid"].contains(&word.as_str()))
        .collect()
}

// The fixture issuer keeps sending the same groups, like an issuer that fixed
// them when it issued the code, before the group was removed.
issuer_test!(an_old_sign_in_cannot_restore_a_deleted_account, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    w.local("root", OperatorRole::Admin).await;
    let mut root = Browser::default();
    root.password(&app, "root").await;
    w.user("ann", &["admins"]);
    let mut ann = Browser::default();
    let account = ann.sign_in(&app, &w.issuer).await["operator_id"].clone();
    let path = format!("/v1/sso-accounts/{}", account.as_str().unwrap());

    // Approved before the deletion, not sent back yet.
    let (mut held, mut older) = (Browser::default(), Browser::default());
    let held_callback = w.issuer.approve(&held.start(&app).await);
    let older_callback = w.issuer.approve(&older.start(&app).await);
    // Claimed before the deletion, and still waiting for the issuer.
    let mut claimed = Browser::default();
    let claimed_callback = w.issuer.approve(&claimed.start(&app).await);
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    w.issuer.behavior().hits.clear();
    w.issuer
        .behavior()
        .faults
        .insert("token", Fault::Gate(gate.clone()));
    let finishing = {
        let app = app.clone();
        tokio::spawn(async move {
            let reply = claimed.get(&app, &claimed_callback).await;
            (claimed, reply)
        })
    };
    w.issuer.received("token", 1).await;
    w.issuer.behavior().faults.clear();

    let reply = root.call(&app, "DELETE", &path, Value::Null).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{reply:?}");
    w.logs.clear();
    gate.add_permits(1);
    let (mut claimed, reply) = finishing.await.unwrap();
    let refused = async |case: &str, browser: &mut Browser, reply: &Reply| {
        assert_eq!(reply.sso_error(), "login_expired", "{case}");
        let failures = w.logs.failures();
        assert_eq!(failures.len(), 1, "{case}: {failures:?}");
        assert_eq!(failures[0]["stage"], "grant", "{case}");
        assert_eq!(failures[0]["reason"], "account_deleted", "{case}");
        assert!(browser.me(&app).await.is_none(), "{case}");
        w.logs.clear();
    };
    refused("claimed", &mut claimed, &reply).await;
    let reply = held.get(&app, &held_callback).await;
    refused("held", &mut held, &reply).await;
    assert_eq!(w.count("oidc_grants").await, 0);
    let listed = root.get(&app, "/v1/sso-accounts").await.json();
    assert!(listed["accounts"][0]["deleted_at"].is_string(), "{listed}");

    // A sign-in that starts after the deletion works, and keeps the same ID.
    let mut newer = Browser::default();
    assert_eq!(newer.sign_in(&app, &w.issuer).await["operator_id"], account);
    // It does not make an older sign-in work again.
    w.logs.clear();
    let reply = older.get(&app, &older_callback).await;
    refused("older than a newer sign-in", &mut older, &reply).await;
    assert_eq!(w.count("oidc_grants").await, 1);
    assert!(newer.me(&app).await.is_some());
});

issuer_test!(a_password_change_logs_its_target_and_actor, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    w.local("log-admin", OperatorRole::Admin).await;
    w.local("log-target", OperatorRole::Viewer).await;
    let mut admin = Browser::default();
    admin.password(&app, "log-admin").await;
    let target = w
        .ctx
        .repo
        .get_operator_by_username("log-target")
        .await
        .unwrap()
        .unwrap()
        .operator_id
        .to_string();
    let uri = format!("/v1/operators/{target}/password");
    let body = json!({"current_password": "", "new_password": "another-password"});
    let reply = admin.call(&app, "PUT", &uri, body).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{reply:?}");
    let logged: Vec<Value> = w
        .logs
        .text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|line| line["fields"].clone())
        .filter(|fields| fields["message"] == "password changed")
        .collect();
    let expected = json!({
        "message": "password changed",
        "operator_id": target,
        "username": "log-target",
        "changed_by": "log-admin",
    });
    assert_eq!(logged, [expected]);
});
