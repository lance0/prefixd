//! What the callback accepts: the pending sign-in, the code exchange and the
//! signed ID token.

use axum::Router;
use serde_json::{Value, json};

use crate::fixture::{
    Browser, CALLBACK, CLIENT, Fault, Reply, Signing, World, issuer_test, leak, query,
};

/// Assert the one failure since the last `clear`, then clear. Call this for
/// the first occurrence of a repeatable reason; later ones are sampled.
#[track_caller]
fn failed(w: &World, reply: &Reply, code: &str, stage: &str, reason: &str) -> Value {
    assert_eq!(reply.sso_error(), code);
    let failures = w.logs.failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(
        (&failures[0]["stage"], &failures[0]["reason"]),
        (&json!(stage), &json!(reason))
    );
    w.logs.clear();
    failures[0].clone()
}

/// A refused token creates nothing and leaves the browser's session alone.
async fn refused(w: &World, app: &Router, browser: &mut Browser, reason: &str, case: &str) {
    let me = browser.me(app).await;
    let session = browser.session();
    let rows = (
        w.count("oidc_identities").await,
        w.count("oidc_grants").await,
    );
    w.logs.clear();
    let reply = browser.attempt(app, &w.issuer).await;
    failed(w, &reply, "invalid_response", "id_token", reason);
    assert_eq!(browser.me(app).await, me, "{case}");
    assert_eq!(browser.session(), session, "{case}");
    let after = (
        w.count("oidc_identities").await,
        w.count("oidc_grants").await,
    );
    assert_eq!(after, rows, "{case}");
}

issuer_test!(only_allowed_algorithms_verify, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    // The issuer advertises RS256, ES256, HS256 and none.
    for signing in [Signing::Rs256, Signing::Es256] {
        w.issuer.behavior().signing = signing;
        browser.sign_in(&app, &w.issuer).await;
    }
    // This HS256 signature is valid: it is made with the client secret.
    for signing in [Signing::Hs256, Signing::None] {
        w.issuer.behavior().signing = signing;
        refused(
            &w,
            &app,
            &mut browser,
            "disallowed_algorithm",
            &format!("{signing:?}"),
        )
        .await;
    }
    // On the list, but this issuer does not advertise it.
    w.issuer.behavior().signing = Signing::Rs256;
    w.issuer.behavior().metadata = json!({"id_token_signing_alg_values_supported": ["ES256"]});
    refused(
        &w,
        &app,
        &mut browser,
        "disallowed_algorithm",
        "not advertised",
    )
    .await;

    for advertised in [
        json!(["HS256", "HS384", "HS512"]),
        json!(["none"]),
        json!(["ES512", "XX999"]),
        json!([]),
    ] {
        let app = w.app().await;
        w.issuer.behavior().metadata = json!({"id_token_signing_alg_values_supported": advertised});
        w.logs.clear();
        let reply = Browser::default().get(&app, crate::fixture::LOGIN).await;
        failed(
            &w,
            &reply,
            "provider_unavailable",
            "discovery",
            "no_supported_signing_algorithm",
        );
    }
});

/// The fields of each removed-keys warning since the last `clear`.
fn removed_keys(w: &World) -> Vec<Value> {
    w.logs
        .text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["fields"]["message"] == "ignored unusable SSO issuer signing keys")
        .map(|line| {
            assert_eq!(line["level"], "WARN");
            line["fields"].clone()
        })
        .collect()
}

issuer_test!(a_small_rsa_key_never_verifies_a_token, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    browser.sign_in(&app, &w.issuer).await;
    let keys = |keys: Vec<Value>| w.issuer.behavior().keys = Some(keys);
    let sign = |signing, kid| {
        let mut behavior = w.issuer.behavior();
        (behavior.signing, behavior.kid) = (signing, kid);
    };
    let jwk = |signing, kid| w.issuer.jwk(signing, kid);

    // A correctly signed token from a 1024-bit key, with and without a `kid`.
    for kid in [None, Some("seed-kid-small")] {
        keys(vec![jwk(Signing::SmallRsa, kid)]);
        sign(Signing::SmallRsa, kid);
        refused(
            &w,
            &app,
            &mut browser,
            "bad_signature",
            &format!("alone, {kid:?}"),
        )
        .await;
    }
    // 2048 bits is enough.
    keys(vec![jwk(Signing::Rs256, None)]);
    sign(Signing::Rs256, None);
    browser.sign_in(&app, &w.issuer).await;

    // In a mixed set the valid key still works and the small one never does.
    // Without `kid`s, both RSA keys would match the same token.
    for (small, valid) in [
        (Some("seed-kid-small"), Some("seed-kid-valid")),
        (None, Some("seed-kid-valid")),
        (None, None),
    ] {
        let case = format!("{small:?} {valid:?}");
        keys(vec![
            jwk(Signing::SmallRsa, small),
            jwk(Signing::Rs256, valid),
        ]);
        sign(Signing::Rs256, valid);
        browser.sign_in(&app, &w.issuer).await;
        sign(Signing::SmallRsa, small);
        refused(&w, &app, &mut browser, "bad_signature", &case).await;
    }
    // Keys of another type are untouched.
    keys(vec![
        jwk(Signing::SmallRsa, None),
        jwk(Signing::Es256, None),
    ]);
    sign(Signing::Es256, None);
    browser.sign_in(&app, &w.issuer).await;

    // Fresh warning window: key counts, but nothing from the keys.
    let app = w.app().await;
    let mut empty = jwk(Signing::Rs256, Some("seed-kid-empty"));
    empty["n"] = json!("");
    let small = jwk(Signing::SmallRsa, Some("seed-kid-small"));
    let modulus = small["n"].as_str().unwrap().to_owned();
    keys(vec![small.clone(), empty, small, jwk(Signing::Es256, None)]);
    w.logs.clear();
    let authorize = browser.start(&app).await;
    assert!(removed_keys(&w).is_empty(), "starting a sign-in logged it");
    let reply = browser.get(&app, &w.issuer.approve(&authorize)).await;
    assert_eq!(reply.location(), "/");
    let warnings = removed_keys(&w);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0]["rsa_key_too_small"], 2);
    assert_eq!(warnings[0]["rsa_key_invalid"], 1);
    let logs = w.logs.text();
    assert!(!logs.contains("seed-kid-") && !logs.contains(&modulus));
    // And none when nothing is removed.
    keys(vec![jwk(Signing::Rs256, None), jwk(Signing::Es256, None)]);
    w.logs.clear();
    browser.sign_in(&app, &w.issuer).await;
    assert!(removed_keys(&w).is_empty());
});

issuer_test!(every_id_token_check_refuses_a_bad_token, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    browser.sign_in(&app, &w.issuer).await;
    let now = jiff::Timestamp::now().as_second();
    for (claims, reason) in [
        (json!({"iss": "https://other.example.org"}), "wrong_issuer"),
        (json!({"aud": "another-client"}), "wrong_audience"),
        (json!({"aud": [CLIENT, "another-client"]}), "wrong_audience"),
        (
            json!({"aud": [CLIENT, "another-client"], "azp": CLIENT}),
            "wrong_audience",
        ),
        (json!({"nonce": "another-nonce"}), "wrong_nonce"),
        (json!({"nonce": null}), "wrong_nonce"),
        (json!({"exp": now - 60}), "expired"),
        (json!({"exp": null}), "malformed"),
        (json!({"sub": ""}), "invalid_subject"),
        (json!({"sub": "x".repeat(1025)}), "invalid_subject"),
        (json!({"sub": "a\u{0}b"}), "invalid_subject"),
    ] {
        w.issuer.behavior().claims = claims.clone();
        refused(&w, &app, &mut browser, reason, &claims.to_string()).await;
    }
    w.issuer.behavior().claims = json!({"sub": "x".repeat(1024)});
    browser.sign_in(&app, &w.issuer).await;

    w.issuer.behavior().corrupt_signature = true;
    refused(&w, &app, &mut browser, "bad_signature", "signature").await;
    w.issuer.behavior().corrupt_signature = false;
    for (id_token, reason) in [
        (json!(null), "missing"),
        (json!({"$json": null}), "missing"),
        (json!({"$json": 42}), "malformed"),
        (json!("not a token"), "malformed"),
    ] {
        w.issuer.behavior().token_fields = json!({"id_token": id_token});
        refused(&w, &app, &mut browser, reason, &id_token.to_string()).await;
    }
});

issuer_test!(a_malformed_token_response_is_not_a_bad_id_token, |env| {
    let w = World::new(&env).await;
    for body in [
        "{\"access_token\": \"seed-body-marker-55\", \"id_to".to_owned(),
        "seed-body-marker-55".to_owned(),
        json!({"id_token": "seed-body-marker-55"}).to_string(),
        String::new(),
    ] {
        let app = w.app().await;
        w.issuer.behavior().token_body = Some(body.clone());
        w.logs.clear();
        let reply = Browser::default().attempt(&app, &w.issuer).await;
        assert_eq!(leak(&w.logs.text(), "seed-body-marker-55"), None, "{body}");
        assert!(!format!("{reply:?}").contains("seed-body-marker-55"));
        failed(
            &w,
            &reply,
            "provider_unavailable",
            "token_exchange",
            "malformed_response",
        );
    }
    assert_eq!(w.count("oidc_identities").await, 0);
});

// `openidconnect` refuses these claim types itself. This pins that behavior
// through the real callback, with correctly signed tokens.
issuer_test!(name_claims_of_the_wrong_type_refuse_the_token, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut browser = Browser::default();
    browser.sign_in(&app, &w.issuer).await;
    w.issuer.behavior().token_fields = json!({"extra": "seed-response-marker-44"});
    for claim in ["name", "preferred_username"] {
        for value in [json!(8_412_077_351_i64), json!(["seed-claim-marker-33"])] {
            let case = format!("{claim}: {value}");
            w.issuer.behavior().claims = json!({claim: value});
            w.logs.clear();
            let reply = browser.clone().attempt(&app, &w.issuer).await;
            assert_eq!(reply.sso_error(), "invalid_response", "{case}");
            let (logs, reply) = (w.logs.text(), format!("{reply:?}"));
            for marker in [
                "seed-claim-marker-33",
                "8412077351",
                "seed-response-marker-44",
            ] {
                assert_eq!(leak(&logs, marker), None, "{case}");
                assert!(!reply.contains(marker), "{case}: {marker} was returned");
            }
            refused(&w, &app, &mut browser, "malformed", &case).await;
        }
    }
});

issuer_test!(missing_null_and_empty_names_fall_back, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let null = json!({"$json": null});
    for (username, name, expected) in [
        (json!("ann"), json!("Ann Example"), json!("ann")),
        (json!(null), json!("Ann Example"), json!("Ann Example")),
        (null.clone(), json!("Ann Example"), json!("Ann Example")),
        (json!(""), json!("Ann Example"), json!("Ann Example")),
        (json!(" \u{202e}\u{0007} "), json!("Ann"), json!("Ann")),
        (json!("ann"), json!(null), json!("ann")),
        (json!("ann"), null.clone(), json!("ann")),
        (json!("ann"), json!(""), json!("ann")),
        (json!(null), json!(null), json!(null)),
        (null.clone(), null.clone(), json!(null)),
        (json!(""), json!(" "), json!(null)),
        (
            json!("  a\u{202e}n\u{2066}n\u{200f}\u{061c}\u{2028}\u{2029}\n\u{0000}\u{0085} b  "),
            json!(null),
            json!("ann b"),
        ),
        (
            json!("\u{200b}\u{2060}\u{feff}"),
            json!("Ann"),
            json!("Ann"),
        ),
        (
            json!("a\u{200b}n\u{2060}n\u{feff}"),
            json!(null),
            json!("ann"),
        ),
        (
            json!("a\u{200c}n\u{200d}n"),
            json!(null),
            json!("a\u{200c}n\u{200d}n"),
        ),
        (
            json!("\u{e9}".repeat(200)),
            json!(null),
            json!("\u{e9}".repeat(128)),
        ),
    ] {
        w.issuer.behavior().claims = json!({"preferred_username": username, "name": name});
        let mut browser = Browser::default();
        let me = browser.sign_in(&app, &w.issuer).await;
        let shown = me.get("display_name").cloned().unwrap_or_default();
        assert_eq!(shown, expected, "{username} {name}");
        let stored: Option<String> = sqlx::query_scalar("SELECT display_name FROM oidc_identities")
            .fetch_one(&w.ctx.pool)
            .await
            .unwrap();
        assert_eq!(json!(stored), expected, "each sign-in replaces the name");
    }
    // Forms some issuers use with the `profile` scope.
    w.issuer.behavior().claims =
        json!({"email_verified": "true", "updated_at": "2026-11-30T00:00:00Z"});
    Browser::default().sign_in(&app, &w.issuer).await;
});

issuer_test!(the_authorization_request_and_exchange_are_bound, |env| {
    let w = World::new(&env).await;
    let mut config = w.config();
    config.extra_scopes = vec!["profile".into(), "groups".into(), "openid".into()];
    let app = w.controller(config).await;
    let (mut first, mut second) = (Browser::default(), Browser::default());
    let urls = [first.start(&app).await, second.start(&app).await];
    let queries = urls.each_ref().map(|url| query(url));
    let mut scopes: Vec<_> = queries[0]["scope"].split(' ').collect();
    scopes.sort_unstable();
    assert_eq!(scopes, ["groups", "openid", "profile"]);
    assert_eq!(queries[0]["response_type"], "code");
    for key in ["state", "nonce", "code_challenge"] {
        assert!(queries[0][key].len() >= 22, "{key}");
        assert_ne!(queries[0][key], queries[1][key], "{key}");
    }
    let reply = first.get(&app, &w.issuer.approve(&urls[0])).await;
    assert_eq!(reply.location(), "/");
    let request = w.issuer.behavior().token_requests.pop().unwrap();
    assert!(request["code_verifier"].len() >= 43);
    assert!(!urls[0].contains(&request["code_verifier"]));

    // Another verifier fails the issuer's PKCE check.
    let callback = w.issuer.approve(&urls[1]);
    w.execute("UPDATE oidc_logins SET pkce_verifier = repeat('a', 43)")
        .await;
    w.logs.clear();
    let reply = second.get(&app, &callback).await;
    let failure = failed(
        &w,
        &reply,
        "provider_unavailable",
        "token_exchange",
        "oauth_error",
    );
    assert_eq!(failure["oauth_error"], "invalid_grant");
});

issuer_test!(client_authentication_follows_the_issuer, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    for (methods, in_body) in [
        (json!(null), false),
        (json!(["client_secret_post", "client_secret_basic"]), false),
        (json!(["client_secret_post"]), true),
    ] {
        w.issuer.behavior().metadata = json!({"token_endpoint_auth_methods_supported": methods});
        Browser::default().sign_in(&app, &w.issuer).await;
        let request = w.issuer.behavior().token_requests.pop().unwrap();
        assert_eq!(request.contains_key("client_secret"), in_body, "{methods}");
    }
    for methods in [json!(["private_key_jwt"]), json!([])] {
        let app = w.app().await;
        w.issuer.behavior().metadata = json!({"token_endpoint_auth_methods_supported": methods});
        w.logs.clear();
        let reply = Browser::default().get(&app, crate::fixture::LOGIN).await;
        failed(
            &w,
            &reply,
            "provider_unavailable",
            "discovery",
            "no_supported_client_authentication",
        );
    }
    // The issuer refuses another secret.
    w.issuer.behavior().metadata = json!({});
    let mut config = w.config();
    config.client_secret_env = "SSL_CERT_FILE".into();
    let app = w.controller(config).await;
    w.logs.clear();
    let reply = Browser::default().attempt(&app, &w.issuer).await;
    let failure = failed(
        &w,
        &reply,
        "provider_unavailable",
        "token_exchange",
        "oauth_error",
    );
    assert_eq!(failure["oauth_error"], "invalid_client");
});

issuer_test!(
    a_pending_sign_in_belongs_to_one_browser_state_and_config,
    |env| {
        let w = World::new(&env).await;
        let app = w.app().await;
        let mut other = w.config();
        other.max_session_seconds = 600;
        let other = w.controller(other).await;
        let mut browser = Browser::default();
        let callback = w.issuer.approve(&browser.start(&app).await);
        let code = callback.split_once("&code=").unwrap().1;
        let lifetime: f64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM expires_at - NOW())::float8 FROM oidc_logins",
        )
        .fetch_one(&w.ctx.pool)
        .await
        .unwrap();
        assert!((270.0..=300.0).contains(&lifetime), "{lifetime}");

        // Each of these consumes nothing, and the browser keeps its cookie.
        // Same config and database, separate windows for repeated diagnostics.
        let fresh = w.app().await;
        let mut stranger = Browser::default();
        stranger.start(&app).await;
        for (case, mut from, at, uri, reason) in [
            (
                "no cookie",
                Browser::default(),
                &app,
                callback.clone(),
                "no_cookie",
            ),
            (
                "another browser",
                stranger,
                &app,
                callback.clone(),
                "no_match",
            ),
            (
                "wrong state",
                browser.clone(),
                &fresh,
                format!("{CALLBACK}?state=wrong&code={code}"),
                "no_match",
            ),
            (
                "another configuration",
                browser.clone(),
                &other,
                callback.clone(),
                "no_match",
            ),
        ] {
            w.logs.clear();
            let cookies = from.cookies.clone();
            let reply = from.get(at, &uri).await;
            failed(&w, &reply, "login_expired", "claim_login", reason);
            assert_eq!(from.cookies, cookies, "{case}");
        }
        for (uri, reason) in [
            (format!("{callback}&code=again"), "malformed_query"),
            (format!("{CALLBACK}?code={code}"), "no_state"),
        ] {
            w.logs.clear();
            let reply = browser.get(&app, &uri).await;
            failed(&w, &reply, "invalid_response", "claim_login", reason);
        }
        // A Bearer request never carries the browser's cookies.
        let request = axum::http::Request::get(&callback)
            .header("authorization", "Bearer prefixd_anything")
            .body(axum::body::Body::empty())
            .unwrap();
        let reply = browser.clone().send(&fresh, request).await;
        failed(&w, &reply, "login_expired", "claim_login", "no_cookie");
        assert!(w.issuer.behavior().token_requests.is_empty());

        // So the right browser can still finish.
        assert_eq!(browser.get(&app, &callback).await.location(), "/");
        // The sign-in cookie stays, but its sign-in is used up.
        let names: Vec<_> = browser.cookies.keys().cloned().collect();
        assert_eq!(names, ["__Host-prefixd-oidc", "id"]);
        let reply = browser.clone().get(&app, &callback).await;
        assert_eq!(reply.sso_error(), "login_expired");

        // A second tab replaces the first tab's cookie.
        let mut tabs = Browser::default();
        let first = w.issuer.approve(&tabs.start(&app).await);
        let second = w.issuer.approve(&tabs.start(&app).await);
        assert_eq!(tabs.get(&app, &first).await.sso_error(), "login_expired");
        assert_eq!(tabs.get(&app, &second).await.location(), "/");

        // An expired sign-in cannot be claimed.
        let mut late = Browser::default();
        let callback = w.issuer.approve(&late.start(&app).await);
        w.execute("UPDATE oidc_logins SET expires_at = NOW()").await;
        assert_eq!(late.get(&app, &callback).await.sso_error(), "login_expired");
    }
);

issuer_test!(a_replayed_callback_reaches_the_issuer_once, |env| {
    let w = World::new(&env).await;
    let (pop_a, pop_b) = (w.app().await, w.app().await);
    let mut browser = Browser::default();
    let callback = w.issuer.approve(&browser.start(&pop_a).await);
    let (mut again, uri) = (browser.clone(), callback.clone());
    let (one, two) = tokio::join!(browser.get(&pop_a, &callback), again.get(&pop_b, &uri));
    let mut locations = [one.location(), two.location()];
    locations.sort_unstable();
    assert_eq!(locations, ["/", "/login?sso_error=login_expired"]);
    assert_eq!(w.issuer.behavior().token_requests.len(), 1);
    assert_eq!(w.count("oidc_grants").await, 1);

    // It stays consumed when a later step fails.
    let mut browser = Browser::default();
    let callback = w.issuer.approve(&browser.start(&pop_a).await);
    let before = browser.clone();
    w.issuer.behavior().corrupt_signature = true;
    assert_eq!(
        browser.get(&pop_a, &callback).await.sso_error(),
        "invalid_response"
    );
    w.issuer.behavior().corrupt_signature = false;
    for pop in [&pop_a, &pop_b] {
        let reply = before.clone().get(pop, &callback).await;
        assert_eq!(reply.sso_error(), "login_expired");
    }
    assert_eq!(w.issuer.behavior().token_requests.len(), 2);
});

issuer_test!(a_provider_error_consumes_a_valid_state, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    const TEXT: &str = "error_description=seed-provider-text-66&error_uri=seed-provider-text-66";
    for (extra, code, reason, oauth) in [
        (
            "error=access_denied",
            "provider_error",
            "oauth_error",
            json!("access_denied"),
        ),
        (
            "error=seed-provider-text-66",
            "provider_error",
            "oauth_error",
            json!("other"),
        ),
        ("error=", "provider_error", "oauth_error", json!("other")),
        (
            "error=access_denied&code=c",
            "invalid_response",
            "malformed_callback",
            json!(null),
        ),
        ("", "invalid_response", "malformed_callback", json!(null)),
    ] {
        let app = w.app().await;
        let mut browser = Browser::default();
        let callback = w.issuer.approve(&browser.start(&app).await);
        let (base, _) = callback.split_once("&code=").unwrap();
        w.logs.clear();
        let reply = browser
            .clone()
            .get(&app, &format!("{base}&{extra}&{TEXT}"))
            .await;
        assert_eq!(
            leak(&w.logs.text(), "seed-provider-text-66"),
            None,
            "{extra}"
        );
        assert!(!format!("{reply:?}").contains("seed-provider-text-66"));
        let failure = failed(&w, &reply, code, "provider", reason);
        assert_eq!(
            failure.get("oauth_error").cloned().unwrap_or_default(),
            oauth
        );
        // The real code can no longer be used.
        let reply = browser.get(&app, &callback).await;
        assert_eq!(reply.sso_error(), "login_expired", "{extra}");
    }
    // An error for a state nobody started claims nothing.
    let mut browser = Browser::default();
    let callback = w.issuer.approve(&browser.start(&app).await);
    let reply = browser
        .get(
            &app,
            &format!("{CALLBACK}?state=forged&error=access_denied"),
        )
        .await;
    assert_eq!(reply.sso_error(), "login_expired");
    assert_eq!(browser.get(&app, &callback).await.location(), "/");
    assert!(w.issuer.behavior().token_requests.len() == 1);
});

issuer_test!(a_callback_keeps_a_newer_tabs_cookie, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    // Both tabs share one cookie jar.
    let mut jar = Browser::default();
    let first = w.issuer.approve(&jar.start(&app).await);
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    w.issuer.behavior().hits.clear();
    w.issuer
        .behavior()
        .faults
        .insert("token", Fault::Gate(gate.clone()));
    let finishing = {
        let (app, mut tab) = (app.clone(), jar.clone());
        tokio::spawn(async move { tab.get(&app, &first).await })
    };
    w.issuer.received("token", 1).await;
    w.issuer.behavior().faults.clear();

    // The second tab replaces the cookie, and only then does the first finish.
    let second = w.issuer.approve(&jar.start(&app).await);
    gate.add_permits(1);
    let reply = finishing.await.unwrap();
    assert_eq!(reply.location(), "/");
    let set: Vec<_> = reply.headers.get_all("set-cookie").iter().collect();
    assert_eq!(set.len(), 1, "{set:?}");
    assert!(set[0].to_str().unwrap().starts_with("id="), "{set:?}");
    assert_eq!(jar.get(&app, &second).await.location(), "/");

    // A failed callback leaves the cookie alone too, and it cannot be used
    // again: its sign-in is already claimed.
    let callback = w.issuer.approve(&jar.start(&app).await);
    w.issuer.behavior().claims = json!({"groups": []});
    let reply = jar.get(&app, &callback).await;
    assert_eq!(reply.sso_error(), "no_role");
    assert!(!reply.headers.contains_key("set-cookie"), "{reply:?}");
    let reply = jar.get(&app, &callback).await;
    assert_eq!(reply.sso_error(), "login_expired");
});
