//! The issuer client over real TLS.

use std::time::Duration;

use serde_json::json;

use crate::fixture::{Browser, Fault, Issuer, LOGIN, World, issuer_test, leak};

issuer_test!(
    /// The same sign-in that works everywhere else fails when the child does
    /// not trust this CA.
    an_untrusted_ca_is_refused,
    trust: false,
    |env| {
        let w = World::new(&env).await;
        let app = w.app().await;
        let reply = Browser::default().get(&app, LOGIN).await;
        assert_eq!(reply.sso_error(), "provider_unavailable");
        let failures = w.logs.failures();
        assert_eq!(failures[0]["stage"], "discovery");
        assert_eq!(failures[0]["reason"], "untrusted_certificate");
        assert!(w.issuer.behavior().hits.is_empty(), "no request was sent");
        assert_eq!(w.count("oidc_logins").await, 0);
    }
);

issuer_test!(http_endpoints_in_https_metadata_are_refused, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    // A plain-HTTP server that must never be contacted.
    let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let insecure = format!("http://{}/x", plain.local_addr().unwrap());
    for (field, stage) in [
        ("authorization_endpoint", "discovery"),
        ("jwks_uri", "discovery"),
        ("token_endpoint", "token_exchange"),
    ] {
        let app = w.app().await;
        w.issuer.behavior().metadata = json!({field: insecure});
        w.logs.clear();
        let mut browser = Browser::default();
        let reply = match stage {
            "discovery" => browser.get(&app, LOGIN).await,
            _ => browser.attempt(&app, &w.issuer).await,
        };
        assert_eq!(reply.sso_error(), "provider_unavailable", "{field}");
        let failures = w.logs.failures();
        assert_eq!(failures[0]["stage"], stage, "{field}");
        assert_eq!(failures[0]["reason"], "insecure_endpoint", "{field}");
    }
    let contact = tokio::time::timeout(Duration::from_millis(200), plain.accept()).await;
    assert!(contact.is_err(), "the HTTP endpoint was contacted");

    w.issuer.behavior().metadata = json!({"token_endpoint": null});
    w.logs.clear();
    let reply = Browser::default().attempt(&app, &w.issuer).await;
    assert_eq!(reply.sso_error(), "provider_unavailable");
    assert_eq!(w.logs.failures()[0]["reason"], "missing_token_endpoint");
    w.issuer.behavior().metadata = json!({"issuer": "https://other.example.org"});
    w.logs.clear();
    let reply = Browser::default().get(&app, LOGIN).await;
    assert_eq!(reply.sso_error(), "provider_unavailable");
    assert_eq!(w.logs.failures()[0]["reason"], "issuer_mismatch");
});

const ENDPOINTS: [(&str, &str); 3] = [
    ("discovery", "discovery"),
    ("keys", "discovery"),
    ("token", "token_exchange"),
];

issuer_test!(redirects_bad_statuses_and_large_bodies_are_refused, |env| {
    let w = World::new(&env).await;
    let text = "seed-provider-text-77";
    for (endpoint, stage) in ENDPOINTS {
        for (fault, reason, status) in [
            (Fault::Redirect, "http_status", json!(307)),
            (Fault::Status(503, text.into()), "http_status", json!(503)),
            (
                Fault::Oversized { length: true },
                "response_too_large",
                json!(null),
            ),
            (
                Fault::Oversized { length: false },
                "response_too_large",
                json!(null),
            ),
            (
                Fault::Status(200, format!("{{\"{text}\"")),
                "malformed_response",
                json!(null),
            ),
        ] {
            let case = format!("{endpoint} {fault:?}");
            // Each case needs a fresh warning window, not just an empty log.
            let app = w.app().await;
            let mut browser = Browser::default();
            let authorize = browser.start(&app).await;
            w.issuer.behavior().faults.insert(endpoint, fault);
            w.logs.clear();
            let reply = browser.get(&app, &w.issuer.approve(&authorize)).await;
            w.issuer.behavior().faults.clear();
            assert_eq!(reply.sso_error(), "provider_unavailable", "{case}");
            let failures = w.logs.failures();
            assert_eq!(failures.len(), 1, "{case}");
            assert_eq!(failures[0]["stage"], stage, "{case}");
            assert_eq!(failures[0]["reason"], reason, "{case}");
            let logged = failures[0].get("http_status").cloned().unwrap_or_default();
            assert_eq!(logged, status, "{case}");
            assert_eq!(leak(&w.logs.text(), text), None, "{case}");
        }
    }
    assert!(!w.issuer.behavior().hits.contains_key("followed"));
});

issuer_test!(one_deadline_covers_every_request_and_body, |env| {
    let w = World::new(&env).await;
    let slow = Fault::Slow(Duration::from_secs(6));
    let mut cases = Vec::new();
    for (endpoint, stage) in ENDPOINTS {
        for fault in [Fault::Stall, Fault::StallBody] {
            cases.push((vec![(endpoint, fault)], stage));
        }
    }
    // Two requests under the limit each, and over it together.
    cases.push((
        vec![("discovery", slow.clone()), ("keys", slow.clone())],
        "discovery",
    ));
    cases.push((
        vec![("keys", slow.clone()), ("token", slow)],
        "token_exchange",
    ));

    // Each case waits out the real limit, so run them side by side.
    let mut tasks = Vec::new();
    for (faults, stage) in cases {
        let issuer = Issuer::start(&env).await;
        let mut config = w.config();
        config.issuer = issuer.url.clone();
        let app = w.controller(config).await;
        tasks.push(tokio::spawn(async move {
            let case = format!("{faults:?}");
            let mut browser = Browser::default();
            let authorize = browser.start(&app).await;
            issuer.behavior().faults.extend(faults);
            let reply = browser.get(&app, &issuer.approve(&authorize)).await;
            assert_eq!(reply.sso_error(), "provider_unavailable", "{case}");
            stage
        }));
    }
    let mut expected = Vec::new();
    for task in tasks {
        expected.push(task.await.unwrap());
    }
    let mut logged: Vec<_> = w
        .logs
        .failures()
        .iter()
        .map(|failure| {
            assert_eq!(failure["reason"], "timeout");
            failure["stage"].as_str().unwrap().to_owned()
        })
        .collect();
    expected.sort_unstable();
    logged.sort_unstable();
    assert_eq!(logged, expected);

    // One slow request alone is fine.
    let app = w.app().await;
    w.issuer
        .behavior()
        .faults
        .insert("keys", Fault::Slow(Duration::from_secs(2)));
    Browser::default().sign_in(&app, &w.issuer).await;
});

issuer_test!(a_wrong_content_type_has_its_own_reason, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    for (endpoint, stage) in [
        ("discovery", "discovery"),
        ("keys", "discovery"),
        ("token", "token_exchange"),
    ] {
        for kind in ["text/html", "text/plain; charset=seed-provider-text"] {
            let app = w.app().await;
            let mut browser = Browser::default();
            let callback = w.issuer.approve(&browser.start(&app).await);
            let fault = Fault::ContentType(kind);
            w.issuer.behavior().faults.insert(endpoint, fault);
            w.logs.clear();
            let reply = browser.get(&app, &callback).await;
            assert_eq!(reply.sso_error(), "provider_unavailable", "{endpoint}");
            let failures = w.logs.failures();
            assert_eq!(failures[0]["stage"], stage, "{endpoint}");
            assert_eq!(failures[0]["reason"], "unexpected_content_type");
            assert_eq!(leak(&w.logs.text(), "seed-provider-text"), None);
            w.issuer.behavior().faults.clear();
        }
    }
    // A key set type is JSON, but the library refuses it for discovery.
    let fault = Fault::ContentType("application/jwk-set+json");
    w.issuer.behavior().faults.insert("discovery", fault);
    w.logs.clear();
    let reply = Browser::default().get(&app, LOGIN).await;
    assert_eq!(reply.sso_error(), "provider_unavailable");
    let reason = &w.logs.failures()[0]["reason"];
    assert_eq!(reason, "unexpected_content_type", "key set type");
});
