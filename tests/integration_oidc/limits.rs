//! The shared issuer client, and how many steps can contact the issuer at once.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::fixture::{Browser, Fault, LOGIN, Reply, SECRET, World, issuer_test, leak, router};

const LIMIT: usize = 16;

fn spawn_get(app: &Router, browser: &Browser, path: &str) -> JoinHandle<(Browser, Reply)> {
    let (app, mut browser, path) = (app.clone(), browser.clone(), path.to_owned());
    tokio::spawn(async move {
        let reply = browser.get(&app, &path).await;
        (browser, reply)
    })
}

/// Browsers that the issuer has approved, each with its callback.
async fn approved(w: &World, app: &Router, count: usize) -> Vec<(Browser, String)> {
    let mut callbacks = Vec::new();
    for _ in 0..count {
        let mut browser = Browser::default();
        let callback = w.issuer.approve(&browser.start(app).await);
        callbacks.push((browser, callback));
    }
    callbacks
}

/// Every step is still waiting at the gate, so it still holds its slot. Nothing
/// has been let through, and none has reached its deadline.
#[track_caller]
fn all_held(gate: &Semaphore, steps: &[JoinHandle<(Browser, Reply)>]) {
    assert_eq!(steps.len(), LIMIT);
    assert_eq!(gate.available_permits(), 0);
    assert!(
        steps.iter().all(|step| !step.is_finished()),
        "a slot was released"
    );
}

/// Refused for want of a slot. The HTTP rate limiter logs stage `request`.
#[track_caller]
fn busy(w: &World, reply: &Reply) {
    assert_eq!(reply.sso_error(), "rate_limited");
    let failures = w.logs.failures();
    let last = failures.last().expect("a logged failure");
    assert_eq!(last["stage"], "provider");
    assert_eq!(last["reason"], "issuer_busy");
}

issuer_test!(starts_and_callbacks_have_separate_limits, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let mut callbacks = approved(&w, &app, LIMIT + 1).await;
    let (mut extra, extra_callback) = callbacks.pop().unwrap();
    let pending = w.count("oidc_logins").await;

    let gate = Arc::new(Semaphore::new(0));
    w.issuer.behavior().hits.clear();
    w.issuer
        .behavior()
        .faults
        .insert("discovery", Fault::Gate(gate.clone()));
    let starts: Vec<_> = (0..LIMIT)
        .map(|_| spawn_get(&app, &Browser::default(), LOGIN))
        .collect();
    w.issuer.received("discovery", LIMIT).await;

    // Another start is refused at once and stores nothing.
    let reply = Browser::default().get(&app, LOGIN).await;
    busy(&w, &reply);
    all_held(&gate, &starts);
    assert_eq!(w.count("oidc_logins").await, pending);

    // With every start slot in use, every callback slot is still free.
    let finishing: Vec<_> = callbacks
        .iter()
        .map(|(browser, callback)| spawn_get(&app, browser, callback))
        .collect();
    w.issuer.received("discovery", 2 * LIMIT).await;
    let reply = extra.get(&app, &extra_callback).await;
    assert_eq!(reply.sso_error(), "rate_limited");
    all_held(&gate, &starts);
    all_held(&gate, &finishing);
    // The refused callback was claimed first, so its sign-in is used up. Every
    // other callback was too, so no pending sign-in is left.
    assert_eq!(w.count("oidc_logins").await, 0);
    let reply = extra.get(&app, &extra_callback).await;
    assert_eq!(reply.sso_error(), "login_expired");
    assert_eq!(w.issuer.behavior().hits["discovery"], 2 * LIMIT);

    gate.add_permits(2 * LIMIT);
    for start in starts {
        let (_, reply) = start.await.unwrap();
        assert!(reply.location().starts_with(&w.issuer.url), "{reply:?}");
    }
    for finished in finishing {
        let (mut browser, reply) = finished.await.unwrap();
        assert_eq!(reply.location(), "/", "{reply:?}");
        assert!(browser.me(&app).await.is_some());
    }

    // Success released every slot.
    w.issuer.behavior().faults.clear();
    extra.sign_in(&app, &w.issuer).await;

    // A callback keeps its slot until the token exchange, its last request.
    let mut callbacks = approved(&w, &app, LIMIT + 1).await;
    let (mut extra, extra_callback) = callbacks.pop().unwrap();
    w.issuer.behavior().hits.clear();
    w.issuer
        .behavior()
        .faults
        .insert("token", Fault::Gate(gate.clone()));
    let finishing: Vec<_> = callbacks
        .iter()
        .map(|(browser, callback)| spawn_get(&app, browser, callback))
        .collect();
    w.issuer.received("token", LIMIT).await;
    let reply = extra.get(&app, &extra_callback).await;
    assert_eq!(reply.sso_error(), "rate_limited");
    all_held(&gate, &finishing);
    gate.add_permits(LIMIT);
    for finished in finishing {
        assert_eq!(finished.await.unwrap().1.location(), "/");
    }
});

issuer_test!(a_slot_is_released_however_its_step_ends, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    // Errors: more than the limit, one after another, at each request a step
    // can fail on.
    for endpoint in ["discovery", "token"] {
        for (mut browser, callback) in approved(&w, &app, LIMIT + 1).await {
            let failed = Fault::Status(500, "{}".into());
            w.issuer.behavior().faults.insert(endpoint, failed);
            if endpoint == "discovery" {
                let reply = Browser::default().get(&app, LOGIN).await;
                assert_eq!(reply.sso_error(), "provider_unavailable", "start");
            }
            let reply = browser.get(&app, &callback).await;
            assert_eq!(reply.sso_error(), "provider_unavailable", "{endpoint}");
        }
        w.issuer.behavior().faults.clear();
    }

    // Disconnects: fill each kind of slot over real sockets, then hang up. The
    // slots come back well before the 10-second issuer deadline.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let served = app.clone();
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    for callbacks in [false, true] {
        let mut requests = vec![(Browser::default(), LOGIN.to_owned()); LIMIT];
        if callbacks {
            requests = approved(&w, &app, LIMIT).await;
        }
        let waiting = approved(&w, &app, 20).await;
        w.issuer.behavior().hits.clear();
        w.issuer.behavior().faults.insert("discovery", Fault::Stall);
        let mut sockets = Vec::new();
        for (browser, path) in &requests {
            let cookies: Vec<_> = browser
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            let head = format!(
                "GET {path} HTTP/1.1\r\nHost: x\r\nCookie: {}\r\n\r\n",
                cookies.join("; ")
            );
            let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
            socket.write_all(head.as_bytes()).await.unwrap();
            sockets.push(socket);
        }
        w.issuer.received("discovery", LIMIT).await;
        w.issuer.behavior().faults.clear();
        let begun = Instant::now();
        drop(sockets);
        let mut released = false;
        for (mut browser, callback) in waiting {
            let path = if callbacks { &callback } else { LOGIN };
            let reply = browser.get(&app, path).await;
            released = !reply.location().contains("sso_error");
            if released {
                break;
            }
            assert_eq!(reply.sso_error(), "rate_limited");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(released, "callbacks={callbacks}: no slot came back");
        let took = begun.elapsed();
        assert!(
            took < Duration::from_secs(5),
            "callbacks={callbacks}: {took:?}"
        );
    }

    // Timeouts: every slot's step ends at its own deadline.
    let callbacks = approved(&w, &app, LIMIT + 1).await;
    w.issuer.behavior().faults.insert("discovery", Fault::Stall);
    let mut steps: Vec<_> = (0..LIMIT)
        .map(|_| spawn_get(&app, &Browser::default(), LOGIN))
        .collect();
    let (last, filling) = callbacks.split_last().unwrap();
    steps.extend(
        filling
            .iter()
            .map(|(browser, callback)| spawn_get(&app, browser, callback)),
    );
    for step in steps {
        let (_, reply) = step.await.unwrap();
        assert_eq!(reply.sso_error(), "provider_unavailable");
    }
    w.issuer.behavior().faults.clear();
    Browser::default().start(&app).await;
    let (mut browser, callback) = last.clone();
    assert_eq!(browser.get(&app, &callback).await.location(), "/");
});

issuer_test!(no_connection_to_the_issuer_is_reused, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    Browser::default().sign_in(&app, &w.issuer).await;
    // Every connection from the first sign-in closes. The next one still works.
    w.issuer.restart().await;
    w.logs.clear();
    Browser::default().sign_in(&app, &w.issuer).await;
    assert!(
        w.logs.text().contains("SSO sign-in succeeded"),
        "{}",
        w.logs.text()
    );
    assert!(w.logs.failures().is_empty());
    let connections = w.issuer.behavior().connections.clone();
    let distinct: HashSet<_> = connections.iter().collect();
    // Discovery and keys for each start, then both and the token for each
    // callback, each on its own accepted connection.
    assert_eq!(connections.len(), 10, "{connections:?}");
    assert_eq!(
        distinct.len(),
        10,
        "a connection was reused: {connections:?}"
    );
});

issuer_test!(the_client_is_built_once_and_can_fail_safely, |env| {
    let w = World::new(&env).await;
    let running = w.app().await;
    let mut state = w.state(w.config());
    let trust = env.directory.join("ca.pem");
    let trusted = std::fs::read(&trust).unwrap();

    // With no CA, building the SSO client logs an error instead of failing.
    // Only that client is rebuilt here, so this is not a whole startup.
    std::fs::write(&trust, "").unwrap();
    w.logs.clear();
    let broken = Some(prefixd::auth::oidc::IssuerAccess::new());
    let error = w
        .logs
        .text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|line| line["level"] == "ERROR")
        .expect("an error when the client cannot be built");
    assert_eq!(error["fields"]["stage"], "configuration");
    assert_eq!(error["fields"]["reason"], "http_client");
    Arc::get_mut(&mut state).unwrap().issuer = broken;
    let broken = router(&w.ctx, state).await;

    // A controller that already has its client keeps using it.
    Browser::default().sign_in(&running, &w.issuer).await;
    // Without one, only SSO fails. Local sign-in still works.
    let reply = Browser::default().get(&broken, LOGIN).await;
    assert_eq!(reply.sso_error(), "internal_error");
    let failures = w.logs.failures();
    assert_eq!(failures[0]["stage"], "configuration");
    assert_eq!(failures[0]["reason"], "http_client");
    w.local("root", prefixd::domain::OperatorRole::Admin).await;
    let mut root = Browser::default();
    assert!(root.password(&broken, "root").await.status.is_success());

    // Fixing the trust store takes a restart.
    std::fs::write(&trust, trusted).unwrap();
    let reply = Browser::default().get(&broken, LOGIN).await;
    assert_eq!(reply.sso_error(), "internal_error");
    Browser::default().sign_in(&w.app().await, &w.issuer).await;
    assert_eq!(leak(&w.logs.text(), SECRET), None);
});
