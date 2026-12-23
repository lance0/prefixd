//! `prefixdctl` when no CA certificates load. Each test runs the real binary
//! with its own `SSL_CERT_FILE` bundle.

mod common;
#[path = "common/tls.rs"]
mod tls;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use axum::Router;
use axum::response::Redirect;
use axum_server::tls_rustls::RustlsConfig;
use common::TestContext;

/// Why the normal client could not be built.
const REASON: &str = "No CA certificates were loaded from the system";

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

async fn prefixdctl(bundle: &Path, database: &str, args: &[&str]) -> Ran {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixdctl"))
            .args(args)
            .env("DATABASE_URL", database)
            .env("SSL_CERT_FILE", bundle)
            .env("NO_PROXY", "127.0.0.1")
            .env_remove("SSL_CERT_DIR")
            .env_remove("PREFIXD_API")
            .env_remove("PREFIXD_TOKEN")
            .env_remove("PREFIXD_TOKEN_FILE")
            .env_remove("PREFIXD_SESSION_COOKIE")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("prefixdctl finishes")
    .unwrap();
    let ran = Ran {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    };
    assert!(!ran.stderr.contains("panicked"), "{args:?}: {}", ran.stderr);
    ran
}

async fn http(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    api
}

/// The same API over HTTPS, with a private CA. Returns its URL, the CA and how
/// many requests arrived.
async fn https(app: Router) -> (String, String, Arc<AtomicUsize>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (ca, certificate, key) = tls::loopback_certificates();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let app = app.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            seen.fetch_add(1, SeqCst);
            next.run(request)
        },
    ));
    let config = RustlsConfig::from_pem(certificate.into(), key.into())
        .await
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api = format!("https://{}", listener.local_addr().unwrap());
    let server = axum_server::from_tcp_rustls(listener, config).unwrap();
    tokio::spawn(async move { server.serve(app.into_make_service()).await });
    (api, ca, hits)
}

#[tokio::test]
async fn http_and_database_commands_work_without_ca_certificates() {
    let ctx = TestContext::new().await;
    let database = &ctx.state.settings.storage.connection_string;
    let directory = tempfile::tempdir().unwrap();
    let empty = directory.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();

    let api = http(prefixd::api::create_test_router(ctx.state.clone())).await;
    let add = [
        "--api",
        &api,
        "safelist",
        "add",
        "203.0.113.0/24",
        "--reason",
        "test",
    ];
    let review = prefixdctl(&empty, database, &add).await;
    assert_eq!(review.code, Some(12), "{}", review.stderr);
    let digest = review
        .stderr
        .trim_end()
        .rsplit_once("--confirm-protection-loss '")
        .and_then(|(_, value)| value.strip_suffix('\''))
        .unwrap();
    let mut confirmed = add.to_vec();
    confirmed.extend(["--confirm-protection-loss", digest]);
    let ran = prefixdctl(&empty, database, &confirmed).await;
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    let ran = prefixdctl(&empty, database, &["--api", &api, "safelist", "list"]).await;
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(ran.stdout.contains("203.0.113.0/24"), "{}", ran.stdout);

    for args in [
        &["operators", "list"][..],
        &["tokens", "list"],
        &["migrations"],
    ] {
        let ran = prefixdctl(&empty, database, args).await;
        assert_eq!(ran.code, Some(0), "{args:?}: {}", ran.stderr);
    }
}

#[tokio::test]
async fn https_is_refused_without_ca_certificates() {
    let ctx = TestContext::new().await;
    let database = &ctx.state.settings.storage.connection_string;
    let directory = tempfile::tempdir().unwrap();
    let empty = directory.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();

    let (secure, ca, hits) = https(prefixd::api::create_test_router(ctx.state.clone())).await;
    let target = format!("{secure}/v1/safelist");
    let redirect = Router::new().route(
        "/v1/safelist",
        axum::routing::get(move || async move { Redirect::temporary(&target) }),
    );
    let redirect = http(redirect).await;
    let trusted = directory.path().join("ca.pem");
    std::fs::write(&trusted, ca).unwrap();

    for api in [&secure, &redirect] {
        let list = ["--api", api, "safelist", "list"];
        let ran = prefixdctl(&empty, database, &list).await;
        assert_eq!(ran.code, Some(3), "{api}: {}", ran.stdout);
        assert!(
            ran.stderr.starts_with("error: request failed:"),
            "{}",
            ran.stderr
        );
        assert!(ran.stderr.contains(REASON), "{api}: {}", ran.stderr);
        assert_eq!(hits.load(SeqCst), 0, "{api}: the request was sent");
    }
    // The certificate is valid, so only the missing CA was the problem.
    for (requests, api) in [(1, &secure), (2, &redirect)] {
        let list = ["--api", api, "safelist", "list"];
        let ran = prefixdctl(&trusted, database, &list).await;
        assert_eq!(ran.code, Some(0), "{api}: {}", ran.stderr);
        assert_eq!(hits.load(SeqCst), requests, "{api}");
    }
}
