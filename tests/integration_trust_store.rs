//! With no CA certificates, mitigation and local sign-in still work while
//! scrubbers are disabled. These start the real controller as its own process,
//! with an empty `SSL_CERT_FILE` bundle. The speaker is a mock in dry-run mode,
//! so this proves startup, admission and stored intent, not a route.

mod common;
#[path = "common/tls.rs"]
mod tls;

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use prefixd::config::{AuthMode, Settings};
use prefixd::domain::{AccessWriter, OperatorRole, TokenScope};
use prefixd::scrubber::{ScrubberConfig, ScrubberProfile};
use serde_json::{Value, json};

use common::TestContext;

const SECRET_ENV: &str = "PREFIXD_TRUST_TEST_SECRET";
const OIDC_SECRET: &str = "seed-oidc-secret-51ce";
const ALERT_SECRET: &str = "seed-alert-token-8d2f";
const SCRUBBER_ERROR: &str = "cannot initialize scrubber readiness client";

/// The real controller, with an empty bundle or with the host's own CAs.
fn controller(
    directory: &Path,
    settings: &Settings,
    empty_bundle: bool,
) -> tokio::process::Command {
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
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"));
    command
        .arg("--config")
        .arg(directory)
        .env("DATABASE_URL", &settings.storage.connection_string)
        .env(SECRET_ENV, OIDC_SECRET)
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    if empty_bundle {
        let bundle = directory.join("empty.pem");
        std::fs::write(&bundle, "").unwrap();
        command.env("SSL_CERT_FILE", bundle);
    }
    command
}

#[tokio::test]
async fn no_ca_certificates_stop_neither_mitigation_nor_local_sign_in() {
    use argon2::PasswordHasher;
    for sso in [false, true] {
        let ctx = TestContext::new().await;
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut settings = ctx.state.settings.clone();
        settings.http.listen = format!("127.0.0.1:{port}");
        settings.http.auth.mode = AuthMode::Credentials;
        settings.alerting = serde_json::from_value(json!({"destinations": [{
            "type": "generic", "url": format!("https://alerts.example.org/{ALERT_SECRET}"),
        }]}))
        .unwrap();
        if sso {
            settings.http.auth.oidc = serde_json::from_value(json!({
                "issuer": "https://192.0.2.1", "client_id": "prefixd",
                "client_secret_env": SECRET_ENV,
                "redirect_uri": "https://prefixd.example.org/v1/auth/oidc/callback",
                "role_claim": "groups", "role_mappings": {"admins": "admin"},
            }))
            .unwrap();
        }
        assert!(!settings.scrubber.enabled);
        let hash = argon2::Argon2::default()
            .hash_password(b"seed-password")
            .unwrap()
            .to_string();
        ctx.repo
            .create_operator(
                "root",
                &hash,
                OperatorRole::Admin,
                None,
                &AccessWriter::LocalCli,
            )
            .await
            .unwrap();
        let token = common::mint_token(
            ctx.repo.as_ref(),
            "detector",
            TokenScope::Ingest,
            Some("fastnetmon"),
        )
        .await;

        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("controller.log");
        let output = std::fs::File::create(&log).unwrap();
        let mut child = controller(directory.path(), &settings, true)
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        let logs = || std::fs::read_to_string(&log).unwrap();
        // This test process does not use the empty bundle.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let url = |path: &str| format!("http://127.0.0.1:{port}{path}");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !http
            .get(url("/v1/ready"))
            .send()
            .await
            .is_ok_and(|reply| reply.status().is_success())
        {
            let exited = child.try_wait().unwrap();
            assert!(exited.is_none(), "sso={sso}: {exited:?}\n{}", logs());
            assert!(
                Instant::now() < deadline,
                "sso={sso}: never ready\n{}",
                logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let begun = Instant::now();
        let reply = http
            .post(url("/v1/events"))
            .bearer_auth(&token)
            .json(&json!({
                "source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood",
                "timestamp": jiff::Timestamp::now(), "pps": 50000, "bps": 500_000_000,
                "top_dst_ports": [53], "confidence": 0.9, "event_id": "no-ca-event"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status().as_u16(), 202);
        let reply: Value = reply.json().await.unwrap();
        // The failed alert for this mitigation must not hold up the reply. An
        // alert attempt alone may take 10 seconds.
        assert!(begun.elapsed() < Duration::from_secs(5), "sso={sso}");
        let id = reply["mitigation_id"].as_str().expect("a mitigation");
        let stored: (String, String) = sqlx::query_as(
            "SELECT victim_ip, status FROM mitigations WHERE mitigation_id = $1::uuid",
        )
        .bind(id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert_eq!(stored, ("203.0.113.10".into(), "active".into()));

        let reply = http
            .post(url("/v1/auth/login"))
            .json(&json!({"username": "root", "password": "seed-password"}))
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status().as_u16(), 200, "sso={sso}");
        let cookie = reply.headers()["set-cookie"].to_str().unwrap().to_owned();
        let cookie = cookie.split(';').next().unwrap();

        // Each alert fails with a fixed error, and only SSO fails besides it.
        let reply = http
            .post(url("/v1/config/alerting/test"))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        let alert = reply.text().await.unwrap();
        assert!(
            alert.contains("the HTTP client could not be built"),
            "{alert}"
        );
        // With this file, reload builds the alerting service again. It must not
        // panic, and its deliveries must fail the same way.
        let yaml = serde_saphyr::to_string(&settings.alerting).unwrap();
        common::write_yaml(directory.path(), "alerting.yaml", &yaml);
        let reply = http
            .post(url("/v1/config/reload"))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status().as_u16(), 200, "{}", logs());
        let reply: Value = reply.json().await.unwrap();
        let reloaded = reply["reloaded"].as_array().unwrap();
        assert!(reloaded.contains(&json!("alerting")), "{reply}");
        let reply = http
            .post(url("/v1/config/alerting/test"))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.text().await.unwrap(), alert, "after a reload");
        let reply = http.get(url("/v1/auth/oidc/login")).send().await.unwrap();
        let error = if sso { "internal_error" } else { "not_enabled" };
        assert_eq!(
            reply.headers()["location"],
            format!("/login?sso_error={error}")
        );

        assert!(child.try_wait().unwrap().is_none(), "{}", logs());
        child.kill().await.unwrap();
        let text = logs();
        let errors = text.matches("alerts cannot be sent").count();
        assert_eq!(errors, 2, "one at startup and one at reload: {text}");
        assert_eq!(text.contains("SSO sign-in does not work"), sso, "{text}");
        assert!(!text.contains("panicked"), "{text}");
        for secret in [
            ALERT_SECRET,
            OIDC_SECRET,
            "alerts.example.org",
            token.as_str(),
        ] {
            assert!(!text.contains(secret), "sso={sso}: {secret}");
            assert!(!alert.contains(secret), "sso={sso}: {secret}");
        }
    }
}

/// Enabled scrubbers need their readiness client, in dry-run mode too. The
/// check and startup refuse the same way, and a working bundle passes.
#[tokio::test]
async fn enabled_scrubbers_still_need_their_readiness_client() {
    let ctx = TestContext::new().await;
    let mut settings = ctx.state.settings.clone();
    // Scrubbers need this backend. Nothing here connects to it.
    settings.bgp.mode = prefixd::config::BgpMode::Rustbgpd;
    settings.bgp.rustbgpd = Some(prefixd::config::RustBgpdConfig {
        endpoint: "unix:///nonexistent/prefixd-test.sock".into(),
        ..Default::default()
    });
    settings.scrubber = ScrubberConfig {
        enabled: true,
        profiles: vec![ScrubberProfile {
            id: "fixture".into(),
            revision: "v1".into(),
            scope: "global".into(),
            ipv4_target: Some("192.0.2.99".parse().unwrap()),
            ipv6_target: None,
            redirect_route_target: None,
            destinations: vec!["203.0.113.0/24".parse().unwrap()],
            router_peers: vec!["192.0.2.2".into()],
            policy_binding: "fixture-policy".into(),
            qualification_receipt: "isolated startup fixture".into(),
            readiness_url: "https://127.0.0.1:1/readiness".into(),
            readiness_token_env: "PATH".into(),
            max_ttl_seconds: 300,
            max_active: 10,
            max_new_per_minute: 20,
            reserved_targets: vec![],
            return_leg: None,
        }],
        readiness_ca_cert: None,
    };
    let directory = tempfile::tempdir().unwrap();
    let run = async |settings: &Settings, check: bool, empty_bundle: bool| {
        let mut command = controller(directory.path(), settings, empty_bundle);
        if check {
            command.arg("--check");
        }
        let output = tokio::time::timeout(Duration::from_secs(20), command.output())
            .await
            .expect("exits promptly")
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        (output.status.success(), text)
    };
    for check in [true, false] {
        let (passed, text) = run(&settings, check, true).await;
        assert!(!passed, "check={check}: {text}");
        assert!(text.contains(SCRUBBER_ERROR), "check={check}: {text}");
    }
    // The same settings do not get that error with a bundle that loads.
    let (_, text) = run(&settings, true, false).await;
    assert!(!text.contains(SCRUBBER_ERROR), "{text}");
    // With a readiness CA of its own, the client needs no system CAs. The check
    // then passes, although sign-in and alerts would still fail.
    let readiness_ca = directory.path().join("readiness-ca.pem");
    std::fs::write(&readiness_ca, tls::loopback_certificates().0).unwrap();
    settings.scrubber.readiness_ca_cert = Some(readiness_ca);
    let (mut passed, text) = run(&settings, true, true).await;
    if !cfg!(feature = "bgp-rustbgpd") {
        // This build refuses the backend scrubbers need, but not the client.
        passed =
            text.contains("requires the bgp-rustbgpd feature") && !text.contains(SCRUBBER_ERROR);
    }
    assert!(passed, "{text}");
    // Disabled scrubbers pass the check with no CA.
    assert!(!ctx.state.settings.scrubber.enabled);
    let (passed, text) = run(&ctx.state.settings, true, true).await;
    assert!(passed, "{text}");
}
