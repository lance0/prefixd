//! Sessionless detector authentication, strict bodies and storage isolation (ADR 047).
use super::*;
use common::log_capture::CapturedLogs;
use futures_util::stream;
use prefixd::auth::token;
use prefixd::correlation::SourceConfig;
use prefixd::domain::AccessWriter;
use std::time::Duration;
use tokio::time::advance;

const PATH: &str = "/v1/detectors/heartbeat";

fn app(repo: Arc<dyn RepositoryTrait>, traffic: bool, active: bool) -> Router {
    let mut settings = common::test_settings();
    settings.http.auth.mode = AuthMode::Credentials;
    settings.correlation.sources.insert(
        "fastnetmon".into(),
        SourceConfig {
            heartbeat_interval_seconds: Some(60),
            heartbeat_traffic: Some(traffic),
            ..Default::default()
        },
    );
    let state = AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap()
    .with_fence(Arc::new(prefixd::fence::ControllerFence::new(active)))
    .unwrap();
    prefixd::api::create_test_router(state)
}

async fn grant(repo: &dyn RepositoryTrait, name: &str, pop: Option<&str>, expired: bool) -> String {
    let now = jiff::Timestamp::now();
    let (_, secret) = token::create(
        repo,
        token::NewToken {
            name: name.into(),
            scope: TokenScope::Ingest,
            source: Some("fastnetmon".into()),
            pop: pop.map(Into::into),
            expires_at: expired.then_some(now - jiff::SignedDuration::from_hours(1)),
        },
        "fixture",
        &AccessWriter::LocalCli,
        now - jiff::SignedDuration::from_hours(2),
    )
    .await
    .unwrap();
    bearer(&secret)
}

#[tokio::test]
async fn detector_identity_matrix_and_secret_redaction() {
    use StatusCode as S;
    let logs = CapturedLogs::default();
    let _guard = common::log_capture::capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish(),
    );
    let repo = Arc::new(MockRepository::new());
    let sessions = MemoryStore::default();
    let router = |mode, pop: &str| {
        prefixd::api::create_test_router_with_session_store(
            state(mode, pop, repo.clone()),
            sessions.clone(),
        )
    };
    let credentials = router(AuthMode::Credentials, "test-pop");
    let cookie = login(&credentials, &repo, "root", OperatorRole::Admin).await;
    let good = grant(repo.as_ref(), "local", Some("test-pop"), false).await;
    let remote = grant(repo.as_ref(), "remote", Some("elsewhere"), false).await;
    let expired = grant(repo.as_ref(), "expired", None, true).await;
    let revoked = grant(repo.as_ref(), "revoked", None, false).await;
    token::revoke(repo.as_ref(), "revoked", "root", jiff::Timestamp::now())
        .await
        .unwrap();
    let wrong = bearer(&token::generate().unwrap().0);
    let other = bearer(&repo.mint_token_for_test("other", TokenScope::Ingest, Some("unwatched")));
    let admin = bearer(&repo.mint_token_for_test("admin", TokenScope::Admin, None));
    let operator = bearer(&repo.mint_token_for_test("operator", TokenScope::Operator, None));
    let auth = |value: &str| ("authorization", value.to_owned());
    let secrets = [
        &good, &wrong, &remote, &expired, &revoked, &other, &admin, &operator,
    ];
    let cases = [
        ("right token", vec![auth(&good)], S::NO_CONTENT),
        ("unknown", vec![auth(&wrong)], S::UNAUTHORIZED),
        ("missing", vec![], S::UNAUTHORIZED),
        ("session", vec![("cookie", cookie.clone())], S::UNAUTHORIZED),
        ("other source", vec![auth(&other)], S::FORBIDDEN),
        ("other POP", vec![auth(&remote)], S::FORBIDDEN),
        ("admin", vec![auth(&admin)], S::FORBIDDEN),
        ("operator", vec![auth(&operator)], S::FORBIDDEN),
        ("expired", vec![auth(&expired)], S::UNAUTHORIZED),
        ("revoked", vec![auth(&revoked)], S::UNAUTHORIZED),
        (
            "ambiguous",
            vec![auth(&good), auth(&other)],
            S::UNAUTHORIZED,
        ),
        (
            "malformed",
            vec![auth(&format!("{good}!"))],
            S::UNAUTHORIZED,
        ),
        (
            "signature",
            vec![("x-prefixd-signature", "sha256=deadbeef".into())],
            S::UNAUTHORIZED,
        ),
    ];
    for mode in [AuthMode::Credentials, AuthMode::None, AuthMode::Mtls] {
        let router = router(mode, "test-pop");
        for (case, headers, expected) in &cases {
            let headers: Vec<_> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let (status, headers, body) =
                send(&router, "POST", PATH, &headers, Some(&json!({}))).await;
            let expected = if mode == AuthMode::Credentials {
                *expected
            } else {
                S::FORBIDDEN
            };
            assert_eq!(status, expected, "{mode:?} {case}");
            assert!(!headers.contains_key("set-cookie"));
            if expected == S::NO_CONTENT {
                assert!(body.is_empty());
            } else {
                assert!(serde_json::from_str::<Value>(&body).unwrap()["code"].is_string());
            }
            for secret in secrets {
                assert!(!body.contains(&secret[7..]));
            }
        }
    }
    let (status, _, body) = send(
        &credentials,
        "POST",
        PATH,
        &[("authorization", &good)],
        Some(&json!({"source":good})),
    )
    .await;
    assert_eq!(status, S::BAD_REQUEST);
    let text = logs.text();
    assert!(!text.is_empty());
    for secret in secrets {
        assert!(!text.contains(&secret[7..]) && !body.contains(&secret[7..]));
    }
    let any = grant(repo.as_ref(), "unbound", None, false).await;
    for pop in ["test-pop", "elsewhere"] {
        let router = router(AuthMode::Credentials, pop);
        assert_eq!(
            send(
                &router,
                "POST",
                PATH,
                &[("authorization", &any), ("cookie", &cookie)],
                Some(&json!({}))
            )
            .await
            .0,
            S::NO_CONTENT
        );
    }
    assert_eq!(
        send(
            &app(repo, false, false),
            "POST",
            PATH,
            &[("authorization", &good)],
            Some(&json!({}))
        )
        .await
        .0,
        S::SERVICE_UNAVAILABLE
    );
}

async fn post(
    router: &Router,
    token: &str,
    media: &str,
    body: Body,
) -> (StatusCode, HeaderMap, Value) {
    let request = Request::post(PATH)
        .header("authorization", token)
        .header("content-type", media)
        .body(body)
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 4096).await.unwrap();
    let value = if parts.status == StatusCode::NO_CONTENT {
        assert!(bytes.is_empty());
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (parts.status, parts.headers, value)
}

async fn detail(router: &Router, operator: &str) -> Value {
    let (status, _, body) = send(
        router,
        "GET",
        "/v1/health/detail",
        &[("authorization", operator)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["detector_watches"].take()
}

#[tokio::test(start_paused = true)]
async fn strict_heartbeat_body_and_read_deadline() {
    let repo = Arc::new(MockRepository::new());
    let token = grant(repo.as_ref(), "local", None, false).await;
    let op = bearer(&repo.mint_token_for_test("operator", TokenScope::Operator, None));
    let traffic = app(repo.clone(), true, true);
    let live = app(repo, false, true);
    let json = "application/json";
    for body in [
        r#"{"traffic_age_seconds":-1}"#,
        r#"{"traffic_age_seconds":1.5}"#,
        r#"{"traffic_age_seconds":"12"}"#,
        r#"{"traffic_age_seconds":NaN}"#,
        r#"{"traffic_age_seconds":18446744073709551616}"#,
        r#"{"source":"other"}"#,
        r#"{"pop":"other"}"#,
        r#"{"timestamp":"1999-01-01T00:00:00Z"}"#,
        r#"{"timestamp":"2099-01-01T00:00:00Z"}"#,
        r#"{"traffic_age_seconds":null,"traffic_age_seconds":1}"#,
        "{}{}",
        "[]",
        "[1]",
        "null",
        "12",
        "",
        "{",
    ] {
        let (status, _, error) = post(&traffic, &token, json, Body::from(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error["code"], "validation_failed");
    }
    for body in [
        r#"{"traffic_age_seconds":null}"#,
        r#"{"traffic_age_seconds":0}"#,
    ] {
        assert_eq!(
            post(&live, &token, json, Body::from(body)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    for media in ["text/plain", "application/jsonx", "application/other+json"] {
        assert_eq!(
            post(&traffic, &token, media, Body::from("{}")).await.0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }
    let stalled = Body::from_stream(stream::pending::<Result<String, std::io::Error>>());
    let start = tokio::time::Instant::now();
    let (status, _, error) = post(&traffic, &token, json, stalled).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(error["code"], "request_body_timeout");
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(
        detail(&traffic, &op).await[0]["last_heartbeat_age_seconds"],
        Value::Null
    );
    for streamed in [false, true] {
        for size in [1025, 1024] {
            let spaces = " ".repeat(size - 2);
            let body = if streamed {
                Body::from_stream(stream::iter([
                    Ok::<_, std::io::Error>("{}".to_owned()),
                    Ok(spaces),
                ]))
            } else {
                Body::from(format!("{{}}{spaces}"))
            };
            let (status, _, _) =
                post(&traffic, &token, "application/json; charset=utf-8", body).await;
            assert_eq!(
                status,
                if size == 1024 {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::PAYLOAD_TOO_LARGE
                }
            );
            advance(Duration::from_secs(1)).await;
        }
    }
    for body in [
        "{}",
        r#"{"traffic_age_seconds":null}"#,
        r#"{"traffic_age_seconds":7}"#,
    ] {
        assert_eq!(
            post(&traffic, &token, json, Body::from(body)).await.0,
            StatusCode::NO_CONTENT
        );
        advance(Duration::from_secs(1)).await;
    }
    let rows = detail(&traffic, &op).await;
    assert_eq!(rows[0]["source"], "fastnetmon");
    assert_eq!(rows[0]["interval_seconds"], 60);
    assert_eq!(rows[0]["traffic_age_seconds"], 8);
    assert_eq!(rows[0]["last_heartbeat_age_seconds"], 1);
    let (_, _, health) = send(&traffic, "GET", "/v1/health", &[], None).await;
    assert!(!health.contains("detector_watches"));
}

#[tokio::test(start_paused = true)]
async fn controller_bucket_is_shared_and_rotation_does_not_reset_source_quota() {
    let repo = Arc::new(MockRepository::new());
    let token = grant(repo.as_ref(), "one", None, false).await;
    let rotated = grant(repo.as_ref(), "two", None, false).await;
    let router = app(repo, false, true);
    let requests = (1..=51).map(|ip| {
        let peer = std::net::SocketAddr::from(([192, 0, 2, ip], 1234));
        router.clone().oneshot(
            Request::post(PATH)
                .extension(axum::extract::ConnectInfo(peer))
                .body(Body::empty())
                .unwrap(),
        )
    });
    let results = futures_util::future::join_all(requests).await;
    let statuses: Vec<_> = results.into_iter().map(|r| r.unwrap().status()).collect();
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::UNAUTHORIZED)
            .count(),
        50
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
            .count(),
        1
    );
    let beat = |token| post(&router, token, "application/json", Body::from("{}"));
    let (status, headers, _) = beat(&token).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers["retry-after"], "1");
    advance(Duration::from_millis(200)).await;
    assert_eq!(beat(&token).await.0, StatusCode::NO_CONTENT);
    advance(Duration::from_millis(999)).await;
    let (status, headers, body) = beat(&rotated).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers["retry-after"], "1");
    assert_eq!(body["code"], "rate_limited");
    advance(Duration::from_millis(1)).await;
    let (first, second) = tokio::join!(beat(&token), beat(&rotated));
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::NO_CONTENT, StatusCode::TOO_MANY_REQUESTS]
    );
}

async fn attack_state(pool: &sqlx::PgPool) -> String {
    sqlx::query_scalar(
        "SELECT json_build_array(
        (SELECT json_agg(e ORDER BY event_id) FROM events e),
        (SELECT json_agg(g ORDER BY group_id) FROM signal_groups g),
        (SELECT json_agg(s ORDER BY group_id, event_id) FROM signal_group_events s),
        (SELECT json_agg(m ORDER BY mitigation_id) FROM mitigations m))::text",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn postgres_heartbeat_leaves_attack_outcomes_groups_and_rules_unchanged() {
    let db = common::TestContext::new().await;
    let token = grant(db.repo.as_ref(), "feed", None, false).await;
    let other = bearer(
        &common::mint_token(db.repo.as_ref(), "other", TokenScope::Ingest, Some("other")).await,
    );
    let router = app(db.repo.clone(), true, true);
    // Suppress the optional use stamp, then disallow writes for heartbeats.
    sqlx::query("UPDATE api_tokens SET last_used_at = clock_timestamp()")
        .execute(&db.pool)
        .await
        .unwrap();
    let report = async |source: &str, victim: &str, auth: &str| {
        let event = json!({
            "event_id":"sample", "timestamp":jiff::Timestamp::now(),
            "source":source, "victim_ip":victim, "vector":"udp_flood",
            "pps":50000, "top_dst_ports":[53], "confidence":0.9
        });
        let (status, _, body) = send(
            &router,
            "POST",
            "/v1/events",
            &[("authorization", auth)],
            Some(&event),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let report: Value = serde_json::from_str(&body).unwrap();
        assert!(report["mitigation_id"].is_string(), "{body}");
        report["status"].clone()
    };
    let control = report("other", "203.0.113.11", &other).await;
    let before = attack_state(&db.pool).await;
    let read_only = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET default_transaction_read_only = on")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with((*db.pool.connect_options()).clone())
        .await
        .unwrap();
    let read_router = app(
        Arc::new(prefixd::db::Repository::new(read_only)),
        true,
        true,
    );
    for (auth, expected) in [
        (&token, StatusCode::NO_CONTENT),
        (&other, StatusCode::FORBIDDEN),
    ] {
        for receiver in [&router, &read_router] {
            let (status, _, body) = send(
                receiver,
                "POST",
                PATH,
                &[("authorization", auth)],
                Some(&json!({"traffic_age_seconds":0})),
            )
            .await;
            assert_eq!(status, expected, "{body}");
        }
    }
    assert_eq!(before, attack_state(&db.pool).await);
    assert_eq!(report("fastnetmon", "203.0.113.10", &token).await, control);
}
