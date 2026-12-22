#![forbid(unsafe_code)]
//! Exercise inspection through the production router and the real session store.
mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use common::TestContext;
use prefixd::{
    auth::token,
    config::{AuthMode, OperationMode},
    domain::{AccessWriter, OperatorRole, TokenScope},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tower::ServiceExt;
use tower_sessions::{
    SessionStore,
    cookie::time::{Duration as CookieDuration, OffsetDateTime},
    session::{Id, Record},
};
use tower_sessions_sqlx_store::PostgresStore;
use uuid::Uuid;

const PREVIEW: &str = "/v1/events/preview";
const SOURCE: &str = "preview-sample";

// This binary runs one test so no concurrent request can move an unlabeled counter.
fn counters() -> Vec<String> {
    let mut lines: Vec<_> = prefixd::observability::metrics::gather_metrics()
        .lines()
        .filter(|line| {
            [
                "prefixd_event",
                "prefixd_mitigation",
                "prefixd_guardrail",
                "prefixd_policy",
                "prefixd_signal",
                "prefixd_corrob",
                "prefixd_correlation",
                "prefixd_escalation",
            ]
            .iter()
            .any(|p| line.starts_with(p))
        })
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines
}
type Snapshot = BTreeMap<String, Vec<String>>;

async fn snapshot(ctx: &TestContext) -> Snapshot {
    let tables: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_schema::text, table_name::text FROM information_schema.tables
         WHERE table_type = 'BASE TABLE' AND table_schema IN ('public', 'tower_sessions')",
    )
    .fetch_all(&ctx.pool)
    .await
    .unwrap();
    let mut snapshot = BTreeMap::new();
    for (schema, table) in tables {
        // Only quoted identifiers from the isolated test database catalog.
        let quote = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
        let sql = format!(
            "SELECT to_jsonb(t)::text FROM {}.{} t ORDER BY 1",
            quote(&schema),
            quote(&table)
        );
        let rows = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_all(&ctx.pool)
            .await
            .unwrap();
        snapshot.insert(format!("{schema}.{table}"), rows);
    }
    snapshot
}

fn files(dir: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

async fn cookie(ctx: &TestContext, name: &str, role: OperatorRole, stale: bool) -> String {
    let hash = "session-fixture";
    let op = ctx
        .repo
        .create_operator(name, hash, role, None, &AccessWriter::LocalCli)
        .await
        .unwrap();
    let id = Id::default();
    let auth_hash = if stale { "previous" } else { hash };
    let data = [
        (
            "axum-login.data".into(),
            json!({"user_id":op.operator_id,"auth_hash":auth_hash.as_bytes()}),
        ),
        (
            prefixd::auth::SIGNED_IN_AT.into(),
            json!(Utc::now().timestamp()),
        ),
    ]
    .into();
    PostgresStore::new(ctx.pool.clone())
        .save(&Record {
            id,
            data,
            expiry_date: OffsetDateTime::now_utc() + CookieDuration::hours(2),
        })
        .await
        .unwrap();
    format!("id={id}")
}

async fn mint(ctx: &TestContext, name: &str, scope: TokenScope) -> (Uuid, String) {
    let request = token::NewToken {
        name: name.into(),
        scope,
        expires_at: None,
        source: (scope == TokenScope::Ingest).then(|| SOURCE.into()),
        pop: (name == "foreign").then(|| "another-pop".into()),
    };
    let (record, secret) = token::create(
        ctx.repo.as_ref(),
        request,
        "fixture",
        &AccessWriter::LocalCli,
        Utc::now(),
    )
    .await
    .unwrap();
    (record.token_id, format!("Bearer {secret}"))
}

// A normal Bearer request claims its stamp before spawning the background
// write and drops the claim on completion. No scheduler timing assumptions.
async fn drain_stamps(ids: &[Uuid]) {
    tokio::time::timeout(Duration::from_secs(5), async {
        for id in ids {
            while token::claim_stamp(*id).is_none() {
                tokio::task::yield_now().await;
            }
        }
    })
    .await
    .expect("token stamps completed");
}

async fn send(
    app: &Router,
    path: &str,
    credential: &str,
    cookie: &str,
    body: &str,
    expected: StatusCode,
) -> Value {
    let mut request = if body.is_empty() {
        Request::get(path)
    } else {
        Request::post(path)
    };
    if !credential.is_empty() {
        request = request.header(header::AUTHORIZATION, credential);
    }
    if !cookie.is_empty() {
        request = request.header(header::COOKIE, cookie);
    }
    let read = Arc::new(AtomicBool::new(false));
    let seen = read.clone();
    let data = body.to_owned();
    let stream = Body::from_stream(futures_util::stream::once(async move {
        seen.store(true, Ordering::SeqCst);
        Ok::<_, std::io::Error>(data)
    }));
    let request = request
        .header(header::CONTENT_TYPE, "application/json")
        .body(stream)
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    if path == PREVIEW {
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(
            read.load(Ordering::SeqCst),
            !matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        );
    } else if path == "/v1/auth/me" {
        assert!(response.headers().contains_key(header::SET_COOKIE));
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, expected, "{path}: {value}");
    value
}

#[tokio::test]
async fn preview_leaves_database_files_and_credentials_unchanged() {
    use StatusCode as S;
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = TestContext::with_config_dir(dir.path()).await;
    let state = Arc::get_mut(&mut ctx.state).unwrap();
    state.settings.http.auth.mode = AuthMode::Credentials;
    state.settings.mode = OperationMode::Enforced;
    let app = ctx.router().await;
    for (name, data) in [
        ("inventory.yaml", include_str!("../configs/inventory.yaml")),
        ("playbooks.yaml", include_str!("../configs/playbooks.yaml")),
    ] {
        common::write_yaml(dir.path(), name, data);
    }
    let admin = cookie(&ctx, "admin", OperatorRole::Admin, false).await;
    let operator = cookie(&ctx, "operator", OperatorRole::Operator, false).await;
    let viewer = cookie(&ctx, "viewer", OperatorRole::Viewer, false).await;
    let stale = cookie(&ctx, "stale", OperatorRole::Admin, true).await;
    let (a, admin_token) = mint(&ctx, "admin", TokenScope::Admin).await;
    let (o, operator_token) = mint(&ctx, "operator", TokenScope::Operator).await;
    let (i, ingest) = mint(&ctx, "ingest", TokenScope::Ingest).await;
    let (e, expired) = mint(&ctx, "expired", TokenScope::Operator).await;
    let (r, revoked) = mint(&ctx, "revoked", TokenScope::Operator).await;
    let (p, foreign) = mint(&ctx, "foreign", TokenScope::Admin).await;
    sqlx::query(
        "UPDATE api_tokens SET expires_at = NOW() - interval '1 minute' WHERE token_id = $1",
    )
    .bind(e)
    .execute(&ctx.pool)
    .await
    .unwrap();
    token::revoke(ctx.repo.as_ref(), "revoked", "fixture", Utc::now())
        .await
        .unwrap();
    let before = snapshot(&ctx).await;
    let metrics = counters();
    let original = files(dir.path());
    let mut event = json!({"source":SOURCE,"victim_ip":"203.0.113.10","vector":"udp_flood","top_dst_ports":[53,123]});
    let request = json!({"event":event,"policy":{"kind":"loaded"}}).to_string();
    for (token, cookie) in [
        ("", &admin),
        ("", &operator),
        (admin_token.as_str(), &viewer),
        (operator_token.as_str(), &stale),
    ] {
        let report = send(&app, PREVIEW, token, cookie, &request, S::OK).await;
        assert_eq!(
            report["notice"],
            "Policy and current checks only. Ingest checks again."
        );
        assert_eq!(report["inventory"]["customer_id"], "cust_integration");
        assert_eq!(report["policy"]["rules"][0]["rate_bps"], 10_000_000);
        assert!(report.get("admission").is_none());
        assert_eq!(
            report["not_checked"],
            json!([
                "quotas",
                "safelist",
                "pause",
                "existing_rules",
                "pending_rules",
                "diversions",
                "correlation_group",
                "detector_credentials",
                "adapter_mapping",
                "duplicates",
                "speaker",
                "router"
            ])
        );
    }
    for (token, cookie, status) in [
        ("", "", S::UNAUTHORIZED),
        ("", stale.as_str(), S::UNAUTHORIZED),
        ("", viewer.as_str(), S::FORBIDDEN),
        (&ingest, "", S::FORBIDDEN),
        (&ingest, &admin, S::FORBIDDEN),
        (&expired, "", S::UNAUTHORIZED),
        (&revoked, "", S::UNAUTHORIZED),
        (&foreign, "", S::FORBIDDEN),
        ("Bearer invalid", &admin, S::UNAUTHORIZED),
        (&admin_token, "", S::BAD_REQUEST),
    ] {
        send(&app, PREVIEW, token, cookie, "{", status).await;
    }
    for (key, value) in [("victim_ip", "198.51.100.10"), ("vector", "icmp_flood")] {
        let mut sample = event.clone();
        sample[key] = json!(value);
        let body = json!({"event":sample,"policy":{"kind":"loaded"}}).to_string();
        let report = send(&app, PREVIEW, &operator_token, "", &body, S::OK).await;
        assert_eq!(report["policy"]["rules"], json!([]));
        if key == "victim_ip" {
            assert_eq!(report["inventory"]["status"], "unowned");
        } else {
            assert_eq!(report["policy"]["status"], "no_match");
        }
    }
    drain_stamps(&[a, o, i, e, r, p]).await;
    let after = snapshot(&ctx).await;
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>()
    );
    for (table, rows) in &before {
        assert!(after[table] == *rows, "preview changed {table}");
    }
    assert_eq!(files(dir.path()), original);
    assert_eq!(metrics, counters());

    // Same credentials, ordinary routes: all three inspection tripwires fire.
    send(&app, "/v1/mitigations", &operator_token, "", "", S::OK).await;
    drain_stamps(&[o]).await;
    let stamped = snapshot(&ctx).await;
    assert!(before["public.api_tokens"] != stamped["public.api_tokens"]);
    send(&app, "/v1/auth/me", "", &admin, "", S::OK).await;
    let refreshed = snapshot(&ctx).await;
    let sessions = "tower_sessions.session";
    assert!(before[sessions] != refreshed[sessions]);
    send(&app, "/v1/health/detail", "", &stale, "", S::UNAUTHORIZED).await;
    assert_eq!(
        snapshot(&ctx).await[sessions].len() + 1,
        refreshed[sessions].len()
    );
    event["timestamp"] = json!(Utc::now());
    send(
        &app,
        "/v1/events",
        &ingest,
        "",
        &event.to_string(),
        S::ACCEPTED,
    )
    .await;
    drain_stamps(&[i]).await;
    let admitted = snapshot(&ctx).await;
    assert_ne!(metrics, counters());
    for table in ["public.events", "public.mitigations"] {
        assert!(admitted[table].len() > before[table].len(), "{table}");
    }

    // Preview takes the sizes and sources ingest takes. PostgreSQL text can't
    // hold NUL, so ingest never admits such a source and preview refuses it.
    for (key, value, preview, ingest) in [
        ("bps", json!(-1), S::OK, S::ACCEPTED),
        ("pps", json!(-1), S::OK, S::ACCEPTED),
        ("source", json!(" "), S::OK, S::ACCEPTED),
        (
            "source",
            json!("a\0b"),
            S::BAD_REQUEST,
            S::SERVICE_UNAVAILABLE,
        ),
    ] {
        let mut ban = event.clone();
        ban[key] = value;
        let mut sample = ban.clone();
        sample.as_object_mut().unwrap().remove("timestamp");
        let body = json!({"event":sample,"policy":{"kind":"loaded"}}).to_string();
        send(&app, PREVIEW, &admin_token, "", &body, preview).await;
        send(
            &app,
            "/v1/events",
            &admin_token,
            "",
            &ban.to_string(),
            ingest,
        )
        .await;
    }
}
