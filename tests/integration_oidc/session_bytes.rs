//! The bytes of stored dashboard sessions, pinned before the session-store and
//! sqlx upgrade (ADR 037, step 0).
//!
//! The current stack (tower-sessions 0.14, tower-sessions-sqlx-store 0.15.0,
//! axum-login 0.18 and sqlx 0.8) wrote the fixtures in `tests/fixtures/sessions/`.
//! Each upgrade step runs this test unchanged: the same records must still
//! encode to the same bytes, and the committed rows must still load through the
//! production router.
//!
//! Byte equality depends on two things. Each record's `data` map holds one key,
//! `axum-login.data`, and serde_json is built without `preserve_order`, so the
//! JSON objects inside it encode in sorted key order. A second key, or that
//! feature, would make map order part of the bytes, and this test would then
//! have to compare decoded records instead.
//!
//! To regenerate the fixtures, run this test with
//! `PREFIXD_BLESS_SESSION_FIXTURES=1`. Do that only on the stack that wrote the
//! rows operators already have, never to make an upgrade pass. That run writes
//! the fixtures and then fails, so new bytes are always reviewed and committed
//! before any run can pass with them. Any other value compares as usual.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use axum::http::{StatusCode, header};
use prefixd::auth::SessionId;
use prefixd::domain::OperatorRole;
use serde_json::{Value, json};
use tower_sessions::SessionStore;
use tower_sessions::cookie::time::OffsetDateTime;
use tower_sessions::session::{Id, Record};
use tower_sessions_sqlx_store::PostgresStore;
use uuid::Uuid;

use crate::fixture::{Browser, World, issuer_test};

const BLESS: &str = "PREFIXD_BLESS_SESSION_FIXTURES";
const LOCAL: Id = Id(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
const DIRECTORY: Id = Id(0x1032_5476_98ba_dcfe_efcd_ab89_6745_2301);
const OPERATOR: Uuid = Uuid::from_u128(0x6a1c4f2e_0000_4000_8000_000000000001);
const OTHER_OPERATOR: Uuid = Uuid::from_u128(0x6a1c4f2e_0000_4000_8000_000000000002);
const ACCOUNT: Uuid = Uuid::from_u128(0x6a1c4f2e_0000_4000_8000_000000000003);
const OTHER_ACCOUNT: Uuid = Uuid::from_u128(0x6a1c4f2e_0000_4000_8000_000000000004);
const GRANT: Uuid = Uuid::from_u128(0x6a1c4f2e_0000_4000_8000_000000000005);
const HASH: &str = "$argon2id$golden-session-fixture";

/// What axum-login stores for a signed-in user: its `Data { user_id, auth_hash }`
/// under its default key.
fn data(user: SessionId, auth_hash: &[u8]) -> HashMap<String, Value> {
    [(
        "axum-login.data".to_owned(),
        json!({"user_id": user, "auth_hash": auth_hash}),
    )]
    .into()
}

fn record(id: Id, user: SessionId, auth_hash: &[u8]) -> Record {
    Record {
        id,
        data: data(user, auth_hash),
        // 3000-01-01T00:00:00.123456Z: a nonzero fraction, as a real sign-in
        // writes, at the microsecond precision `timestamptz` keeps.
        expiry_date: OffsetDateTime::from_unix_timestamp_nanos(32_503_680_000_123_456_000).unwrap(),
    }
}

/// One stored row: its `data` bytes and its `expiry_date` in UTC.
#[derive(Debug, PartialEq)]
struct Row {
    data: Vec<u8>,
    expiry: String,
}

impl Row {
    fn path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/sessions")
            .join(format!("{name}.session"))
    }

    fn encode(&self) -> String {
        format!(
            "data: {}\nexpiry_date: {}\n",
            hex::encode(&self.data),
            self.expiry
        )
    }

    /// The committed fixture, after writing `self` to it when blessing.
    fn fixture(&self, name: &str) -> Row {
        let path = Self::path(name);
        if blessing() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, self.encode()).unwrap();
        }
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}; see {BLESS}", path.display()));
        let field = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap_or_else(|| panic!("{} has no {key}", path.display()))
                .to_owned()
        };
        Row {
            data: hex::decode(field("data: ")).unwrap(),
            expiry: field("expiry_date: "),
        }
    }
}

/// Only exactly `1` regenerates the fixtures.
fn blessing() -> bool {
    std::env::var(BLESS).is_ok_and(|value| value == "1")
}

async fn stored(w: &World, id: Id) -> Option<Row> {
    let row: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT data, to_char(expiry_date AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
         FROM tower_sessions.session WHERE id = $1",
    )
    .bind(id.to_string())
    .fetch_optional(&w.ctx.pool)
    .await
    .unwrap();
    row.map(|(data, expiry)| Row { data, expiry })
}

/// Replace every stored session with one row, written with raw SQL.
async fn install(w: &World, id: Id, data: &[u8], expiry: &str) {
    w.execute("DELETE FROM tower_sessions.session").await;
    sqlx::query(
        "INSERT INTO tower_sessions.session (id, data, expiry_date) VALUES ($1, $2, $3::timestamptz)",
    )
    .bind(id.to_string())
    .bind(data)
    .bind(expiry)
    .execute(&w.ctx.pool)
    .await
    .unwrap();
}

/// `bytes` with its one occurrence of `from` replaced by `to`, of equal length.
fn swap(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    let (from, to) = (from.as_bytes(), to.as_bytes());
    assert_eq!(from.len(), to.len());
    let at: Vec<_> = (0..=bytes.len() - from.len())
        .filter(|&i| &bytes[i..i + from.len()] == from)
        .collect();
    assert_eq!(at.len(), 1, "{}", String::from_utf8_lossy(from));
    let mut out = bytes.to_vec();
    out[at[0]..at[0] + to.len()].copy_from_slice(to);
    out
}

/// A browser that holds only the session cookie for `id`.
fn browser(id: Id) -> Browser {
    let mut browser = Browser::default();
    browser.cookies.insert("id".into(), id.to_string());
    browser
}

/// The data a sign-in stored, less its sign-in time. Fixture records have no
/// sign-in time, like every session stored before the idle refresh; the sign-in
/// time only has to be recent.
async fn loaded(store: &PostgresStore, browser: &Browser) -> HashMap<String, Value> {
    let id = browser.session().unwrap().parse().unwrap();
    let mut data = store
        .load(&id)
        .await
        .unwrap()
        .expect("a stored session")
        .data;
    let signed_in = data
        .remove(prefixd::auth::SIGNED_IN_AT)
        .and_then(|at| at.as_i64())
        .expect("a sign-in time");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!(
        (now - 300..=now).contains(&signed_in),
        "signed in at {signed_in}"
    );
    data
}

static PANICS: AtomicUsize = AtomicUsize::new(0);

issuer_test!(stored_session_bytes_load_on_the_current_stack, |env| {
    // This child process runs only this test, so the hook sees only its panics,
    // including any in a spawned task.
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, SeqCst);
        default(info);
    }));
    let w = World::new(&env).await;
    let app = w.app().await;
    let store = PostgresStore::new(w.ctx.pool.clone());

    // The fixtures hold what the real sign-ins store, apart from a fixed ID and
    // expiry and the sign-in time that sign-ins now add. A password sign-in:
    w.local("cross", OperatorRole::Viewer).await;
    let mut password = Browser::default();
    assert_eq!(
        password.password(&app, "cross").await.status,
        StatusCode::OK
    );
    let (operator, hash): (Uuid, String) =
        sqlx::query_as("SELECT operator_id, password_hash FROM operators WHERE username = 'cross'")
            .fetch_one(&w.ctx.pool)
            .await
            .unwrap();
    assert_eq!(
        loaded(&store, &password).await,
        data(SessionId::Local(operator), hash.as_bytes())
    );
    // And a directory sign-in through the issuer.
    let mut directory = Browser::default();
    directory.sign_in(&app, &w.issuer).await;
    let (account, grant): (Uuid, Uuid) =
        sqlx::query_as("SELECT identity_id, grant_id FROM oidc_grants")
            .fetch_one(&w.ctx.pool)
            .await
            .unwrap();
    assert_eq!(
        loaded(&store, &directory).await,
        data(SessionId::Directory { account, grant }, grant.as_bytes())
    );

    // The bytes the store writes for the fixed records.
    w.execute("DELETE FROM tower_sessions.session").await;
    let mut fixtures = Vec::new();
    for (name, record) in [
        (
            "local",
            record(LOCAL, SessionId::Local(OPERATOR), HASH.as_bytes()),
        ),
        (
            "directory",
            record(
                DIRECTORY,
                SessionId::Directory {
                    account: ACCOUNT,
                    grant: GRANT,
                },
                GRANT.as_bytes(),
            ),
        ),
    ] {
        store.save(&record).await.unwrap();
        let row = stored(&w, record.id).await.unwrap();
        let fixture = row.fixture(name);
        assert_eq!(row.encode(), fixture.encode(), "{name}");
        fixtures.push(fixture);
    }
    assert!(
        !blessing(),
        "{BLESS}=1 regenerated tests/fixtures/sessions/; review and commit them, then run without it"
    );
    let [local, dir] = <[Row; 2]>::try_from(fixtures).unwrap();

    // The accounts the fixtures name. The grant takes the configuration hash of
    // the real one, and the other operator is an admin, so loading it would show.
    w.execute(&format!(
        "INSERT INTO operators (operator_id, username, password_hash, role) VALUES
             ('{OPERATOR}', 'golden', '{HASH}', 'operator'),
             ('{OTHER_OPERATOR}', 'other', '$argon2id$other', 'admin');
         INSERT INTO oidc_identities (identity_id, issuer, subject) VALUES
             ('{ACCOUNT}', 'https://issuer.example.org', 'golden'),
             ('{OTHER_ACCOUNT}', 'https://issuer.example.org', 'other')"
    ))
    .await;
    let insert_grant = format!(
        "INSERT INTO oidc_grants (grant_id, identity_id, role, config_hash, expires_at)
             SELECT '{GRANT}', '{ACCOUNT}', 'admin', config_hash, NOW() + INTERVAL '1 hour'
             FROM oidc_grants WHERE grant_id = '{grant}'"
    );
    assert_eq!(w.execute(&insert_grant).await, 1);

    // The local fixture loads its operator and role.
    install(&w, LOCAL, &local.data, &local.expiry).await;
    let mut b = browser(LOCAL);
    let me = b.me(&app).await.expect("the local fixture loads");
    assert_eq!(
        (&me["operator_id"], &me["username"], &me["role"]),
        (&json!(OPERATOR), &json!("golden"), &json!("operator"))
    );
    assert_eq!(b.get(&app, "/v1/audit").await.status, StatusCode::OK);
    assert_eq!(
        b.get(&app, "/v1/operators").await.status,
        StatusCode::FORBIDDEN
    );
    // A changed password ends it.
    w.execute(&format!(
        "UPDATE operators SET password_hash = '$argon2id$changed' WHERE operator_id = '{OPERATOR}'"
    ))
    .await;
    assert!(b.me(&app).await.is_none(), "outlived a password change");
    assert_eq!(stored(&w, LOCAL).await, None, "not flushed");
    w.execute(&format!(
        "UPDATE operators SET password_hash = '{HASH}' WHERE operator_id = '{OPERATOR}'"
    ))
    .await;

    // The directory fixture loads its account and the grant's role.
    install(&w, DIRECTORY, &dir.data, &dir.expiry).await;
    let mut b = browser(DIRECTORY);
    let me = b.me(&app).await.expect("the directory fixture loads");
    assert_eq!(
        (&me["operator_id"], &me["username"], &me["role"]),
        (
            &json!(ACCOUNT),
            &json!(format!("oidc:{ACCOUNT}")),
            &json!("admin")
        )
    );
    assert_eq!(b.get(&app, "/v1/operators").await.status, StatusCode::OK);
    // A stalled grant lookup must not sign the browser out.
    let mut lock = w.ctx.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE oidc_grants IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        b.get(&app, "/v1/auth/me"),
    )
    .await
    .expect("directory lookup remained blocked");
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b.session(), Some(DIRECTORY.to_string()));
    lock.rollback().await.unwrap();
    assert!(b.me(&app).await.is_some());

    // The grant's deadline ends it, while the session row lasts for days.
    let expire = format!(
        "UPDATE oidc_grants SET created_at = NOW() - INTERVAL '2 hours', \
         expires_at = NOW() - INTERVAL '1 second' WHERE grant_id = '{GRANT}'"
    );
    assert_eq!(w.execute(&expire).await, 1);
    assert!(b.me(&app).await.is_none(), "outlived its grant");
    assert!(stored(&w, DIRECTORY).await.is_some(), "precondition");
    // The controller's cleanup may already have deleted the expired grant, so
    // replace it rather than update it.
    w.execute(&format!(
        "DELETE FROM oidc_grants WHERE grant_id = '{GRANT}'"
    ))
    .await;
    assert_eq!(w.execute(&insert_grant).await, 1);
    assert!(b.me(&app).await.is_some(), "the grant is valid again");

    // A corrupt blob fails closed before routing, and the cookie stays.
    install(&w, LOCAL, b"\xc1 not a record", &local.expiry).await;
    let mut b = browser(LOCAL);
    let reply = b.get(&app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR, "{reply:?}");
    assert!(reply.headers.get(header::SET_COOKIE).is_none(), "{reply:?}");
    assert_eq!(b.session(), Some(LOCAL.to_string()));
    assert!(stored(&w, LOCAL).await.is_some());

    // The local fixture naming another operator keeps the first one's hash: no
    // one loads, and axum-login flushes the session. So does a changed hash.
    for (case, tampered) in [
        (
            "other operator",
            swap(
                &local.data,
                &OPERATOR.to_string(),
                &OTHER_OPERATOR.to_string(),
            ),
        ),
        ("other hash", swap(&local.data, "fixture", "mixture")),
    ] {
        install(&w, LOCAL, &tampered, &local.expiry).await;
        let mut b = browser(LOCAL);
        let reply = b.get(&app, "/v1/auth/me").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{case}: {reply:?}");
        assert_eq!(stored(&w, LOCAL).await, None, "{case}: not flushed");
        assert_eq!(b.session(), None, "{case}: cookie kept");
    }

    // The directory fixture naming another account with the same grant: the
    // lookup matches nothing, so no one loads.
    let tampered = swap(&dir.data, &ACCOUNT.to_string(), &OTHER_ACCOUNT.to_string());
    install(&w, DIRECTORY, &tampered, &dir.expiry).await;
    let reply = browser(DIRECTORY).get(&app, "/v1/auth/me").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{reply:?}");
    // No user is not a hash mismatch, so the session is refused but kept.
    assert!(stored(&w, DIRECTORY).await.is_some());

    assert_eq!(PANICS.load(SeqCst), 0, "something panicked");
});
