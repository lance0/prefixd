use std::time::Duration;

use super::routes::{diversion, insert_diversion};
use argon2::{PasswordHasher, PasswordVerifier};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use prefixd::db::{Repository, RepositoryTrait};
use prefixd::domain::{NewOidcGrant, NewOidcLogin, OidcLoginSecrets, OperatorRole};
use prefixd::scrubber::DiversionStatus;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use super::Fixture;

const OPERATOR_IDENTITY_CHANGED: &str = "operator identity or role changed";
const UNSUPPORTED_VERIFIER: &str = "unsupported local password verifier";
const NO_LOCAL_ADMIN: &str = "rollback would leave no usable local Admin";
const TOKEN_IDENTITY_CHANGED: &str = "token identity changed";
const DIRECTORY_IDENTITY_DIFFERS: &str = "directory identity or cutoff differs";
const SEQUENCE_LAYOUT: &str = "sequence layout unsupported or exhausted";
const VISIBILITY_OWNERSHIP: &str =
    "rollback requires complete database visibility and target sequence ownership";
const SCRUBBER_SEQUENCE: &str = "scrubber_admission_revision";
const OIDC_SEQUENCE: &str = "oidc_sign_in_order";
const CANARY: &str = "CANARY-ROLLBACK-secret-0001";

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn admin_id() -> Uuid {
    Uuid::parse_str(super::ADMIN_ID).expect("baseline admin id")
}

fn at(seconds: i64) -> Timestamp {
    jiff::Timestamp::from_second(seconds).expect("valid timestamp")
}

fn admin_hash() -> &'static str {
    super::ADMIN_PASSWORD_HASH
}

fn count(json: &Value, key: &str) -> u64 {
    json["counts"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("missing count {key} in {json}"))
}

fn floor(json: &Value, key: &str) -> i64 {
    json["sequence_floors"][key]
        .as_i64()
        .unwrap_or_else(|| panic!("missing sequence floor {key} in {json}"))
}

fn has_blocker(json: &Value, message: &str, expected_id: Uuid) -> bool {
    let expected_id = expected_id.to_string();
    json["blockers"].as_array().is_some_and(|blockers| {
        blockers.iter().any(|blocker| {
            blocker["message"].as_str() == Some(message)
                && blocker["id"].as_str() == Some(expected_id.as_str())
        })
    })
}

fn blocker_count(json: &Value, message: &str) -> usize {
    json["blockers"].as_array().map_or(0, |blockers| {
        blockers
            .iter()
            .filter(|blocker| blocker["message"].as_str() == Some(message))
            .count()
    })
}

async fn insert_operator(pool: &PgPool, operator_id: Uuid, username: &str, role: &str, hash: &str) {
    sqlx::query(
        "INSERT INTO public.operators (operator_id, username, password_hash, role, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(operator_id)
    .bind(username)
    .bind(hash)
    .bind(role)
    .bind(at(1_700_000_000).to_sqlx())
    .execute(pool)
    .await
    .expect("insert operator");
}

struct TokenSeed {
    id: Uuid,
    name: String,
    scope: &'static str,
    source: Option<&'static str>,
    pop: Option<&'static str>,
    expires_at: Option<Timestamp>,
    revoked_at: Option<Timestamp>,
    revoked_by: Option<&'static str>,
    hash: Vec<u8>,
}

impl TokenSeed {
    fn new(token_id: Uuid, name: &str) -> Self {
        let mut hash = vec![0u8; 32];
        let bytes = token_id.as_bytes();
        hash[..16].copy_from_slice(bytes);
        hash[16..].copy_from_slice(bytes);
        Self {
            id: token_id,
            name: name.into(),
            scope: "operator",
            source: None,
            pop: None,
            expires_at: None,
            revoked_at: None,
            revoked_by: None,
            hash,
        }
    }
}

async fn insert_token(pool: &PgPool, token: &TokenSeed) {
    sqlx::query(
        "INSERT INTO public.api_tokens \
         (token_id, name, token_hash, scope, source, pop, created_at, created_by, \
          expires_at, revoked_at, revoked_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'fixture', $8, $9, $10)",
    )
    .bind(token.id)
    .bind(&token.name)
    .bind(token.hash.as_slice())
    .bind(token.scope)
    .bind(token.source)
    .bind(token.pop)
    .bind(at(1_700_000_000).to_sqlx())
    .bind(token.expires_at.map(ToSqlx::to_sqlx))
    .bind(token.revoked_at.map(ToSqlx::to_sqlx))
    .bind(token.revoked_by)
    .execute(pool)
    .await
    .expect("insert token");
}

async fn insert_identity(
    pool: &PgPool,
    identity_id: Uuid,
    issuer: &str,
    subject: &str,
    deleted_at: Option<Timestamp>,
    sign_in_cutoff: i64,
) {
    sqlx::query(
        "INSERT INTO public.oidc_identities \
         (identity_id, issuer, subject, created_at, last_login_at, deleted_at, sign_in_cutoff) \
         VALUES ($1, $2, $3, $4, $4, $5, $6)",
    )
    .bind(identity_id)
    .bind(issuer)
    .bind(subject)
    .bind(at(1_700_000_000).to_sqlx())
    .bind(deleted_at.map(ToSqlx::to_sqlx))
    .bind(sign_in_cutoff)
    .execute(pool)
    .await
    .expect("insert oidc identity");
}

async fn insert_grant(pool: &PgPool, identity_id: Uuid) {
    sqlx::query(
        "INSERT INTO public.oidc_grants \
         (identity_id, role, config_hash, created_at, expires_at) \
         VALUES ($1, 'viewer', $2, $3, $4)",
    )
    .bind(identity_id)
    .bind(vec![0x11u8; 32])
    .bind(at(1_700_000_000).to_sqlx())
    .bind(at(1_700_003_600).to_sqlx())
    .execute(pool)
    .await
    .expect("insert oidc grant");
}

async fn insert_login(pool: &PgPool, login_id: Uuid, start_order: i64, secret: &str) {
    let mut state_hash = [0u8; 32];
    state_hash[..16].copy_from_slice(login_id.as_bytes());
    state_hash[16..].copy_from_slice(login_id.as_bytes());
    sqlx::query(
        "INSERT INTO public.oidc_logins \
         (state_hash, browser_hash, config_hash, nonce, pkce_verifier, start_order, expires_at) \
         VALUES ($1, $2, $3, $4, $4, $5, $6)",
    )
    .bind(&state_hash[..])
    .bind(vec![0x22u8; 32])
    .bind(vec![0x33u8; 32])
    .bind(secret)
    .bind(start_order)
    .bind(at(1_900_000_000).to_sqlx())
    .execute(pool)
    .await
    .expect("insert oidc login");
}

async fn insert_session(pool: &PgPool, session_id: &str, data: &[u8]) {
    sqlx::query("INSERT INTO tower_sessions.session (id, data, expiry_date) VALUES ($1, $2, $3)")
        .bind(session_id)
        .bind(data)
        .bind(at(1_900_000_000).to_sqlx())
        .execute(pool)
        .await
        .expect("insert session");
}

async fn insert_pref(pool: &PgPool, operator_id: Uuid, muted: &str) {
    sqlx::query(
        "INSERT INTO public.notification_preferences (operator_id, muted_events) \
         VALUES ($1, ARRAY[$2]::text[])",
    )
    .bind(operator_id)
    .bind(muted)
    .execute(pool)
    .await
    .expect("insert notification preference");
}

async fn ensure_limited_role(pool: &PgPool) {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'rollback_limited')",
    )
    .fetch_one(pool)
    .await
    .expect("check role");
    if !exists {
        sqlx::query("CREATE ROLE rollback_limited LOGIN PASSWORD 'rollback_limited_password'")
            .execute(pool)
            .await
            .expect("create limited role");
    }
}

async fn grant_limited_target(pool: &PgPool) {
    for sql in [
        "ALTER ROLE rollback_limited SET log_parameter_max_length = 0",
        "ALTER ROLE rollback_limited SET log_parameter_max_length_on_error = 0",
        "GRANT USAGE ON SCHEMA public TO rollback_limited",
        "GRANT USAGE ON SCHEMA tower_sessions TO rollback_limited",
        "GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public TO rollback_limited",
        "GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA tower_sessions TO rollback_limited",
        "GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO rollback_limited",
        "GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO rollback_limited",
    ] {
        sqlx::query(sql)
            .execute(pool)
            .await
            .expect("grant limited role");
    }
}

fn limited_url(url: &str) -> String {
    let rest = url
        .strip_prefix("postgres://postgres:postgres@")
        .expect("baseline database URL prefix");
    format!("postgres://rollback_limited:rollback_limited_password@{rest}")
}

pub(super) async fn cases(f: &super::Fixture) {
    clean_baseline(f).await;
    operators_projection(f).await;
    operators_identity_drift(f).await;
    operators_unsupported_verifiers(f).await;
    operators_admin_cases(f).await;
    tokens_projection(f).await;
    tokens_identity_drift(f).await;
    directory_projection(f).await;
    directory_blockers(f).await;
    canaries_are_never_printed(f).await;
    sequences_uncalled(f).await;
    sequences_row_maxima(f).await;
    sequences_scrubber_row_max(f).await;
    sequences_catalog_invalid(f).await;
    sequences_exhausted(f).await;
    sequences_target_ownership(f).await;
}

async fn clean_baseline(f: &Fixture) {
    f.reset().await;
    let json = f.preview(0).await;
    for key in [
        "operators_deleted",
        "operators_source_only",
        "operators_password_updated",
        "notification_preferences_deleted",
        "tokens_revoked",
        "tokens_source_only",
        "oidc_identities_tombstoned",
        "oidc_cutoffs_raised",
        "oidc_grants_deleted",
        "oidc_logins_deleted",
        "sessions_deleted",
    ] {
        assert_eq!(count(&json, key), 0, "{key}");
    }
    assert_eq!(count(&json, "admins_surviving"), 1);
    assert_eq!(floor(&json, SCRUBBER_SEQUENCE), 2);
    assert_eq!(floor(&json, OIDC_SEQUENCE), 2);
    assert!(json["blockers"].as_array().is_some_and(Vec::is_empty));
}

async fn operators_projection(f: &Fixture) {
    f.reset().await;
    let rotated_hash = argon2::Argon2::default()
        .hash_password(b"rollback-rotated-password")
        .expect("hash")
        .to_string();
    // Shared UUID: password rotated on source.
    let rotated = id(0x1000_0000_0000_4000_8000_0000_0000_0001);
    insert_operator(&f.s, rotated, "rotated", "viewer", &rotated_hash).await;
    insert_operator(&f.t, rotated, "rotated", "viewer", admin_hash()).await;
    // Same username reused with a different UUID and a lower role.
    let source_reused = id(0x1000_0000_0000_4000_8000_0000_0000_0002);
    let target_reused = id(0x1000_0000_0000_4000_8000_0000_0000_0003);
    insert_operator(&f.s, source_reused, "reused", "admin", admin_hash()).await;
    insert_operator(&f.t, target_reused, "reused", "viewer", admin_hash()).await;
    insert_pref(&f.t, target_reused, "rollback-muted").await;
    // Target-only local removed with its preferences.
    let removed = id(0x1000_0000_0000_4000_8000_0000_0000_0004);
    insert_operator(&f.t, removed, "removed-local", "operator", admin_hash()).await;
    insert_pref(&f.t, removed, "rollback-muted").await;
    // Source-only admin is lost, not created on target.
    let source_admin = id(0x1000_0000_0000_4000_8000_0000_0000_0005);
    insert_operator(&f.s, source_admin, "source-admin", "admin", admin_hash()).await;
    // Preferences of a surviving local are kept.
    insert_pref(&f.t, admin_id(), "rollback-muted").await;

    let json = f.preview(0).await;
    assert_eq!(count(&json, "operators_deleted"), 2);
    assert_eq!(count(&json, "operators_source_only"), 2);
    assert_eq!(count(&json, "operators_password_updated"), 1);
    assert_eq!(count(&json, "admins_surviving"), 1);
    assert_eq!(count(&json, "notification_preferences_deleted"), 2);
}

async fn operators_identity_drift(f: &Fixture) {
    f.reset().await;
    let renamed = id(0x1100_0000_0000_4000_8000_0000_0000_0001);
    insert_operator(&f.s, renamed, "alice-source", "operator", admin_hash()).await;
    insert_operator(&f.t, renamed, "alice-target", "operator", admin_hash()).await;
    let reroled = id(0x1100_0000_0000_4000_8000_0000_0000_0002);
    insert_operator(&f.s, reroled, "bob", "operator", admin_hash()).await;
    insert_operator(&f.t, reroled, "bob", "viewer", admin_hash()).await;

    let json = f.preview(1).await;
    assert!(has_blocker(&json, OPERATOR_IDENTITY_CHANGED, renamed));
    assert!(has_blocker(&json, OPERATOR_IDENTITY_CHANGED, reroled));
    assert_eq!(blocker_count(&json, OPERATOR_IDENTITY_CHANGED), 2);
    assert_eq!(count(&json, "admins_surviving"), 1);
}

async fn operators_unsupported_verifiers(f: &Fixture) {
    f.reset().await;
    let variants = [
        ("plain", "not-a-phc".to_owned()),
        (
            "missing-hash",
            "$argon2id$v=19$m=19456,t=2,p=1$N/4Gj/pDAxnEtUjPcbLPbA".to_owned(),
        ),
        (
            "non-argon",
            "$scrypt$ln=16,r=8,p=1$N/4Gj/pDAxnEtUjPcbLPbA$1gHQ75OVU8khVxoFuPx5ZqcLP5BSvN1XrQwm9IwgFz8"
                .to_owned(),
        ),
        (
            "wrong-version",
            admin_hash().replace("$v=19$", "$v=16$"),
        ),
        (
            "omitted-t",
            admin_hash().replace("m=19456,t=2,p=1", "m=19456,p=1"),
        ),
        ("wrong-params", admin_hash().replace("m=19456", "m=1024")),
    ];
    let mut ids = Vec::new();
    for (offset, (username, hash)) in variants.iter().enumerate() {
        let operator_id = id(0x1200_0000_0000_4000_8000_0000_0000_0000 + offset as u128);
        insert_operator(&f.s, operator_id, username, "operator", hash).await;
        insert_operator(&f.t, operator_id, username, "operator", admin_hash()).await;
        ids.push(operator_id);
    }

    let json = f.preview(1).await;
    assert_eq!(blocker_count(&json, UNSUPPORTED_VERIFIER), variants.len());
    for operator_id in ids {
        assert!(has_blocker(&json, UNSUPPORTED_VERIFIER, operator_id));
    }
    assert_eq!(blocker_count(&json, NO_LOCAL_ADMIN), 0);
    assert_eq!(count(&json, "admins_surviving"), 1);
}

async fn operators_admin_cases(f: &Fixture) {
    f.reset().await;
    // Target replaced the baseline admin with a new UUID and kept an old clone.
    sqlx::query("DELETE FROM public.operators WHERE operator_id = $1")
        .bind(admin_id())
        .execute(&f.t)
        .await
        .expect("delete target admin");
    let replacement = id(0x1300_0000_0000_4000_8000_0000_0000_0001);
    insert_operator(
        &f.t,
        replacement,
        "replacement-admin",
        "admin",
        admin_hash(),
    )
    .await;
    let source_admin = id(0x1300_0000_0000_4000_8000_0000_0000_0002);
    insert_operator(&f.s, source_admin, "source-admin", "admin", admin_hash()).await;
    let json = f.preview(1).await;
    assert!(blocker_count(&json, NO_LOCAL_ADMIN) > 0);
    assert_eq!(blocker_count(&json, OPERATOR_IDENTITY_CHANGED), 0);
    assert_eq!(count(&json, "admins_surviving"), 0);
    assert_eq!(count(&json, "operators_deleted"), 1);
    assert_eq!(count(&json, "operators_source_only"), 2);

    f.reset().await;
    // Source-only admin is not imported; the shared admin survives.
    let extra_admin = id(0x1300_0000_0000_4000_8000_0000_0000_0003);
    insert_operator(&f.s, extra_admin, "extra-admin", "admin", admin_hash()).await;
    let json = f.preview(0).await;
    assert_eq!(count(&json, "operators_source_only"), 1);
    assert_eq!(count(&json, "admins_surviving"), 1);
    assert_eq!(count(&json, "operators_deleted"), 0);

    f.reset().await;
    // A shared admin with an unusable source verifier is not a usable admin.
    sqlx::query("UPDATE public.operators SET password_hash = $1 WHERE operator_id = $2")
        .bind("not-a-phc")
        .bind(admin_id())
        .execute(&f.s)
        .await
        .expect("break source admin hash");
    let json = f.preview(1).await;
    assert!(has_blocker(&json, UNSUPPORTED_VERIFIER, admin_id()));
    assert!(blocker_count(&json, NO_LOCAL_ADMIN) > 0);
    assert_eq!(count(&json, "admins_surviving"), 0);
}

async fn tokens_projection(f: &Fixture) {
    f.reset().await;
    let revoked_at = at(1_700_000_500);
    let shared = id(0x1400_0000_0000_4000_8000_0000_0000_0001);
    let source_revoked = id(0x1400_0000_0000_4000_8000_0000_0000_0002);
    let target_revoked = id(0x1400_0000_0000_4000_8000_0000_0000_0003);
    let expired_source_revoked = id(0x1400_0000_0000_4000_8000_0000_0000_0004);
    let target_only = id(0x1400_0000_0000_4000_8000_0000_0000_0005);
    let target_only_expired = id(0x1400_0000_0000_4000_8000_0000_0000_0006);
    let target_only_revoked = id(0x1400_0000_0000_4000_8000_0000_0000_0007);
    let source_only = id(0x1400_0000_0000_4000_8000_0000_0000_0008);

    let mut token = TokenSeed::new(shared, "shared-token");
    insert_token(&f.s, &token).await;
    insert_token(&f.t, &token).await;

    token = TokenSeed::new(source_revoked, "source-revoked");
    token.revoked_at = Some(revoked_at);
    token.revoked_by = Some("admin");
    insert_token(&f.s, &token).await;
    token.revoked_at = None;
    token.revoked_by = None;
    insert_token(&f.t, &token).await;

    token = TokenSeed::new(target_revoked, "target-revoked");
    insert_token(&f.s, &token).await;
    token.revoked_at = Some(at(1_690_000_000));
    token.revoked_by = Some("admin");
    insert_token(&f.t, &token).await;

    let past = at(1_600_000_000);
    token = TokenSeed::new(expired_source_revoked, "expired-source-revoked");
    token.expires_at = Some(past);
    token.revoked_at = Some(revoked_at);
    token.revoked_by = Some("admin");
    insert_token(&f.s, &token).await;
    token.revoked_at = None;
    token.revoked_by = None;
    insert_token(&f.t, &token).await;

    token = TokenSeed::new(target_only, "target-only-token");
    insert_token(&f.t, &token).await;
    token = TokenSeed::new(target_only_expired, "target-only-expired");
    token.expires_at = Some(past);
    insert_token(&f.t, &token).await;
    token = TokenSeed::new(target_only_revoked, "target-only-revoked");
    token.revoked_at = Some(at(1_690_000_000));
    token.revoked_by = Some("admin");
    insert_token(&f.t, &token).await;

    token = TokenSeed::new(source_only, "source-only-token");
    insert_token(&f.s, &token).await;

    let json = f.preview(0).await;
    assert_eq!(count(&json, "tokens_revoked"), 4);
    assert_eq!(count(&json, "tokens_source_only"), 1);
    assert_eq!(count(&json, "admins_surviving"), 1);
}

async fn tokens_identity_drift(f: &Fixture) {
    f.reset().await;
    let name_drift = id(0x1500_0000_0000_4000_8000_0000_0000_0001);
    let mut source = TokenSeed::new(name_drift, "name-source");
    let mut target = TokenSeed::new(name_drift, "name-target");
    insert_token(&f.s, &source).await;
    insert_token(&f.t, &target).await;

    let scope_drift = id(0x1500_0000_0000_4000_8000_0000_0000_0002);
    source = TokenSeed::new(scope_drift, "scope-token");
    target = TokenSeed::new(scope_drift, "scope-token");
    target.scope = "admin";
    insert_token(&f.s, &source).await;
    insert_token(&f.t, &target).await;

    let source_drift = id(0x1500_0000_0000_4000_8000_0000_0000_0003);
    source = TokenSeed::new(source_drift, "source-token");
    source.scope = "ingest";
    source.source = Some("fastnetmon");
    target = TokenSeed::new(source_drift, "source-token");
    target.scope = "ingest";
    target.source = Some("other-source");
    insert_token(&f.s, &source).await;
    insert_token(&f.t, &target).await;

    let pop_drift = id(0x1500_0000_0000_4000_8000_0000_0000_0004);
    source = TokenSeed::new(pop_drift, "pop-token");
    source.pop = Some("edge");
    target = TokenSeed::new(pop_drift, "pop-token");
    target.pop = Some("west");
    insert_token(&f.s, &source).await;
    insert_token(&f.t, &target).await;

    let expiry_drift = id(0x1500_0000_0000_4000_8000_0000_0000_0005);
    source = TokenSeed::new(expiry_drift, "expiry-token");
    source.expires_at = Some(at(1_800_000_000));
    target = TokenSeed::new(expiry_drift, "expiry-token");
    insert_token(&f.s, &source).await;
    insert_token(&f.t, &target).await;

    let json = f.preview(1).await;
    for token_id in [
        name_drift,
        scope_drift,
        source_drift,
        pop_drift,
        expiry_drift,
    ] {
        assert!(has_blocker(&json, TOKEN_IDENTITY_CHANGED, token_id));
    }
    assert_eq!(blocker_count(&json, TOKEN_IDENTITY_CHANGED), 5);
    assert_eq!(count(&json, "tokens_revoked"), 0);
    assert_eq!(count(&json, "tokens_source_only"), 0);
}

async fn directory_projection(f: &Fixture) {
    f.reset().await;
    let cutoff_raised = id(0x1600_0000_0000_4000_8000_0000_0000_0001);
    insert_identity(&f.s, cutoff_raised, "issuer-a", "subject-a", None, 50).await;
    insert_identity(&f.t, cutoff_raised, "issuer-a", "subject-a", None, 10).await;

    let source_deleted = id(0x1600_0000_0000_4000_8000_0000_0000_0002);
    insert_identity(
        &f.s,
        source_deleted,
        "issuer-b",
        "subject-b",
        Some(at(1_700_000_100)),
        0,
    )
    .await;
    insert_identity(&f.t, source_deleted, "issuer-b", "subject-b", None, 0).await;

    let existing_tombstone = id(0x1600_0000_0000_4000_8000_0000_0000_0003);
    insert_identity(&f.s, existing_tombstone, "issuer-c", "subject-c", None, 20).await;
    insert_identity(
        &f.t,
        existing_tombstone,
        "issuer-c",
        "subject-c",
        Some(at(1_690_000_000)),
        20,
    )
    .await;

    let live = id(0x1600_0000_0000_4000_8000_0000_0000_0004);
    insert_identity(&f.s, live, "issuer-d", "subject-d", None, 20).await;
    insert_identity(&f.t, live, "issuer-d", "subject-d", None, 20).await;

    let source_only = id(0x1600_0000_0000_4000_8000_0000_0000_0005);
    insert_identity(&f.s, source_only, "issuer-e", "subject-e", None, 0).await;

    insert_pref(&f.t, cutoff_raised, "rollback-muted").await;
    insert_pref(&f.t, source_deleted, "rollback-muted").await;
    insert_pref(&f.t, existing_tombstone, "rollback-muted").await;
    insert_pref(&f.t, live, "rollback-muted").await;
    insert_pref(
        &f.t,
        id(0x1600_0000_0000_4000_8000_0000_0000_00ff),
        "rollback-muted",
    )
    .await;
    insert_grant(&f.t, cutoff_raised).await;
    insert_grant(&f.t, live).await;
    insert_login(
        &f.t,
        id(0x1600_0000_0000_4000_8000_0000_0000_0101),
        40,
        "nonce",
    )
    .await;
    insert_session(&f.t, "session-a", b"session-bytes-a").await;
    insert_session(&f.t, "session-b", b"session-bytes-b").await;

    let json = f.preview(0).await;
    assert_eq!(count(&json, "oidc_identities_tombstoned"), 2);
    assert_eq!(count(&json, "oidc_cutoffs_raised"), 1);
    assert_eq!(count(&json, "notification_preferences_deleted"), 3);
    assert_eq!(count(&json, "oidc_grants_deleted"), 2);
    assert_eq!(count(&json, "oidc_logins_deleted"), 1);
    assert_eq!(count(&json, "sessions_deleted"), 2);
    assert_eq!(count(&json, "admins_surviving"), 1);
    assert_eq!(floor(&json, OIDC_SEQUENCE), 51);
    assert_eq!(floor(&json, SCRUBBER_SEQUENCE), 2);
}

async fn directory_blockers(f: &Fixture) {
    f.reset().await;
    let missing = id(0x1700_0000_0000_4000_8000_0000_0000_0001);
    insert_identity(&f.t, missing, "issuer-missing", "subject-missing", None, 0).await;
    let mismatched = id(0x1700_0000_0000_4000_8000_0000_0000_0002);
    insert_identity(&f.s, mismatched, "issuer-one", "subject-one", None, 0).await;
    insert_identity(&f.t, mismatched, "issuer-two", "subject-two", None, 0).await;
    let regressed = id(0x1700_0000_0000_4000_8000_0000_0000_0003);
    insert_identity(&f.s, regressed, "issuer-r", "subject-r", None, 5).await;
    insert_identity(&f.t, regressed, "issuer-r", "subject-r", None, 20).await;

    let json = f.preview(1).await;
    for identity_id in [missing, mismatched, regressed] {
        assert!(has_blocker(&json, DIRECTORY_IDENTITY_DIFFERS, identity_id));
    }
    assert_eq!(blocker_count(&json, DIRECTORY_IDENTITY_DIFFERS), 3);
}

async fn canaries_are_never_printed(f: &Fixture) {
    f.reset().await;
    // Password hash canary triggers the unsupported-verifier failure path.
    let bad_operator = id(0x1800_0000_0000_4000_8000_0000_0000_0001);
    let bad_hash = format!("$argon2id$v=19$m=19456,t=2,p=1$salt${CANARY}");
    insert_operator(&f.s, bad_operator, "bad-verifier", "operator", &bad_hash).await;
    insert_operator(&f.t, bad_operator, "bad-verifier", "operator", admin_hash()).await;

    // Token hash canary: never selected by the comparison.
    let token_id = id(0x1800_0000_0000_4000_8000_0000_0000_0002);
    let mut token = TokenSeed::new(token_id, "canary-token");
    token.hash = CANARY.as_bytes().to_vec();
    token.hash.resize(32, b'x');
    insert_token(&f.t, &token).await;

    // Identity canary in a mismatching issuer also triggers a blocker.
    let identity_id = id(0x1800_0000_0000_4000_8000_0000_0000_0003);
    let issuer_canary = format!("{CANARY}-issuer");
    insert_identity(&f.s, identity_id, &issuer_canary, "subject", None, 0).await;
    insert_identity(&f.t, identity_id, "issuer-other", "subject", None, 0).await;

    // Login verifier, session bytes and mute canaries stay unread/private.
    let live = id(0x1800_0000_0000_4000_8000_0000_0000_0004);
    insert_identity(&f.s, live, "issuer-live", "subject-live", None, 0).await;
    insert_identity(&f.t, live, "issuer-live", "subject-live", None, 0).await;
    insert_pref(&f.t, live, CANARY).await;
    insert_grant(&f.t, live).await;
    insert_login(
        &f.t,
        id(0x1800_0000_0000_4000_8000_0000_0000_0005),
        5,
        CANARY,
    )
    .await;
    insert_session(&f.t, "canary-session", CANARY.as_bytes()).await;

    let json = f.preview(1).await;
    assert!(has_blocker(&json, UNSUPPORTED_VERIFIER, bad_operator));
    assert!(has_blocker(&json, DIRECTORY_IDENTITY_DIFFERS, identity_id));
    assert!(!json.to_string().contains(CANARY));
    let (code, stdout, stderr) = f.preview_table().await;
    assert_eq!(code, 1);
    assert!(!stdout.contains(CANARY));
    assert!(!stderr.contains(CANARY));
}

async fn sequences_uncalled(f: &Fixture) {
    f.reset().await;
    sqlx::query_scalar::<_, i64>("SELECT setval('public.scrubber_admission_revision', 95, true)")
        .fetch_one(&f.s)
        .await
        .expect("set source scrubber sequence");
    sqlx::query_scalar::<_, i64>("SELECT setval('public.scrubber_admission_revision', 90, false)")
        .fetch_one(&f.t)
        .await
        .expect("set target scrubber sequence");
    sqlx::query_scalar::<_, i64>("SELECT setval('public.oidc_sign_in_order', 7, false)")
        .fetch_one(&f.t)
        .await
        .expect("set target oidc sequence");

    let json = f.preview(0).await;
    assert_eq!(floor(&json, SCRUBBER_SEQUENCE), 96);
    assert_eq!(floor(&json, OIDC_SEQUENCE), 8);
}

async fn sequences_row_maxima(f: &Fixture) {
    f.reset().await;
    insert_login(
        &f.s,
        id(0x1900_0000_0000_4000_8000_0000_0000_0001),
        55,
        "n1",
    )
    .await;
    insert_login(
        &f.t,
        id(0x1900_0000_0000_4000_8000_0000_0000_0002),
        40,
        "n2",
    )
    .await;
    let json = f.preview(0).await;
    assert_eq!(floor(&json, OIDC_SEQUENCE), 56);
    assert_eq!(count(&json, "oidc_logins_deleted"), 1);
    assert_eq!(floor(&json, SCRUBBER_SEQUENCE), 2);

    f.reset().await;
    let identity = id(0x1900_0000_0000_4000_8000_0000_0000_0003);
    insert_identity(&f.s, identity, "issuer-cutoff", "subject-cutoff", None, 70).await;
    insert_identity(&f.t, identity, "issuer-cutoff", "subject-cutoff", None, 5).await;
    let json = f.preview(0).await;
    assert_eq!(floor(&json, OIDC_SEQUENCE), 71);
    assert_eq!(count(&json, "oidc_cutoffs_raised"), 1);
}

async fn sequences_scrubber_row_max(f: &Fixture) {
    f.reset().await;
    let row = diversion(
        id(0x1a00_0000_0000_4000_8000_0000_0000_0001),
        "edge",
        75,
        DiversionStatus::Withdrawn,
        at(1_700_000_000),
        75,
    );
    insert_diversion(&f.s, &row, 75).await;
    let json = f.preview(0).await;
    assert_eq!(floor(&json, SCRUBBER_SEQUENCE), 76);
    assert_eq!(floor(&json, OIDC_SEQUENCE), 2);
}

async fn sequences_catalog_invalid(f: &Fixture) {
    f.reset().await;
    sqlx::query("ALTER SEQUENCE public.scrubber_admission_revision INCREMENT BY 2")
        .execute(&f.t)
        .await
        .expect("alter increment");
    let json = f.blocked(SEQUENCE_LAYOUT).await;
    assert_eq!(blocker_count(&json, SEQUENCE_LAYOUT), 1);
    assert!(json["sequence_floors"].get(SCRUBBER_SEQUENCE).is_none());
    assert_eq!(floor(&json, OIDC_SEQUENCE), 2);

    f.reset().await;
    sqlx::query("ALTER SEQUENCE public.oidc_sign_in_order CACHE 2")
        .execute(&f.t)
        .await
        .expect("alter cache");
    f.blocked(SEQUENCE_LAYOUT).await;

    f.reset().await;
    sqlx::query("ALTER SEQUENCE public.scrubber_admission_revision CYCLE")
        .execute(&f.s)
        .await
        .expect("alter cycle");
    f.blocked(SEQUENCE_LAYOUT).await;

    f.reset().await;
    sqlx::query("ALTER SEQUENCE public.oidc_sign_in_order MAXVALUE 2147483647")
        .execute(&f.t)
        .await
        .expect("lower maxvalue");
    sqlx::query("ALTER SEQUENCE public.oidc_sign_in_order AS integer")
        .execute(&f.t)
        .await
        .expect("alter sequence type");
    f.blocked(SEQUENCE_LAYOUT).await;
}

async fn sequences_exhausted(f: &Fixture) {
    f.reset().await;
    sqlx::query_scalar::<_, i64>(
        "SELECT setval('public.scrubber_admission_revision', 9223372036854775807, true)",
    )
    .fetch_one(&f.t)
    .await
    .expect("set scrubber maximum");
    let json = f.blocked(SEQUENCE_LAYOUT).await;
    assert!(json["sequence_floors"].get(SCRUBBER_SEQUENCE).is_none());

    f.reset().await;
    sqlx::query("ALTER SEQUENCE public.oidc_sign_in_order MAXVALUE 10")
        .execute(&f.t)
        .await
        .expect("bound oidc sequence");
    sqlx::query_scalar::<_, i64>("SELECT setval('public.oidc_sign_in_order', 10, true)")
        .fetch_one(&f.t)
        .await
        .expect("set oidc at bound");
    f.blocked(SEQUENCE_LAYOUT).await;
}

async fn sequences_target_ownership(f: &Fixture) {
    f.reset().await;
    ensure_limited_role(&f.s).await;
    ensure_limited_role(&f.t).await;
    grant_limited_target(&f.t).await;
    let target = limited_url(&f.t_url);
    f.blocked_urls(&f.s_url, &target, VISIBILITY_OWNERSHIP)
        .await;
}

const DRIFT_MESSAGE: &str = "rollback state differs from receipt";
const VERIFY_FAILED: &str = "rollback verification failed";

fn hash_password(password: &str) -> String {
    argon2::Argon2::default()
        .hash_password(password.as_bytes())
        .expect("hash password")
        .to_string()
}

fn verifies_password(password: &str, encoded: &str) -> bool {
    let Ok(parsed) = argon2::PasswordHash::new(encoded) else {
        return false;
    };
    argon2::Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn has_message(json: &Value, message: &str) -> bool {
    json["blockers"].as_array().is_some_and(|blockers| {
        blockers
            .iter()
            .any(|blocker| blocker["message"].as_str() == Some(message))
    })
}

fn target_transaction(json: &Value) -> Timestamp {
    let text = json["times"]["target_transaction"]
        .as_str()
        .unwrap_or_else(|| panic!("missing target_transaction in {json}"));
    text.parse().expect("target transaction timestamp")
}

async fn operator_record(pool: &PgPool, operator_id: Uuid) -> Option<(String, String, String)> {
    sqlx::query_as(
        "SELECT username, role, password_hash FROM public.operators WHERE operator_id = $1",
    )
    .bind(operator_id)
    .fetch_optional(pool)
    .await
    .expect("operator record")
}

async fn token_revocation(
    pool: &PgPool,
    token_id: Uuid,
) -> Option<(Option<Timestamp>, Option<String>)> {
    sqlx::query_as("SELECT revoked_at, revoked_by FROM public.api_tokens WHERE token_id = $1")
        .bind(token_id)
        .fetch_optional(pool)
        .await
        .expect("token revocation")
        .map(|(at, by): (Option<jiff_sqlx::Timestamp>, _)| (at.map(|at| at.to_jiff()), by))
}

async fn token_hash_bytes(pool: &PgPool, token_id: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT token_hash FROM public.api_tokens WHERE token_id = $1")
        .bind(token_id)
        .fetch_one(pool)
        .await
        .expect("token hash")
}

async fn identity_record(pool: &PgPool, identity_id: Uuid) -> Option<(Option<Timestamp>, i64)> {
    sqlx::query_as(
        "SELECT deleted_at, sign_in_cutoff FROM public.oidc_identities WHERE identity_id = $1",
    )
    .bind(identity_id)
    .fetch_optional(pool)
    .await
    .expect("identity record")
    .map(|(at, cutoff): (Option<jiff_sqlx::Timestamp>, _)| (at.map(|at| at.to_jiff()), cutoff))
}

async fn preference_exists(pool: &PgPool, operator_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public.notification_preferences WHERE operator_id = $1)",
    )
    .bind(operator_id)
    .fetch_one(pool)
    .await
    .expect("preference exists")
}

async fn table_count(pool: &PgPool, table: &str) -> i64 {
    let sql = match table {
        "sessions" => "SELECT COUNT(*) FROM tower_sessions.session",
        "grants" => "SELECT COUNT(*) FROM public.oidc_grants",
        "logins" => "SELECT COUNT(*) FROM public.oidc_logins",
        "preferences" => "SELECT COUNT(*) FROM public.notification_preferences",
        "operators" => "SELECT COUNT(*) FROM public.operators",
        "receipts" => "SELECT COUNT(*) FROM public.audit_log WHERE action = 'rollback.apply'",
        _ => panic!("unknown counted table"),
    };
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count table")
}

async fn sequence_state(pool: &PgPool, kind: &str) -> (i64, bool) {
    let sql = match kind {
        SCRUBBER_SEQUENCE => "SELECT last_value, is_called FROM public.scrubber_admission_revision",
        OIDC_SEQUENCE => "SELECT last_value, is_called FROM public.oidc_sign_in_order",
        _ => panic!("unknown sequence"),
    };
    sqlx::query_as::<_, (i64, bool)>(sql)
        .fetch_one(pool)
        .await
        .expect("sequence state")
}

async fn set_sequence(pool: &PgPool, kind: &str, value: i64, called: bool) {
    let sql = match kind {
        SCRUBBER_SEQUENCE => "SELECT setval('public.scrubber_admission_revision', $1, $2)",
        OIDC_SEQUENCE => "SELECT setval('public.oidc_sign_in_order', $1, $2)",
        _ => panic!("unknown sequence"),
    };
    sqlx::query_scalar::<_, i64>(sql)
        .bind(value)
        .bind(called)
        .fetch_one(pool)
        .await
        .expect("set sequence");
}

async fn next_sequence(pool: &PgPool, kind: &str) -> i64 {
    let sql = match kind {
        SCRUBBER_SEQUENCE => "SELECT nextval('public.scrubber_admission_revision')",
        OIDC_SEQUENCE => "SELECT nextval('public.oidc_sign_in_order')",
        _ => panic!("unknown sequence"),
    };
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(pool)
        .await
        .expect("next sequence")
}

pub(super) async fn apply_cases(f: &Fixture) {
    apply_access_projection(f).await;
    apply_oidc_unused_sequences(f).await;
    apply_blocked_writes_nothing(f).await;
    apply_repeat_and_verify_drift(f).await;
    apply_verify_sequence_state(f).await;
}

async fn apply_access_projection(f: &Fixture) {
    f.reset().await;
    let old_password = "rollback-old-password";
    let new_password = "rollback-new-password";
    let old_hash = hash_password(old_password);
    let new_hash = hash_password(new_password);

    // Rotated shared password; deleted target-only local; reused username with
    // a different UUID and a lower role; source-only admin; unchanged admin.
    let rotated = id(0x2000_0000_0000_4000_8000_0000_0000_0001);
    insert_operator(&f.s, rotated, "rotated", "viewer", &new_hash).await;
    insert_operator(&f.t, rotated, "rotated", "viewer", &old_hash).await;
    let removed = id(0x2000_0000_0000_4000_8000_0000_0000_0002);
    insert_operator(&f.t, removed, "removed-local", "operator", admin_hash()).await;
    insert_pref(&f.t, removed, "rollback-muted").await;
    let source_reused = id(0x2000_0000_0000_4000_8000_0000_0000_0003);
    let target_reused = id(0x2000_0000_0000_4000_8000_0000_0000_0004);
    insert_operator(&f.s, source_reused, "reused", "admin", &new_hash).await;
    insert_operator(&f.t, target_reused, "reused", "viewer", &old_hash).await;
    insert_pref(&f.t, target_reused, "rollback-muted").await;
    let source_admin = id(0x2000_0000_0000_4000_8000_0000_0000_0005);
    insert_operator(&f.s, source_admin, "source-admin", "admin", &new_hash).await;
    insert_pref(&f.t, admin_id(), "rollback-muted").await;

    // Tokens: source-revoked shared, unchanged shared, target-only missing and
    // expired, target-only and shared already revoked, source-only.
    let shared_revoked = id(0x2000_0000_0000_4000_8000_0000_0000_0011);
    let mut seed = TokenSeed::new(shared_revoked, "shared-revoked");
    seed.revoked_at = Some(at(1_700_000_500));
    seed.revoked_by = Some("admin");
    insert_token(&f.s, &seed).await;
    seed.revoked_at = None;
    seed.revoked_by = None;
    insert_token(&f.t, &seed).await;
    let expected_shared_hash = seed.hash.clone();
    let shared_unchanged = id(0x2000_0000_0000_4000_8000_0000_0000_0012);
    let token = TokenSeed::new(shared_unchanged, "shared-unchanged");
    insert_token(&f.s, &token).await;
    insert_token(&f.t, &token).await;
    let target_only_missing = id(0x2000_0000_0000_4000_8000_0000_0000_0013);
    let seed = TokenSeed::new(target_only_missing, "target-only-missing");
    insert_token(&f.t, &seed).await;
    let target_only_expired = id(0x2000_0000_0000_4000_8000_0000_0000_0014);
    let mut seed = TokenSeed::new(target_only_expired, "target-only-expired");
    seed.expires_at = Some(at(1_600_000_000));
    insert_token(&f.t, &seed).await;
    let source_only = id(0x2000_0000_0000_4000_8000_0000_0000_0015);
    let seed = TokenSeed::new(source_only, "source-only-token");
    insert_token(&f.s, &seed).await;
    let target_already_revoked = id(0x2000_0000_0000_4000_8000_0000_0000_0016);
    let mut seed = TokenSeed::new(target_already_revoked, "target-revoked-older");
    seed.revoked_at = Some(at(1_690_000_000));
    seed.revoked_by = Some("legacy-admin");
    insert_token(&f.t, &seed).await;
    seed.revoked_at = Some(at(1_700_000_900));
    seed.revoked_by = Some("admin");
    insert_token(&f.s, &seed).await;
    let target_only_revoked = id(0x2000_0000_0000_4000_8000_0000_0000_0017);
    let mut seed = TokenSeed::new(target_only_revoked, "target-only-revoked");
    seed.revoked_at = Some(at(1_690_000_001));
    seed.revoked_by = Some("legacy-admin");
    insert_token(&f.t, &seed).await;

    // Directory identities: raised cutoff, source deletion, existing target
    // tombstone, live shared, source-only; grants/logins/sessions purged.
    let cutoff_raised = id(0x2000_0000_0000_4000_8000_0000_0000_0021);
    insert_identity(&f.s, cutoff_raised, "issuer-a", "subject-a", None, 50).await;
    insert_identity(&f.t, cutoff_raised, "issuer-a", "subject-a", None, 10).await;
    let source_deleted = id(0x2000_0000_0000_4000_8000_0000_0000_0022);
    insert_identity(
        &f.s,
        source_deleted,
        "issuer-b",
        "subject-b",
        Some(at(1_700_000_100)),
        0,
    )
    .await;
    insert_identity(&f.t, source_deleted, "issuer-b", "subject-b", None, 0).await;
    let existing_tombstone = id(0x2000_0000_0000_4000_8000_0000_0000_0023);
    insert_identity(&f.s, existing_tombstone, "issuer-c", "subject-c", None, 20).await;
    insert_identity(
        &f.t,
        existing_tombstone,
        "issuer-c",
        "subject-c",
        Some(at(1_690_000_000)),
        20,
    )
    .await;
    let live = id(0x2000_0000_0000_4000_8000_0000_0000_0024);
    insert_identity(&f.s, live, "issuer-d", "subject-d", None, 20).await;
    insert_identity(&f.t, live, "issuer-d", "subject-d", None, 20).await;
    let source_only_identity = id(0x2000_0000_0000_4000_8000_0000_0000_0025);
    insert_identity(&f.s, source_only_identity, "issuer-e", "subject-e", None, 0).await;
    for identity_id in [cutoff_raised, source_deleted, existing_tombstone, live] {
        insert_pref(&f.t, identity_id, "rollback-muted").await;
    }
    insert_grant(&f.t, cutoff_raised).await;
    insert_grant(&f.t, live).await;
    insert_login(
        &f.t,
        id(0x2000_0000_0000_4000_8000_0000_0000_0101),
        40,
        "stale-login",
    )
    .await;
    insert_session(&f.t, "session-a", b"session-bytes-a").await;
    insert_session(&f.t, "session-b", b"session-bytes-b").await;

    set_sequence(&f.s, SCRUBBER_SEQUENCE, 75, true).await;
    set_sequence(&f.t, SCRUBBER_SEQUENCE, 5, true).await;
    set_sequence(&f.s, OIDC_SEQUENCE, 7, false).await;
    set_sequence(&f.t, OIDC_SEQUENCE, 3, true).await;

    let json = f.commit(0).await;
    assert_eq!(json["result"], "rollback applied", "{json}");
    assert!(json["receipt_id"].is_string(), "{json}");
    let transaction = target_transaction(&json);
    assert_eq!(count(&json, "operators_deleted"), 2);
    assert_eq!(count(&json, "operators_source_only"), 2);
    assert_eq!(count(&json, "operators_password_updated"), 1);
    assert_eq!(count(&json, "admins_surviving"), 1);
    assert_eq!(count(&json, "notification_preferences_deleted"), 5);
    assert_eq!(count(&json, "tokens_revoked"), 3);
    assert_eq!(count(&json, "tokens_source_only"), 1);
    assert_eq!(count(&json, "oidc_identities_tombstoned"), 2);
    assert_eq!(count(&json, "oidc_cutoffs_raised"), 1);
    assert_eq!(count(&json, "oidc_grants_deleted"), 2);
    assert_eq!(count(&json, "oidc_logins_deleted"), 1);
    assert_eq!(count(&json, "sessions_deleted"), 2);
    assert_eq!(floor(&json, OIDC_SEQUENCE), 51);
    assert_eq!(floor(&json, SCRUBBER_SEQUENCE), 76);

    // Old local credentials fail; the source password works only.
    let (username, role, hash) = operator_record(&f.t, rotated)
        .await
        .expect("rotated operator");
    assert_eq!((username.as_str(), role.as_str()), ("rotated", "viewer"));
    assert_eq!(hash, new_hash);
    assert_ne!(hash, old_hash);
    assert!(!verifies_password(old_password, &hash));
    assert!(verifies_password(new_password, &hash));
    for missing in [removed, target_reused, source_reused, source_admin] {
        assert_eq!(operator_record(&f.t, missing).await, None);
    }
    let reused: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.operators WHERE username = 'reused'")
            .fetch_one(&f.t)
            .await
            .expect("reused username");
    assert_eq!(reused, 0);
    assert_eq!(
        operator_record(&f.t, admin_id()).await.expect("admin").2,
        admin_hash()
    );
    let admins: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.operators WHERE role = 'admin'")
            .fetch_one(&f.t)
            .await
            .expect("admin count");
    assert_eq!(admins, 1);

    for kept in [admin_id(), live] {
        assert!(preference_exists(&f.t, kept).await);
    }
    for removed_pref in [
        removed,
        target_reused,
        cutoff_raised,
        source_deleted,
        existing_tombstone,
    ] {
        assert!(!preference_exists(&f.t, removed_pref).await);
    }

    // Old token credentials fail because they remain revoked; hashes unchanged.
    assert_eq!(
        token_revocation(&f.t, shared_revoked).await,
        Some((Some(at(1_700_000_500)), Some("prefixdctl".to_owned())))
    );
    assert_eq!(
        token_hash_bytes(&f.t, shared_revoked).await,
        expected_shared_hash
    );
    assert_eq!(
        token_revocation(&f.t, target_only_missing).await,
        Some((Some(transaction), Some("prefixdctl".to_owned())))
    );
    assert_eq!(
        token_revocation(&f.t, target_only_expired).await,
        Some((Some(transaction), Some("prefixdctl".to_owned())))
    );
    assert_eq!(
        token_revocation(&f.t, shared_unchanged).await,
        Some((None::<Timestamp>, None::<String>))
    );
    assert_eq!(token_revocation(&f.t, source_only).await, None);
    assert_eq!(
        token_revocation(&f.t, target_already_revoked).await,
        Some((Some(at(1_690_000_000)), Some("legacy-admin".to_owned())))
    );
    assert_eq!(
        token_revocation(&f.t, target_only_revoked).await,
        Some((Some(at(1_690_000_001)), Some("legacy-admin".to_owned())))
    );

    // OIDC tombstones/cutoffs and purged sessions/grants/logins.
    assert_eq!(
        identity_record(&f.t, cutoff_raised).await,
        Some((Some(transaction), 50))
    );
    assert_eq!(
        identity_record(&f.t, source_deleted).await,
        Some((Some(at(1_700_000_100)), 0))
    );
    assert_eq!(
        identity_record(&f.t, existing_tombstone).await,
        Some((Some(at(1_690_000_000)), 20))
    );
    assert_eq!(
        identity_record(&f.t, live).await,
        Some((None::<Timestamp>, 20))
    );
    assert_eq!(identity_record(&f.t, source_only_identity).await, None);
    for table in ["sessions", "grants", "logins"] {
        assert_eq!(table_count(&f.t, table).await, 0, "{table}");
    }

    // Transactional sequence restart: exact floors uncalled.
    assert_eq!(sequence_state(&f.t, SCRUBBER_SEQUENCE).await, (76, false));
    assert_eq!(sequence_state(&f.t, OIDC_SEQUENCE).await, (51, false));

    // Receipt is valid JSON text and never carries password verifiers.
    let receipt_id =
        Uuid::parse_str(json["receipt_id"].as_str().expect("receipt id")).expect("receipt uuid");
    let (schema_version, actor_type, actor_id, action, target_type, details_text): (
        i32,
        String,
        Option<String>,
        String,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT schema_version, actor_type, actor_id, action, target_type, details_json \
         FROM public.audit_log WHERE audit_id = $1",
    )
    .bind(receipt_id)
    .fetch_one(&f.t)
    .await
    .expect("receipt row");
    assert_eq!(schema_version, 1);
    assert_eq!(actor_type, "system");
    assert_eq!(actor_id.as_deref(), Some("prefixdctl"));
    assert_eq!(action, "rollback.apply");
    assert_eq!(target_type.as_deref(), Some("rollback"));
    assert!(!details_text.contains(&old_hash));
    assert!(!details_text.contains(&new_hash));
    let details: Value = serde_json::from_str(&details_text).expect("receipt details");
    assert_eq!(details["sequence_floors"][OIDC_SEQUENCE], 51);
    assert_eq!(details["sequence_floors"][SCRUBBER_SEQUENCE], 76);
    assert_eq!(details["access_after"].as_str().map(str::len), Some(64));

    let repeated = f.commit(0).await;
    assert_eq!(repeated["result"], "already applied; 0 changes");
    assert_eq!(repeated["receipt_id"], json["receipt_id"]);
    assert_eq!(table_count(&f.t, "receipts").await, 1);
    let verified = f.verify(0).await;
    assert_eq!(verified["result"], "rollback verified", "{verified}");
    assert_eq!(sequence_state(&f.t, SCRUBBER_SEQUENCE).await, (76, false));
    assert_eq!(sequence_state(&f.t, OIDC_SEQUENCE).await, (51, false));

    // A fresh authorized sign-in gets an order above the cutoff, and a new
    // diversion gets a revision strictly above the source high water.
    let fresh_order = next_sequence(&f.t, OIDC_SEQUENCE).await;
    assert_eq!(fresh_order, 51);
    assert!(fresh_order > 50);
    let fresh_revision = next_sequence(&f.t, SCRUBBER_SEQUENCE).await;
    assert_eq!(fresh_revision, 76);
    assert!(fresh_revision > 75);
}

async fn apply_oidc_unused_sequences(f: &Fixture) {
    f.reset().await;
    let relogged = id(0x2100_0000_0000_4000_8000_0000_0000_0001);
    insert_identity(&f.s, relogged, "issuer-relog", "subject-relog", None, 30).await;
    insert_identity(&f.t, relogged, "issuer-relog", "subject-relog", None, 0).await;
    let old_tombstone = id(0x2100_0000_0000_4000_8000_0000_0000_0002);
    insert_identity(&f.s, old_tombstone, "issuer-old", "subject-old", None, 10).await;
    insert_identity(
        &f.t,
        old_tombstone,
        "issuer-old",
        "subject-old",
        Some(at(1_690_000_000)),
        10,
    )
    .await;
    insert_pref(&f.t, relogged, "rollback-muted").await;
    insert_pref(&f.t, old_tombstone, "rollback-muted").await;
    insert_grant(&f.t, relogged).await;
    let stale_login = id(0x2100_0000_0000_4000_8000_0000_0000_0101);
    insert_login(&f.t, stale_login, 50, "stale-callback").await;
    insert_session(&f.t, "session-stale", b"session-stale-bytes").await;
    set_sequence(&f.s, OIDC_SEQUENCE, 10, true).await;
    set_sequence(&f.t, OIDC_SEQUENCE, 45, false).await;

    let json = f.commit(0).await;
    assert_eq!(json["result"], "rollback applied", "{json}");
    let transaction = target_transaction(&json);
    assert_eq!(count(&json, "oidc_identities_tombstoned"), 1);
    assert_eq!(count(&json, "oidc_cutoffs_raised"), 1);
    assert_eq!(count(&json, "notification_preferences_deleted"), 2);
    assert_eq!(count(&json, "oidc_grants_deleted"), 1);
    assert_eq!(count(&json, "oidc_logins_deleted"), 1);
    assert_eq!(count(&json, "sessions_deleted"), 1);
    assert_eq!(floor(&json, OIDC_SEQUENCE), 51);
    assert_eq!(floor(&json, SCRUBBER_SEQUENCE), 2);

    assert_eq!(
        identity_record(&f.t, relogged).await,
        Some((Some(transaction), 30))
    );
    assert_eq!(
        identity_record(&f.t, old_tombstone).await,
        Some((Some(at(1_690_000_000)), 10))
    );
    assert!(!preference_exists(&f.t, relogged).await);
    assert!(!preference_exists(&f.t, old_tombstone).await);
    for table in ["grants", "logins", "sessions"] {
        assert_eq!(table_count(&f.t, table).await, 0, "{table}");
    }
    assert_eq!(sequence_state(&f.t, OIDC_SEQUENCE).await, (51, false));
    assert_eq!(f.commit(0).await["result"], "already applied; 0 changes");
    assert_eq!(f.verify(0).await["result"], "rollback verified");

    let repo = Repository::new(f.t.clone());
    let mut stale_state = [0u8; 32];
    stale_state[..16].copy_from_slice(stale_login.as_bytes());
    stale_state[16..].copy_from_slice(stale_login.as_bytes());
    let stale_browser = [0x22; 32];
    let stale_config = [0x33; 32];
    assert!(
        repo.claim_oidc_login(&stale_state, &stale_browser, &stale_config)
            .await
            .expect("stale claim")
            .is_none()
    );
    assert_eq!(table_count(&f.t, "logins").await, 0);

    let state_hash = [0x41; 32];
    let browser_hash = [0x42; 32];
    let config_hash = [0x43; 32];
    repo.create_oidc_login(&NewOidcLogin {
        state_hash,
        browser_hash,
        config_hash,
        secrets: OidcLoginSecrets {
            nonce: "fresh-nonce".into(),
            pkce_verifier: "fresh-verifier".into(),
        },
        lifetime: Duration::from_secs(300),
    })
    .await
    .expect("start fresh login");
    assert_eq!(sequence_state(&f.t, OIDC_SEQUENCE).await, (51, true));
    let claimed = repo
        .claim_oidc_login(&state_hash, &browser_hash, &config_hash)
        .await
        .expect("claim fresh login")
        .expect("fresh login exists");
    assert_eq!(claimed.start_order, 51);
    assert_eq!(claimed.secrets.nonce.expose_secret(), "fresh-nonce");
    assert_eq!(
        claimed.secrets.pkce_verifier.expose_secret(),
        "fresh-verifier"
    );
    assert_eq!(table_count(&f.t, "logins").await, 0);
    let grant = repo
        .create_oidc_grant(&NewOidcGrant {
            issuer: "issuer-relog",
            subject: "subject-relog",
            display_name: Some("Relogged"),
            role: OperatorRole::Viewer,
            config_hash,
            lifetime: Duration::from_secs(3600),
            start_order: claimed.start_order,
        })
        .await
        .expect("create fresh grant")
        .expect("fresh grant accepted");
    assert_eq!(grant.identity_id, relogged);
    assert_eq!(grant.role, OperatorRole::Viewer);
    assert_eq!(grant.display_name.as_deref(), Some("Relogged"));
    assert_eq!(
        identity_record(&f.t, relogged).await,
        Some((None::<Timestamp>, 30))
    );
    assert_eq!(table_count(&f.t, "grants").await, 1);
}

async fn apply_blocked_writes_nothing(f: &Fixture) {
    f.reset().await;
    let old_password = "blocked-old-password";
    let new_password = "blocked-new-password";
    let old_hash = hash_password(old_password);
    let new_hash = hash_password(new_password);
    let rotated = id(0x2200_0000_0000_4000_8000_0000_0000_0001);
    insert_operator(&f.s, rotated, "rotated", "viewer", &new_hash).await;
    insert_operator(&f.t, rotated, "rotated", "viewer", &old_hash).await;
    insert_pref(&f.t, rotated, "rollback-muted").await;
    let token_id = id(0x2200_0000_0000_4000_8000_0000_0000_0011);
    let mut seed = TokenSeed::new(token_id, "blocked-token");
    seed.revoked_at = Some(at(1_700_000_500));
    seed.revoked_by = Some("admin");
    insert_token(&f.s, &seed).await;
    seed.revoked_at = None;
    seed.revoked_by = None;
    insert_token(&f.t, &seed).await;
    insert_session(&f.t, "session-blocked", b"session-blocked-bytes").await;
    insert_login(
        &f.t,
        id(0x2200_0000_0000_4000_8000_0000_0000_0101),
        7,
        "blocked-login",
    )
    .await;
    set_sequence(&f.s, SCRUBBER_SEQUENCE, 75, true).await;
    set_sequence(&f.t, SCRUBBER_SEQUENCE, 5, true).await;
    set_sequence(&f.s, OIDC_SEQUENCE, 20, true).await;
    set_sequence(&f.t, OIDC_SEQUENCE, 8, true).await;
    sqlx::query("UPDATE public.operators SET password_hash = 'not-a-phc' WHERE operator_id = $1")
        .bind(admin_id())
        .execute(&f.s)
        .await
        .expect("break admin verifier");

    let blocked = f.commit(1).await;
    assert_eq!(blocked["result"], "blocked");
    assert!(blocked["receipt_id"].is_null());
    assert!(has_blocker(&blocked, UNSUPPORTED_VERIFIER, admin_id()));
    assert!(blocker_count(&blocked, NO_LOCAL_ADMIN) > 0);
    let (_, _, hash) = operator_record(&f.t, rotated).await.expect("rotated");
    assert_eq!(hash, old_hash);
    assert!(verifies_password(old_password, &hash));
    assert!(!verifies_password(new_password, &hash));
    assert!(preference_exists(&f.t, rotated).await);
    assert_eq!(table_count(&f.t, "sessions").await, 1);
    assert_eq!(table_count(&f.t, "logins").await, 1);
    assert_eq!(
        token_revocation(&f.t, token_id).await,
        Some((None::<Timestamp>, None::<String>))
    );
    assert_eq!(sequence_state(&f.t, SCRUBBER_SEQUENCE).await, (5, true));
    assert_eq!(sequence_state(&f.t, OIDC_SEQUENCE).await, (8, true));
    assert_eq!(table_count(&f.t, "receipts").await, 0);
}

async fn apply_repeat_and_verify_drift(f: &Fixture) {
    // Password verifier drift is caught in memory because fingerprints do not
    // derive from verifiers.
    f.reset().await;
    let old_password = "drift-old-password";
    let new_password = "drift-new-password";
    let old_hash = hash_password(old_password);
    let new_hash = hash_password(new_password);
    let rotated = id(0x2300_0000_0000_4000_8000_0000_0000_0001);
    insert_operator(&f.s, rotated, "rotated", "viewer", &new_hash).await;
    insert_operator(&f.t, rotated, "rotated", "viewer", &old_hash).await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    let tampered = hash_password("tampered-password");
    sqlx::query("UPDATE public.operators SET password_hash = $1 WHERE operator_id = $2")
        .bind(&tampered)
        .bind(rotated)
        .execute(&f.t)
        .await
        .expect("tamper verifier");
    let repeated = f.commit(1).await;
    assert_eq!(repeated["result"], "blocked");
    assert!(has_blocker(&repeated, DRIFT_MESSAGE, rotated), "{repeated}");
    let verified = f.verify(1).await;
    assert_eq!(verified["result"], "blocked");
    assert!(has_blocker(&verified, VERIFY_FAILED, rotated), "{verified}");

    // The changed verifier is a per-account blocker even without a controller.
    let output = f
        .cli(
            Some(&f.s_url),
            Some(&f.t_url),
            "json",
            &["rollback", "verify"],
            &[],
        )
        .await;
    let both = super::assert_blocked_output(&output, "rollback verification pending");
    assert!(has_blocker(&both, VERIFY_FAILED, rotated), "{both}");
    let advice = both["next_action"].as_str().unwrap();
    assert!(advice.contains("access") && advice.contains(super::EDGE_POP));
    assert!(advice.contains("controllers") && !advice.contains("--commit"));

    // A restored diversion legitimately takes time to drain. A session does not.
    f.reset().await;
    let diversion_id = id(0x2302);
    let now = Timestamp::now();
    for (pool, status) in [
        (&f.s, DiversionStatus::Withdrawn),
        (&f.t, DiversionStatus::Active),
    ] {
        let row = diversion(diversion_id, super::EDGE_POP, 32, status, now, 102);
        insert_diversion(pool, &row, 32).await;
    }
    f.commit(0).await;
    insert_session(&f.t, "unexpected-session", b"session-data").await;
    let both = f.verify(1).await;
    assert!(
        has_message(&both, "rollback verification pending"),
        "{both}"
    );
    assert!(has_message(&both, VERIFY_FAILED), "{both}");
    assert_eq!(both["counts"]["sessions_remaining"], 1);
    assert_eq!(
        both["outstanding"][super::EDGE_POP][0],
        diversion_id.to_string()
    );
    let advice = both["next_action"].as_str().unwrap();
    assert!(advice.contains("access") && advice.contains("reconciliation"));

    // Source-side verifier drift is also a private-memory mismatch.
    f.reset().await;
    insert_operator(&f.s, rotated, "rotated", "viewer", &new_hash).await;
    insert_operator(&f.t, rotated, "rotated", "viewer", &old_hash).await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    let source_tampered = hash_password("source-tampered-password");
    sqlx::query("UPDATE public.operators SET password_hash = $1 WHERE operator_id = $2")
        .bind(&source_tampered)
        .bind(rotated)
        .execute(&f.s)
        .await
        .expect("tamper source verifier");
    let repeated = f.commit(1).await;
    assert_eq!(repeated["result"], "blocked");
    assert!(has_blocker(&repeated, DRIFT_MESSAGE, rotated), "{repeated}");
    let verified = f.verify(1).await;
    assert_eq!(verified["result"], "blocked");
    assert!(has_blocker(&verified, VERIFY_FAILED, rotated), "{verified}");

    // Revoked-token drift after apply.
    f.reset().await;
    let token_id = id(0x2300_0000_0000_4000_8000_0000_0000_0011);
    let mut seed = TokenSeed::new(token_id, "drift-token");
    seed.revoked_at = Some(at(1_700_000_500));
    seed.revoked_by = Some("admin");
    insert_token(&f.s, &seed).await;
    seed.revoked_at = None;
    seed.revoked_by = None;
    insert_token(&f.t, &seed).await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    sqlx::query(
        "UPDATE public.api_tokens SET revoked_at = NULL, revoked_by = NULL WHERE token_id = $1",
    )
    .bind(token_id)
    .execute(&f.t)
    .await
    .expect("drift token revocation");
    let repeated = f.commit(1).await;
    assert!(has_message(&repeated, DRIFT_MESSAGE), "{repeated}");
    let verified = f.verify(1).await;
    assert_eq!(verified["result"], "blocked");
    assert!(
        has_blocker(&verified, VERIFY_FAILED, token_id),
        "{verified}"
    );

    // A still-revoked token whose revocation timestamp drifted is caught by
    // the receipt postcondition projection.
    f.reset().await;
    let mut seed = TokenSeed::new(token_id, "drift-token");
    seed.revoked_at = Some(at(1_700_000_500));
    seed.revoked_by = Some("admin");
    insert_token(&f.s, &seed).await;
    seed.revoked_at = None;
    seed.revoked_by = None;
    insert_token(&f.t, &seed).await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    sqlx::query(
        "UPDATE public.api_tokens SET revoked_at = revoked_at + interval '1 second' \
         WHERE token_id = $1",
    )
    .bind(token_id)
    .execute(&f.t)
    .await
    .expect("drift token timestamp");
    let repeated = f.commit(1).await;
    assert!(has_message(&repeated, DRIFT_MESSAGE), "{repeated}");
    let verified = f.verify(1).await;
    assert_eq!(verified["result"], "blocked");
    assert!(has_message(&verified, VERIFY_FAILED), "{verified}");

    // Missing target operator: drift is rejected; no repair is attempted.
    f.reset().await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    sqlx::query("DELETE FROM public.operators WHERE operator_id = $1")
        .bind(admin_id())
        .execute(&f.t)
        .await
        .expect("delete target admin");
    let verified = f.verify(1).await;
    assert_eq!(verified["result"], "blocked");
    assert!(has_message(&verified, VERIFY_FAILED), "{verified}");
    let repeated = f.commit(1).await;
    assert!(has_message(&repeated, DRIFT_MESSAGE), "{repeated}");
}

async fn apply_verify_sequence_state(f: &Fixture) {
    // A lowered target sequence fails verify and repeat; verified progress is
    // accepted without consuming another value.
    f.reset().await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    set_sequence(&f.t, OIDC_SEQUENCE, 1, false).await;
    let repeated = f.commit(1).await;
    assert!(has_message(&repeated, DRIFT_MESSAGE), "{repeated}");
    let verified = f.verify(1).await;
    assert_eq!(verified["result"], "blocked");
    assert!(has_message(&verified, VERIFY_FAILED), "{verified}");

    // A called sequence at its configured maximum has no usable next value.
    f.reset().await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    sqlx::query("ALTER SEQUENCE public.oidc_sign_in_order MAXVALUE 10")
        .execute(&f.t)
        .await
        .expect("bound oidc sequence");
    set_sequence(&f.t, OIDC_SEQUENCE, 10, true).await;
    let repeated = f.commit(1).await;
    assert!(has_message(&repeated, DRIFT_MESSAGE), "{repeated}");
    let verified = f.verify(1).await;
    assert_eq!(verified["result"], "blocked");
    assert!(has_message(&verified, VERIFY_FAILED), "{verified}");

    f.reset().await;
    assert_eq!(f.commit(0).await["result"], "rollback applied");
    let consumed = next_sequence(&f.t, OIDC_SEQUENCE).await;
    assert_eq!(consumed, 2);
    assert_eq!(sequence_state(&f.t, OIDC_SEQUENCE).await, (2, true));
    let verified = f.verify(0).await;
    assert_eq!(verified["result"], "rollback verified", "{verified}");
    assert_eq!(sequence_state(&f.t, OIDC_SEQUENCE).await, (2, true));
    let repeated = f.commit(1).await;
    assert!(has_message(&repeated, DRIFT_MESSAGE), "{repeated}");
}
