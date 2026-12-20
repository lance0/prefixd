use super::routes::{diversion, insert_diversion};
use argon2::PasswordHasher;
use chrono::{DateTime, Utc};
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

fn at(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(seconds, 0).expect("valid timestamp")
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
    .bind(at(1_700_000_000))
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
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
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
    .bind(at(1_700_000_000))
    .bind(token.expires_at)
    .bind(token.revoked_at)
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
    deleted_at: Option<DateTime<Utc>>,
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
    .bind(at(1_700_000_000))
    .bind(deleted_at)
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
    .bind(at(1_700_000_000))
    .bind(at(1_700_003_600))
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
    .bind(at(1_900_000_000))
    .execute(pool)
    .await
    .expect("insert oidc login");
}

async fn insert_session(pool: &PgPool, session_id: &str, data: &[u8]) {
    sqlx::query("INSERT INTO tower_sessions.session (id, data, expiry_date) VALUES ($1, $2, $3)")
        .bind(session_id)
        .bind(data)
        .bind(at(1_900_000_000))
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
