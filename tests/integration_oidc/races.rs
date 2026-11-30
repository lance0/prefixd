//! Concurrent writes, with the interleaving fixed. A test pauses one side on a
//! lock, waits until PostgreSQL reports how many sessions are blocked, and only
//! then lets them go.

use std::time::Duration;

use prefixd::db::RepositoryTrait;
use prefixd::domain::{NewOidcGrant, NewOidcLogin, OidcGrant, OidcLoginSecrets, OperatorRole};
use prefixd::error::PrefixdError;
use sqlx::PgPool;

use crate::common::TestContext;

const CONFIG: [u8; 32] = [7; 32];

async fn sign_in(repo: &dyn RepositoryTrait) -> OidcGrant {
    repo.create_oidc_grant(&NewOidcGrant {
        issuer: "https://sso.example.org",
        subject: "user-1",
        display_name: Some("Ann"),
        role: OperatorRole::Admin,
        config_hash: CONFIG,
        lifetime: Duration::from_secs(600),
    })
    .await
    .unwrap()
}

/// Wait until exactly `count` sessions are blocked on a lock.
async fn blocked(pool: &PgPool, count: i64) {
    let wait = async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting == count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .unwrap_or_else(|_| panic!("never saw {count} blocked sessions"));
}

/// Make each `event` on `oidc_grants` wait for a lock this test holds, and
/// return the transaction that holds it.
async fn pause(pool: &PgPool, event: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION pause() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             PERFORM pg_advisory_xact_lock_shared(3240);
             IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
             RETURN NEW;
         END $$;
         CREATE TRIGGER pause BEFORE {event} ON oidc_grants
             FOR EACH ROW EXECUTE FUNCTION pause();"
    ))
    .execute(pool)
    .await
    .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(3240)")
        .execute(&mut *gate)
        .await
        .unwrap();
    gate
}

async fn accounts(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM oidc_identities), \
                (SELECT count(*) FROM oidc_identities WHERE deleted_at IS NOT NULL), \
                (SELECT count(*) FROM oidc_grants)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn deletion_waits_for_a_sign_in_and_removes_its_grant() {
    let ctx = TestContext::new().await;
    let account = sign_in(ctx.repo.as_ref()).await.identity_id;
    let gate = pause(&ctx.pool, "INSERT").await;
    // The sign-in holds the account's lock and has not stored its grant.
    let repo = ctx.repo.clone();
    let signing_in = tokio::spawn(async move { sign_in(repo.as_ref()).await });
    blocked(&ctx.pool, 1).await;
    let repo = ctx.repo.clone();
    let deleting = tokio::spawn(async move { repo.delete_sso_account(account).await });
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();

    let grant = signing_in.await.unwrap();
    assert!(deleting.await.unwrap().unwrap());
    assert_eq!(accounts(&ctx.pool).await, (1, 1, 0));
    let found = ctx
        .repo
        .get_oidc_grant(account, grant.grant_id, &CONFIG)
        .await
        .unwrap();
    assert!(found.is_none(), "a grant survived its account's deletion");
}

#[tokio::test]
async fn a_sign_in_waits_for_deletion_and_reactivates_the_same_account() {
    let ctx = TestContext::new().await;
    let old = sign_in(ctx.repo.as_ref()).await;
    let gate = pause(&ctx.pool, "DELETE").await;
    // The deletion holds the account's lock and has not removed the grant.
    let repo = ctx.repo.clone();
    let deleting = tokio::spawn(async move { repo.delete_sso_account(old.identity_id).await });
    blocked(&ctx.pool, 1).await;
    let repo = ctx.repo.clone();
    let signing_in = tokio::spawn(async move { sign_in(repo.as_ref()).await });
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();

    assert!(deleting.await.unwrap().unwrap());
    let new = signing_in.await.unwrap();
    assert_eq!(new.identity_id, old.identity_id);
    assert_eq!(accounts(&ctx.pool).await, (1, 0, 1));
    for (grant, live) in [(old.grant_id, false), (new.grant_id, true)] {
        let found = ctx
            .repo
            .get_oidc_grant(new.identity_id, grant, &CONFIG)
            .await
            .unwrap();
        assert_eq!(found.is_some(), live);
    }
}

#[tokio::test]
async fn two_first_sign_ins_share_one_account() {
    let ctx = TestContext::new().await;
    let gate = pause(&ctx.pool, "INSERT").await;
    let mut tasks = Vec::new();
    for waiting in 1..=2 {
        let repo = ctx.repo.clone();
        tasks.push(tokio::spawn(async move { sign_in(repo.as_ref()).await }));
        blocked(&ctx.pool, waiting).await;
    }
    gate.rollback().await.unwrap();
    let mut grants = Vec::new();
    for task in tasks {
        grants.push(task.await.unwrap());
    }
    assert_eq!(grants[0].identity_id, grants[1].identity_id);
    assert_ne!(grants[0].grant_id, grants[1].grant_id);
    assert_eq!(accounts(&ctx.pool).await, (1, 0, 2));
}

#[tokio::test]
async fn only_one_of_two_identical_claims_gets_the_sign_in() {
    let ctx = TestContext::new().await;
    let login = NewOidcLogin {
        state_hash: [1; 32],
        browser_hash: [2; 32],
        config_hash: CONFIG,
        secrets: OidcLoginSecrets {
            nonce: "nonce".into(),
            pkce_verifier: "verifier".into(),
        },
        lifetime: Duration::from_secs(300),
    };
    ctx.repo.create_oidc_login(&login).await.unwrap();
    let mut gate = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM oidc_logins FOR UPDATE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let repo = ctx.repo.clone();
        tasks.push(tokio::spawn(async move {
            repo.claim_oidc_login(&[1; 32], &[2; 32], &CONFIG)
                .await
                .unwrap()
                .is_some()
        }));
    }
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();
    let mut won = 0;
    for task in tasks {
        won += usize::from(task.await.unwrap());
    }
    assert_eq!(won, 1);
}

#[tokio::test]
async fn simultaneous_deletes_leave_one_local_admin() {
    let ctx = TestContext::new().await;
    // A directory Admin never counts toward the last local one.
    sign_in(ctx.repo.as_ref()).await;
    let mut ids = Vec::new();
    for name in ["first", "second"] {
        let operator = ctx
            .repo
            .create_operator(name, "hash", OperatorRole::Admin, None)
            .await
            .unwrap();
        ids.push(operator.operator_id);
    }
    let mut gate = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM operators FOR UPDATE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for id in ids {
        let repo = ctx.repo.clone();
        tasks.push(tokio::spawn(async move { repo.delete_operator(id).await }));
    }
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(match task.await.unwrap() {
            Ok(deleted) => deleted,
            Err(PrefixdError::Conflict(_)) => false,
            Err(error) => panic!("{error}"),
        });
    }
    outcomes.sort();
    assert_eq!(outcomes, [false, true]);
    let remaining = ctx.repo.list_operators().await.unwrap();
    assert_eq!(remaining.len(), 1);

    // Alone, the last local Admin is refused and a non-Admin is not.
    let viewer = ctx
        .repo
        .create_operator("viewer", "hash", OperatorRole::Viewer, None)
        .await
        .unwrap();
    let last = ctx.repo.delete_operator(remaining[0].operator_id).await;
    assert!(matches!(last, Err(PrefixdError::Conflict(_))), "{last:?}");
    assert!(ctx.repo.delete_operator(viewer.operator_id).await.unwrap());
    assert!(!ctx.repo.delete_operator(viewer.operator_id).await.unwrap());
}

#[tokio::test]
async fn cleanup_removes_only_expired_rows_and_never_waits() {
    let ctx = TestContext::new().await;
    let live = sign_in(ctx.repo.as_ref()).await;
    for _ in 0..2 {
        sign_in(ctx.repo.as_ref()).await;
    }
    let mut login = NewOidcLogin {
        state_hash: [0; 32],
        browser_hash: [2; 32],
        config_hash: CONFIG,
        secrets: OidcLoginSecrets {
            nonce: "nonce".into(),
            pkce_verifier: "verifier".into(),
        },
        lifetime: Duration::from_secs(300),
    };
    for state in 1..=3 {
        login.state_hash = [state; 32];
        ctx.repo.create_oidc_login(&login).await.unwrap();
    }
    sqlx::raw_sql(&format!(
        "UPDATE oidc_grants SET created_at = NOW() - INTERVAL '2 hours', \
             expires_at = NOW() - INTERVAL '1 hour' WHERE grant_id <> '{}'; \
         UPDATE oidc_logins SET expires_at = NOW() - INTERVAL '1 hour' \
             WHERE state_hash <> decode(repeat('01', 32), 'hex')",
        live.grant_id
    ))
    .execute(&ctx.pool)
    .await
    .unwrap();

    // Another transaction holds one expired row of each kind.
    let mut gate = ctx.pool.begin().await.unwrap();
    for table in ["oidc_grants", "oidc_logins"] {
        sqlx::query(&format!(
            "SELECT 1 FROM {table} WHERE expires_at <= NOW() LIMIT 1 FOR UPDATE"
        ))
        .execute(&mut *gate)
        .await
        .unwrap();
    }
    let counts = async || -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM oidc_grants), (SELECT count(*) FROM oidc_logins)",
        )
        .fetch_one(&ctx.pool)
        .await
        .unwrap()
    };
    let clean = || tokio::time::timeout(Duration::from_secs(5), ctx.repo.delete_expired_oidc());
    clean().await.expect("cleanup waited for a lock").unwrap();
    assert_eq!(counts().await, (2, 2), "the live row and the locked row");
    gate.rollback().await.unwrap();
    clean().await.unwrap().unwrap();
    assert_eq!(counts().await, (1, 1));
    let found = ctx
        .repo
        .get_oidc_grant(live.identity_id, live.grant_id, &CONFIG)
        .await
        .unwrap();
    assert!(found.is_some());
}
