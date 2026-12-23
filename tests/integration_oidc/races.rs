//! Concurrent writes, with the interleaving fixed. A test pauses one side on a
//! lock, waits until PostgreSQL reports how many sessions are blocked, and only
//! then lets them go.

use std::time::Duration;

use prefixd::db::RepositoryTrait;
use prefixd::domain::{NewOidcGrant, NewOidcLogin, OidcGrant, OidcLoginSecrets, OperatorRole};
use prefixd::error::PrefixdError;
use sqlx::PgPool;

use crate::common::TestContext;

pub const CONFIG: [u8; 32] = [7; 32];

/// Take the number a sign-in gets when it starts.
async fn start(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT nextval('oidc_sign_in_order')")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Finish a sign-in that started after every deletion.
pub async fn sign_in(repo: &dyn RepositoryTrait) -> OidcGrant {
    finish(repo, i64::MAX).await.unwrap()
}

/// Finish a sign-in, or `None` when its account was deleted after it started.
async fn finish(repo: &dyn RepositoryTrait, start_order: i64) -> Option<OidcGrant> {
    repo.create_oidc_grant(&NewOidcGrant {
        issuer: "https://sso.example.org",
        subject: "user-1",
        display_name: Some("Ann"),
        role: OperatorRole::Admin,
        config_hash: CONFIG,
        lifetime: Duration::from_secs(600),
        start_order,
    })
    .await
    .unwrap()
}

async fn cutoff(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT sign_in_cutoff FROM oidc_identities")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Wait until exactly `count` sessions are blocked on a lock.
pub async fn blocked(pool: &PgPool, count: i64) {
    let wait = async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()",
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

/// Make each `event` on `table` wait for a lock this test holds, and
/// return the transaction that holds it.
pub async fn pause(
    pool: &PgPool,
    event: &str,
    table: &str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION pause() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             PERFORM pg_advisory_xact_lock_shared(35);
             IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
             RETURN NEW;
         END $$;
         CREATE TRIGGER pause BEFORE {event} ON {table}
             FOR EACH ROW EXECUTE FUNCTION pause();"
    )))
    .execute(pool)
    .await
    .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(35)")
        .execute(&mut *gate)
        .await
        .unwrap();
    gate
}

/// Hold the first sign-in after its account insert, before it locks the
/// account, and return the transaction that holds it. A sequence picks the
/// first one, since a sign-in that waits cannot record that it was picked.
async fn pause_first_sign_in_after_its_insert(
    pool: &PgPool,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    sqlx::raw_sql(
        "CREATE SEQUENCE paused_sign_ins;
         CREATE FUNCTION pause_sign_in() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF nextval('paused_sign_ins') = 1 THEN
                 PERFORM pg_advisory_xact_lock_shared(36);
             END IF;
             RETURN NULL;
         END $$;
         CREATE TRIGGER pause_sign_in AFTER INSERT ON oidc_identities
             FOR EACH STATEMENT EXECUTE FUNCTION pause_sign_in();",
    )
    .execute(pool)
    .await
    .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(36)")
        .execute(&mut *gate)
        .await
        .unwrap();
    gate
}

/// Wait until one session waits for another transaction's row lock.
async fn waiting_on_a_row(pool: &PgPool) {
    let wait = async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'transactionid' AND datname = current_database()",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .expect("no session waited on a row");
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

async fn account_actions(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE target_type = 'sso_account' ORDER BY action",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn deletion_waits_for_a_sign_in_and_removes_its_grant() {
    let ctx = TestContext::new().await;
    let account = sign_in(ctx.repo.as_ref()).await.identity_id;
    let gate = pause(&ctx.pool, "INSERT", "oidc_grants").await;
    // The sign-in holds the account's lock and has not stored its grant.
    let repo = ctx.repo.clone();
    let signing_in = tokio::spawn(async move { sign_in(repo.as_ref()).await });
    blocked(&ctx.pool, 1).await;
    let repo = ctx.repo.clone();
    let deleting = tokio::spawn(async move { repo.delete_sso_account(account, "admin").await });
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
async fn sign_ins_that_wait_for_a_deletion_are_ordered_by_their_start() {
    let ctx = TestContext::new().await;
    let old = sign_in(ctx.repo.as_ref()).await;
    let before = start(&ctx.pool).await;
    let gate = pause(&ctx.pool, "DELETE", "oidc_grants").await;
    // The deletion holds the account's lock, has taken its number and has not
    // removed the grant.
    let repo = ctx.repo.clone();
    let deleting =
        tokio::spawn(async move { repo.delete_sso_account(old.identity_id, "admin").await });
    blocked(&ctx.pool, 1).await;
    let repo = ctx.repo.clone();
    let earlier = tokio::spawn(async move { finish(repo.as_ref(), before).await });
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();

    assert!(deleting.await.unwrap().unwrap());
    let earlier = earlier.await.unwrap();
    assert!(
        earlier.is_none(),
        "an earlier sign-in used a deleted account"
    );
    assert_eq!(accounts(&ctx.pool).await, (1, 1, 0), "nothing was written");
    assert_eq!(
        account_actions(&ctx.pool).await,
        ["sso_account.create", "sso_account.delete"]
    );

    // One that starts after the deletion reactivates the account. The earlier
    // one is still refused.
    let after = start(&ctx.pool).await;
    let new = finish(ctx.repo.as_ref(), after).await.unwrap();
    assert_eq!(new.identity_id, old.identity_id);
    assert!(finish(ctx.repo.as_ref(), before).await.is_none());
    assert_eq!(accounts(&ctx.pool).await, (1, 0, 1));
    assert_eq!(
        account_actions(&ctx.pool).await,
        [
            "sso_account.create",
            "sso_account.delete",
            "sso_account.restore"
        ]
    );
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
async fn a_sign_in_that_starts_after_the_deletions_number_counts_as_later() {
    let ctx = TestContext::new().await;
    let old = sign_in(ctx.repo.as_ref()).await;
    let gate = pause(&ctx.pool, "DELETE", "oidc_grants").await;
    let repo = ctx.repo.clone();
    let deleting =
        tokio::spawn(async move { repo.delete_sso_account(old.identity_id, "admin").await });
    blocked(&ctx.pool, 1).await;
    // The deletion has its number but has not committed.
    let between = start(&ctx.pool).await;
    let repo = ctx.repo.clone();
    let signing_in = tokio::spawn(async move { finish(repo.as_ref(), between).await });
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();

    assert!(deleting.await.unwrap().unwrap());
    let new = signing_in.await.unwrap().unwrap();
    assert_eq!(new.identity_id, old.identity_id);
    assert_eq!(
        accounts(&ctx.pool).await,
        (1, 0, 1),
        "the old grant is gone"
    );
}

#[tokio::test]
async fn a_sign_in_that_starts_while_a_deletion_waits_is_refused() {
    let ctx = TestContext::new().await;
    let account = sign_in(ctx.repo.as_ref()).await.identity_id;
    // Only lock the row. After an update, PostgreSQL would evaluate a waiting
    // UPDATE again, with a new number, and hide one taken before the wait.
    let mut gate = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM oidc_identities FOR UPDATE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let repo = ctx.repo.clone();
    let deleting = tokio::spawn(async move { repo.delete_sso_account(account, "admin").await });
    blocked(&ctx.pool, 1).await;
    let during = start(&ctx.pool).await;
    gate.rollback().await.unwrap();

    assert!(deleting.await.unwrap().unwrap());
    assert!(finish(ctx.repo.as_ref(), during).await.is_none());
    assert_eq!(accounts(&ctx.pool).await, (1, 1, 0));
}

#[tokio::test]
async fn nothing_lowers_the_cutoff() {
    let ctx = TestContext::new().await;
    let sequence: (i64, bool) = sqlx::query_as(
        "SELECT cache_size, cycle FROM pg_sequences WHERE sequencename = 'oidc_sign_in_order'",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    assert_eq!(
        sequence,
        (1, false),
        "every connection must share one counter"
    );
    let account = sign_in(ctx.repo.as_ref()).await.identity_id;
    for _ in 0..5 {
        start(&ctx.pool).await;
    }
    let old = start(&ctx.pool).await;
    assert!(ctx.repo.delete_sso_account(account, "admin").await.unwrap());
    let first = cutoff(&ctx.pool).await;
    assert!(first > old);
    sign_in(ctx.repo.as_ref()).await;
    assert_eq!(
        cutoff(&ctx.pool).await,
        first,
        "reactivation changed the cutoff"
    );
    // Even if someone resets the sequence, the next deletion keeps the cutoff.
    sqlx::query("SELECT setval('oidc_sign_in_order', 1)")
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert!(ctx.repo.delete_sso_account(account, "admin").await.unwrap());
    assert_eq!(
        cutoff(&ctx.pool).await,
        first,
        "a deletion lowered the cutoff"
    );
    // A number at the cutoff is refused too. The next one is not.
    assert!(finish(ctx.repo.as_ref(), old).await.is_none());
    assert!(
        finish(ctx.repo.as_ref(), first).await.is_none(),
        "at the cutoff"
    );
    assert!(finish(ctx.repo.as_ref(), first + 1).await.is_some());
}

async fn concurrent_sign_ins(ctx: &TestContext) -> uuid::Uuid {
    let gate = pause(&ctx.pool, "INSERT", "oidc_grants").await;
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
    grants[0].identity_id
}

#[tokio::test]
async fn two_first_sign_ins_share_one_account() {
    let ctx = TestContext::new().await;
    concurrent_sign_ins(&ctx).await;
    assert_eq!(account_actions(&ctx.pool).await, ["sso_account.create"]);
}

#[tokio::test]
async fn concurrent_sign_ins_restore_once() {
    let ctx = TestContext::new().await;
    let id = sign_in(ctx.repo.as_ref()).await.identity_id;
    assert!(ctx.repo.delete_sso_account(id, "admin").await.unwrap());
    assert_eq!(concurrent_sign_ins(&ctx).await, id);
    assert_eq!(
        account_actions(&ctx.pool).await,
        [
            "sso_account.create",
            "sso_account.delete",
            "sso_account.restore"
        ]
    );
}

/// The deletion changes the account after the sign-in's insert and before its
/// update. Only the update's row lock sees the new cutoff.
#[tokio::test]
async fn a_deletion_between_a_sign_ins_insert_and_update_refuses_it() {
    let ctx = TestContext::new().await;
    let old = sign_in(ctx.repo.as_ref()).await;
    let before = start(&ctx.pool).await;
    let insert_gate = pause_first_sign_in_after_its_insert(&ctx.pool).await;
    let repo = ctx.repo.clone();
    let signing_in = tokio::spawn(async move { finish(repo.as_ref(), before).await });
    blocked(&ctx.pool, 1).await;
    // The deletion has raised the cutoff and holds the account's row.
    let delete_gate = pause(&ctx.pool, "DELETE", "oidc_grants").await;
    let repo = ctx.repo.clone();
    let deleting =
        tokio::spawn(async move { repo.delete_sso_account(old.identity_id, "admin").await });
    blocked(&ctx.pool, 2).await;
    insert_gate.rollback().await.unwrap();
    waiting_on_a_row(&ctx.pool).await;
    delete_gate.rollback().await.unwrap();

    assert!(deleting.await.unwrap().unwrap());
    assert!(
        signing_in.await.unwrap().is_none(),
        "a sign-in that started before the deletion restored the account"
    );
    assert_eq!(accounts(&ctx.pool).await, (1, 1, 0));
    assert_eq!(
        account_actions(&ctx.pool).await,
        ["sso_account.create", "sso_account.delete"]
    );
}

/// Another sign-in restores the account after this one's insert and before its
/// update. Only the update's row lock sees that the account is restored.
#[tokio::test]
async fn a_restore_between_a_sign_ins_insert_and_update_is_recorded_once() {
    let ctx = TestContext::new().await;
    let id = sign_in(ctx.repo.as_ref()).await.identity_id;
    assert!(ctx.repo.delete_sso_account(id, "admin").await.unwrap());
    let insert_gate = pause_first_sign_in_after_its_insert(&ctx.pool).await;
    let repo = ctx.repo.clone();
    let later = tokio::spawn(async move { sign_in(repo.as_ref()).await });
    blocked(&ctx.pool, 1).await;
    // The first sign-in has restored the account and holds its row.
    let grant_gate = pause(&ctx.pool, "INSERT", "oidc_grants").await;
    let repo = ctx.repo.clone();
    let first = tokio::spawn(async move { sign_in(repo.as_ref()).await });
    blocked(&ctx.pool, 2).await;
    insert_gate.rollback().await.unwrap();
    waiting_on_a_row(&ctx.pool).await;
    grant_gate.rollback().await.unwrap();

    assert_eq!(first.await.unwrap().identity_id, id);
    assert_eq!(later.await.unwrap().identity_id, id);
    assert_eq!(accounts(&ctx.pool).await, (1, 0, 2));
    assert_eq!(
        account_actions(&ctx.pool).await,
        [
            "sso_account.create",
            "sso_account.delete",
            "sso_account.restore"
        ],
        "both sign-ins recorded a restore"
    );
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
            .create_operator(
                name,
                "hash",
                OperatorRole::Admin,
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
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
        tasks.push(tokio::spawn(async move {
            repo.delete_operator(id, "admin").await
        }));
    }
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(match task.await.unwrap() {
            Ok(deleted) => deleted,
            Err(PrefixdError::Conflict { .. }) => false,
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
        .create_operator(
            "viewer",
            "hash",
            OperatorRole::Viewer,
            None,
            &prefixd::domain::AccessWriter::LocalCli,
        )
        .await
        .unwrap();
    let last = ctx
        .repo
        .delete_operator(remaining[0].operator_id, "admin")
        .await;
    assert!(
        matches!(last, Err(PrefixdError::Conflict { .. })),
        "{last:?}"
    );
    assert!(
        ctx.repo
            .delete_operator(viewer.operator_id, "admin")
            .await
            .unwrap()
    );
    assert!(
        !ctx.repo
            .delete_operator(viewer.operator_id, "admin")
            .await
            .unwrap()
    );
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
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE oidc_grants SET created_at = NOW() - INTERVAL '2 hours', \
             expires_at = NOW() - INTERVAL '1 hour' WHERE grant_id <> '{}'; \
         UPDATE oidc_logins SET expires_at = NOW() - INTERVAL '1 hour' \
             WHERE state_hash <> decode(repeat('01', 32), 'hex')",
        live.grant_id
    )))
    .execute(&ctx.pool)
    .await
    .unwrap();

    // Another transaction holds one expired row of each kind.
    let mut gate = ctx.pool.begin().await.unwrap();
    for table in ["oidc_grants", "oidc_logins"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT 1 FROM {table} WHERE expires_at <= NOW() LIMIT 1 FOR UPDATE"
        )))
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
