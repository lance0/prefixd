//! Writes that create lasting access check the acting session again (ADR 035
//! §12). Over real HTTP, a request is authorized, its session ends, and only
//! then does its body arrive.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use prefixd::db::RepositoryTrait;
use prefixd::domain::{AccessWriter, ActingSession, OidcGrant, OperatorRole};
use prefixd::error::{PrefixdError, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::common::TestContext;
use crate::fixture::{Browser, PASSWORD, World, issuer_test};
use crate::races::{CONFIG, blocked, pause, sign_in};

const NEW_PASSWORD: &str = "another-long-password";

async fn serve(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

/// A request whose handler is waiting for its body.
struct Held {
    stream: TcpStream,
    body: String,
}

impl Held {
    async fn send(
        address: SocketAddr,
        browser: &Browser,
        (method, path, body): &(&str, String, Value),
    ) -> Self {
        let body = body.to_string();
        let mut stream = TcpStream::connect(address).await.unwrap();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
             Cookie: id={}\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
            browser.session().unwrap(),
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut held = Self { stream, body };
        // hyper sends this when the body is first read, after authorization.
        assert_eq!(held.status().await, StatusCode::CONTINUE, "{method} {path}");
        held
    }

    async fn status(&mut self) -> StatusCode {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let byte = tokio::time::timeout(Duration::from_secs(20), self.stream.read_u8());
            head.push(byte.await.expect("no reply").unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        head[9..12].parse().unwrap()
    }

    async fn finish(mut self) -> StatusCode {
        self.stream.write_all(self.body.as_bytes()).await.unwrap();
        self.status().await
    }
}

/// Everything the access writes can change.
async fn access(w: &World) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'operator ' || username || ' ' || password_hash FROM operators \
         UNION ALL SELECT 'token ' || name FROM api_tokens ORDER BY 1",
    )
    .fetch_all(&w.ctx.pool)
    .await
    .unwrap()
}

async fn operator_id(w: &World, username: &str) -> String {
    let operator = w.ctx.repo.get_operator_by_username(username).await;
    operator.unwrap().unwrap().operator_id.to_string()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Nothing,
    DirectoryDeleted,
    DirectoryExpired,
    DirectoryLogout,
    LocalDeleted,
    LocalReset,
}

/// Sign in, hold one write, end its session, then send the body. Returns the
/// status and whether anything was written.
async fn held_write(
    w: &World,
    app: &Router,
    address: SocketAddr,
    root: &mut Browser,
    end: End,
    write: &(&str, String, Value),
    name: &str,
) -> (StatusCode, bool) {
    let mut actor = Browser::default();
    let directory = !matches!(end, End::LocalDeleted | End::LocalReset);
    let account = if directory {
        w.user(name, &["admins"]);
        let me = actor.sign_in(app, &w.issuer).await;
        me["operator_id"].as_str().unwrap().to_owned()
    } else {
        w.local(name, OperatorRole::Admin).await;
        assert_eq!(actor.password(app, name).await.status, StatusCode::OK);
        operator_id(w, name).await
    };
    let held = Held::send(address, &actor, write).await;
    let reply = match end {
        End::Nothing => None,
        End::DirectoryExpired => {
            w.execute(&format!(
                "UPDATE oidc_grants SET created_at = NOW() - INTERVAL '2 hours', \
                 expires_at = NOW() - INTERVAL '1 hour' WHERE identity_id = '{account}'"
            ))
            .await;
            None
        }
        End::DirectoryLogout => Some(actor.clone().logout(app).await),
        End::DirectoryDeleted => {
            let path = format!("/v1/sso-accounts/{account}");
            Some(root.call(app, "DELETE", &path, Value::Null).await)
        }
        End::LocalDeleted => {
            let path = format!("/v1/operators/{account}");
            Some(root.call(app, "DELETE", &path, Value::Null).await)
        }
        End::LocalReset => {
            let path = format!("/v1/operators/{account}/password");
            let body = json!({"new_password": NEW_PASSWORD});
            Some(root.call(app, "PUT", &path, body).await)
        }
    };
    if let Some(reply) = reply {
        assert!(reply.status.is_success(), "{end:?}: {reply:?}");
    }
    assert_eq!(
        actor.clone().me(app).await.is_some(),
        end == End::Nothing,
        "{end:?}"
    );
    let before = access(w).await;
    let status = held.finish().await;
    (status, access(w).await != before)
}

issuer_test!(an_ended_session_cannot_create_lasting_access, |env| {
    let w = World::new(&env).await;
    let app = w.app().await;
    let address = serve(app.clone()).await;
    w.local("root", OperatorRole::Admin).await;
    w.local("victim", OperatorRole::Viewer).await;
    let mut root = Browser::default();
    root.password(&app, "root").await;
    let reset = format!("/v1/operators/{}/password", operator_id(&w, "victim").await);

    let mut wrong = Vec::new();
    for (index, end) in [
        End::Nothing,
        End::DirectoryDeleted,
        End::DirectoryExpired,
        End::DirectoryLogout,
        End::LocalDeleted,
        End::LocalReset,
    ]
    .into_iter()
    .enumerate()
    {
        let writes = [
            (
                "POST",
                "/v1/operators".to_owned(),
                json!({"username": format!("new-{index}"), "password": NEW_PASSWORD, "role": "admin"}),
                StatusCode::CREATED,
            ),
            (
                "PUT",
                reset.clone(),
                json!({"new_password": format!("{NEW_PASSWORD}-{index}")}),
                StatusCode::NO_CONTENT,
            ),
            (
                "POST",
                "/v1/tokens".to_owned(),
                json!({"name": format!("token-{index}"), "scope": "admin"}),
                StatusCode::CREATED,
            ),
            (
                "POST",
                "/v1/tokens/token-0/rotate".to_owned(),
                json!({"name": format!("replacement-{index}"), "expires_at": null}),
                StatusCode::CREATED,
            ),
        ];
        for (kind, (method, path, body, success)) in writes.into_iter().enumerate() {
            let name = format!("actor-{index}-{kind}");
            let write = (method, path, body);
            let outcome = held_write(&w, &app, address, &mut root, end, &write, &name).await;
            let expected = if end == End::Nothing {
                (success, true)
            } else {
                (StatusCode::UNAUTHORIZED, false)
            };
            if outcome != expected {
                wrong.push(format!("{end:?} {method} {}: {outcome:?}", write.1));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
});

issuer_test!(
    an_own_password_change_needs_the_password_it_signed_in_with,
    |env| {
        let w = World::new(&env).await;
        let app = w.app().await;
        let address = serve(app.clone()).await;
        w.local("root", OperatorRole::Admin).await;
        w.local("viewer", OperatorRole::Viewer).await;
        let (mut root, mut viewer) = (Browser::default(), Browser::default());
        root.password(&app, "root").await;
        viewer.password(&app, "viewer").await;
        let path = format!("/v1/operators/{}/password", operator_id(&w, "viewer").await);
        let own = |current: &str, new: &str| {
            (
                "PUT",
                path.clone(),
                json!({"current_password": current, "new_password": new}),
            )
        };

        // An Admin resets it while the user's own change waits for its body.
        let held = Held::send(address, &viewer, &own(PASSWORD, "stolen-password")).await;
        let reply = root
            .call(&app, "PUT", &path, json!({"new_password": NEW_PASSWORD}))
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        let before = access(&w).await;
        assert_eq!(held.finish().await, StatusCode::UNAUTHORIZED);
        assert_eq!(access(&w).await, before);

        // A live session still needs the current password, and a Viewer may use it.
        let login = json!({"username": "viewer", "password": NEW_PASSWORD});
        let mut viewer = Browser::default();
        let reply = viewer.call(&app, "POST", "/v1/auth/login", login).await;
        assert_eq!(reply.status, StatusCode::OK);
        for (current, status) in [
            ("not-the-password", StatusCode::BAD_REQUEST),
            (NEW_PASSWORD, StatusCode::NO_CONTENT),
        ] {
            let (method, path, body) = own(current, "a-third-password");
            let reply = viewer.call(&app, method, &path, body).await;
            assert_eq!(reply.status, status, "{current}");
        }
    }
);

/// One of the three writes, straight through the repository.
#[derive(Clone, Copy, Debug)]
enum Write {
    Operator,
    Password(Uuid),
    Token,
}

impl Write {
    /// Whether the write changed anything.
    async fn run(self, repo: &dyn RepositoryTrait, session: &ActingSession) -> Result<bool> {
        let writer = AccessWriter::Session(session.clone());
        match self {
            Self::Operator => repo
                .create_operator("new", "new-hash", OperatorRole::Admin, None, &writer)
                .await
                .map(|_| true),
            Self::Password(target) => {
                let username = repo
                    .update_operator_password(target, "reset-hash", session)
                    .await;
                username.map(|username| username.is_some())
            }
            Self::Token => {
                let request = prefixd::auth::token::NewToken {
                    name: "new".into(),
                    scope: prefixd::domain::TokenScope::Admin,
                    source: None,
                    pop: None,
                    expires_at: None,
                };
                let now = jiff::Timestamp::now();
                prefixd::auth::token::create(repo, request, "test", &writer, now)
                    .await
                    .map(|_| true)
            }
        }
    }

    fn spawn(
        self,
        ctx: &TestContext,
        session: &ActingSession,
    ) -> tokio::task::JoinHandle<Result<bool>> {
        let (repo, session) = (ctx.repo.clone(), session.clone());
        tokio::spawn(async move { self.run(repo.as_ref(), &session).await })
    }
}

/// Insert a local account with a chosen ID, so tests control the lock order.
async fn local(ctx: &TestContext, id: u128, role: &str) -> (Uuid, ActingSession) {
    let operator_id = Uuid::from_u128(id);
    sqlx::query(
        "INSERT INTO operators (operator_id, username, password_hash, role) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(operator_id)
    .bind(format!("user-{id}"))
    .bind(format!("hash-{id}"))
    .bind(role)
    .execute(&ctx.pool)
    .await
    .unwrap();
    let session = ActingSession::Local {
        operator_id,
        password_hash: format!("hash-{id}").into(),
    };
    (operator_id, session)
}

fn directory(grant: &OidcGrant) -> ActingSession {
    ActingSession::Directory {
        identity_id: grant.identity_id,
        grant_id: grant.grant_id,
        config_hash: CONFIG,
    }
}

async fn hash(ctx: &TestContext, id: Uuid) -> Option<String> {
    let operator = ctx.repo.get_operator_by_id(id).await.unwrap();
    operator.map(|operator| operator.password_hash.expose_secret().to_owned())
}

/// The new operators, the new tokens and their audit rows.
async fn created(ctx: &TestContext) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM operators WHERE username = 'new'), \
                (SELECT count(*) FROM api_tokens), \
                (SELECT count(*) FROM audit_log WHERE action = 'api_token.create')",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap()
}

#[track_caller]
fn ended(outcome: Result<bool>, case: &str) {
    assert!(
        matches!(outcome, Err(PrefixdError::Unauthorized { .. })),
        "{case}: {outcome:?}"
    );
}

#[tokio::test]
async fn each_fact_about_the_acting_session_is_checked() {
    let ctx = TestContext::new().await;
    let (target, _) = local(&ctx, 1, "viewer").await;
    let (admin, live) = local(&ctx, 2, "admin").await;
    let (viewer, viewing) = local(&ctx, 3, "viewer").await;
    let grant = sign_in(ctx.repo.as_ref()).await;
    let other = sign_in(ctx.repo.as_ref()).await;
    let (account, grant_id) = (grant.identity_id, grant.grant_id);
    let second: Uuid = sqlx::query_scalar(
        "INSERT INTO oidc_identities (issuer, subject) \
         VALUES ('https://sso.example.org', 'user-2') RETURNING identity_id",
    )
    .fetch_one(&ctx.pool)
    .await
    .unwrap();
    let session = |identity_id, grant_id, config_hash| ActingSession::Directory {
        identity_id,
        grant_id,
        config_hash,
    };
    let writes = [Write::Operator, Write::Password(target), Write::Token];
    for write in writes {
        for (case, session) in [
            (
                "an unknown account",
                session(Uuid::new_v4(), grant_id, CONFIG),
            ),
            ("another account's grant", session(second, grant_id, CONFIG)),
            ("an unknown grant", session(account, Uuid::new_v4(), CONFIG)),
            ("another configuration", session(account, grant_id, [8; 32])),
            (
                "a deleted operator",
                ActingSession::Local {
                    operator_id: Uuid::new_v4(),
                    password_hash: "hash-2".into(),
                },
            ),
            (
                "a changed password",
                ActingSession::Local {
                    operator_id: admin,
                    password_hash: "hash-1".into(),
                },
            ),
            ("a local Viewer", viewing.clone()),
        ] {
            let outcome = write.run(ctx.repo.as_ref(), &session).await;
            ended(outcome, &format!("{write:?} {case}"));
        }
        // The other grant is live, but this one has the wrong account, role or
        // deadline.
        for (case, change, undo) in [
            (
                "a deleted account whose grant remains",
                "UPDATE oidc_identities SET deleted_at = NOW()".to_owned(),
                "UPDATE oidc_identities SET deleted_at = NULL",
            ),
            (
                "a lower role",
                format!("UPDATE oidc_grants SET role = 'operator' WHERE grant_id = '{grant_id}'"),
                "UPDATE oidc_grants SET role = 'admin'",
            ),
            (
                "an expired grant",
                format!(
                    "UPDATE oidc_grants SET created_at = NOW() - INTERVAL '2 minutes', \
                     expires_at = NOW() - INTERVAL '1 minute' WHERE grant_id = '{grant_id}'"
                ),
                "UPDATE oidc_grants SET created_at = NOW(), expires_at = NOW() + INTERVAL '1 hour'",
            ),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(change))
                .execute(&ctx.pool)
                .await
                .unwrap();
            let outcome = write.run(ctx.repo.as_ref(), &directory(&grant)).await;
            ended(outcome, &format!("{write:?} {case}"));
            // The session is checked before the target, so this is not a 404.
            let missing = Write::Password(Uuid::new_v4());
            let outcome = missing.run(ctx.repo.as_ref(), &directory(&grant)).await;
            ended(outcome, &format!("missing target, {case}"));
            sqlx::raw_sql(undo).execute(&ctx.pool).await.unwrap();
        }
        assert_eq!(created(&ctx).await, (0, 0, 0), "{write:?}");
        assert_eq!(hash(&ctx, target).await.unwrap(), "hash-1", "{write:?}");
    }

    // The same facts let each write through. A duplicate name is a conflict.
    for (write, session) in writes.into_iter().zip([&directory(&other), &live, &live]) {
        assert!(write.run(ctx.repo.as_ref(), session).await.unwrap());
    }
    assert_eq!(created(&ctx).await, (1, 1, 1));
    assert_eq!(hash(&ctx, target).await.unwrap(), "reset-hash");
    for write in [Write::Operator, Write::Token] {
        let outcome = write.run(ctx.repo.as_ref(), &live).await;
        assert!(
            matches!(outcome, Err(PrefixdError::Conflict { .. })),
            "{write:?}: {outcome:?}"
        );
    }
    let missing = Write::Password(Uuid::new_v4());
    assert!(!missing.run(ctx.repo.as_ref(), &live).await.unwrap());
    let own = Write::Password(viewer);
    assert!(own.run(ctx.repo.as_ref(), &viewing).await.unwrap());
}

#[tokio::test]
async fn a_write_and_an_ending_session_commit_in_either_order() {
    for logout in [false, true] {
        // The write commits first. The other side waits, and then sees it.
        let ctx = TestContext::new().await;
        let grant = sign_in(ctx.repo.as_ref()).await;
        let end = |repo: std::sync::Arc<dyn RepositoryTrait>| {
            let (account, grant) = (grant.identity_id, grant.grant_id);
            tokio::spawn(async move {
                if logout {
                    repo.delete_oidc_grant(grant).await.unwrap();
                } else {
                    assert!(repo.delete_sso_account(account, "admin").await.unwrap());
                }
                repo.get_operator_by_username("new").await.unwrap()
            })
        };
        let gate = pause(&ctx.pool, "INSERT", "operators").await;
        let writing = Write::Operator.spawn(&ctx, &directory(&grant));
        blocked(&ctx.pool, 1).await;
        let ending = end(ctx.repo.clone());
        blocked(&ctx.pool, 2).await;
        gate.rollback().await.unwrap();
        assert!(writing.await.unwrap().unwrap());
        let found = ending.await.unwrap();
        assert!(
            found.is_some(),
            "logout={logout}: the write was not visible"
        );

        // The session ends first. The write waits, and is then refused.
        let ctx = TestContext::new().await;
        let grant = sign_in(ctx.repo.as_ref()).await;
        let end = |repo: std::sync::Arc<dyn RepositoryTrait>| {
            let (account, grant) = (grant.identity_id, grant.grant_id);
            tokio::spawn(async move {
                if logout {
                    repo.delete_oidc_grant(grant).await.unwrap();
                } else {
                    assert!(repo.delete_sso_account(account, "admin").await.unwrap());
                }
            })
        };
        // A deletion pauses after it locks the account. A logout queues on the
        // grant, ahead of the write.
        let gate = if logout {
            let mut gate = ctx.pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_grants FOR UPDATE")
                .execute(&mut *gate)
                .await
                .unwrap();
            gate
        } else {
            pause(&ctx.pool, "DELETE", "oidc_grants").await
        };
        let ending = end(ctx.repo.clone());
        blocked(&ctx.pool, 1).await;
        let writing = Write::Operator.spawn(&ctx, &directory(&grant));
        blocked(&ctx.pool, 2).await;
        gate.rollback().await.unwrap();
        ending.await.unwrap();
        ended(writing.await.unwrap(), &format!("logout={logout}"));
        assert_eq!(created(&ctx).await, (0, 0, 0), "logout={logout}");
    }
}

/// Give the grant a deadline that is close by PostgreSQL's clock.
async fn expire_soon(ctx: &TestContext, grant: &OidcGrant) {
    sqlx::query(
        "UPDATE oidc_grants SET expires_at = clock_timestamp() + INTERVAL '2 seconds' \
         WHERE grant_id = $1",
    )
    .bind(grant.grant_id)
    .execute(&ctx.pool)
    .await
    .unwrap();
}

/// Wait until PostgreSQL's clock passes the grant's deadline.
async fn expired(ctx: &TestContext, grant: &OidcGrant) {
    let wait = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT expires_at <= clock_timestamp() FROM oidc_grants WHERE grant_id = $1",
        )
        .bind(grant.grant_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait)
        .await
        .expect("the grant never expired");
}

#[tokio::test]
async fn a_grant_that_expires_during_a_wait_writes_nothing() {
    // While the write waits for a row lock, before the first check.
    let ctx = TestContext::new().await;
    let (target, _) = local(&ctx, 1, "viewer").await;
    let grant = sign_in(ctx.repo.as_ref()).await;
    let mut gate = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM operators FOR UPDATE")
        .execute(&mut *gate)
        .await
        .unwrap();
    expire_soon(&ctx, &grant).await;
    let writing = Write::Password(target).spawn(&ctx, &directory(&grant));
    blocked(&ctx.pool, 1).await;
    expired(&ctx, &grant).await;
    gate.rollback().await.unwrap();
    ended(writing.await.unwrap(), "row lock");
    assert_eq!(hash(&ctx, target).await.unwrap(), "hash-1");

    // While the insert waits for the same name, after the first check. A
    // duplicate name does not hide the ended session.
    for (write, insert) in [
        (
            Write::Operator,
            "INSERT INTO operators (username, password_hash, role) VALUES ('new', 'x', 'viewer')",
        ),
        (
            Write::Token,
            "INSERT INTO api_tokens (name, token_hash, scope, created_by) \
             VALUES ('new', decode(repeat('01', 32), 'hex'), 'admin', 'x')",
        ),
    ] {
        for duplicate in [false, true] {
            let ctx = TestContext::new().await;
            let grant = sign_in(ctx.repo.as_ref()).await;
            let mut gate = ctx.pool.begin().await.unwrap();
            sqlx::query(insert).execute(&mut *gate).await.unwrap();
            expire_soon(&ctx, &grant).await;
            let writing = write.spawn(&ctx, &directory(&grant));
            blocked(&ctx.pool, 1).await;
            expired(&ctx, &grant).await;
            if duplicate {
                gate.commit().await.unwrap();
            } else {
                gate.rollback().await.unwrap();
            }
            let case = format!("{write:?} duplicate={duplicate}");
            ended(writing.await.unwrap(), &case);
            let (operators, tokens, audits) = created(&ctx).await;
            assert_eq!(operators + tokens, i64::from(duplicate), "{case}");
            assert_eq!(audits, 0, "{case}");
        }
    }
}

#[tokio::test]
async fn password_resets_and_deletions_do_not_deadlock() {
    // Two Admins reset each other. The second sees its own hash changed.
    let ctx = TestContext::new().await;
    let (first, as_first) = local(&ctx, 1, "admin").await;
    let (second, as_second) = local(&ctx, 2, "admin").await;
    let mut gate = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM operators FOR UPDATE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let resets = [
        Write::Password(second).spawn(&ctx, &as_first),
        Write::Password(first).spawn(&ctx, &as_second),
    ];
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();
    let mut succeeded = 0;
    for reset in resets {
        match reset.await.unwrap() {
            Ok(changed) => succeeded += usize::from(changed),
            outcome => ended(outcome, "the second reset"),
        }
    }
    assert_eq!(succeeded, 1);

    // A deletion has locked its rows and pauses. A reset of the same target,
    // whose ID sorts before the Admin's, waits for it.
    let ctx = TestContext::new().await;
    let (target, _) = local(&ctx, 1, "viewer").await;
    let (_, admin) = local(&ctx, 2, "admin").await;
    let preferences = Default::default();
    ctx.repo
        .upsert_notification_preferences(target, &preferences)
        .await
        .unwrap();
    let gate = pause(&ctx.pool, "DELETE", "notification_preferences").await;
    let repo = ctx.repo.clone();
    let deleting = tokio::spawn(async move { repo.delete_operator(target, "admin").await });
    blocked(&ctx.pool, 1).await;
    let resetting = Write::Password(target).spawn(&ctx, &admin);
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();
    assert!(deleting.await.unwrap().unwrap());
    assert!(
        !resetting.await.unwrap().unwrap(),
        "the target no longer exists"
    );

    // A reset holds the target and waits for the Admin's row. The deletion
    // asks for the same rows in the same order.
    let ctx = TestContext::new().await;
    let (target, _) = local(&ctx, 1, "viewer").await;
    let (actor, admin) = local(&ctx, 2, "admin").await;
    let mut gate = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM operators WHERE operator_id = $1 FOR UPDATE")
        .bind(actor)
        .execute(&mut *gate)
        .await
        .unwrap();
    let resetting = Write::Password(target).spawn(&ctx, &admin);
    blocked(&ctx.pool, 1).await;
    let repo = ctx.repo.clone();
    let deleting = tokio::spawn(async move { repo.delete_operator(target, "admin").await });
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();
    assert!(resetting.await.unwrap().unwrap());
    assert!(deleting.await.unwrap().unwrap());
    assert_eq!(hash(&ctx, target).await, None);
}

#[tokio::test]
async fn a_local_session_and_its_end_commit_in_either_order() {
    for delete in [false, true] {
        for write_first in [false, true] {
            let case = format!("delete={delete} write_first={write_first}");
            let ctx = TestContext::new().await;
            let (_, root) = local(&ctx, 1, "admin").await;
            let (actor, acting) = local(&ctx, 2, "admin").await;
            let end = |ctx: &TestContext| {
                let (repo, root) = (ctx.repo.clone(), root.clone());
                tokio::spawn(async move {
                    let ended = if delete {
                        repo.delete_operator(actor, "admin").await
                    } else {
                        let username = repo.update_operator_password(actor, "ended", &root);
                        username.await.map(|username| username.is_some())
                    };
                    assert!(ended.unwrap());
                })
            };
            // Queue both on the actor's row, in the order under test.
            let mut gate = ctx.pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM operators WHERE operator_id = $1 FOR UPDATE")
                .bind(actor)
                .execute(&mut *gate)
                .await
                .unwrap();
            let (writing, ending);
            if write_first {
                writing = Write::Operator.spawn(&ctx, &acting);
                blocked(&ctx.pool, 1).await;
                ending = end(&ctx);
            } else {
                ending = end(&ctx);
                blocked(&ctx.pool, 1).await;
                writing = Write::Operator.spawn(&ctx, &acting);
            }
            blocked(&ctx.pool, 2).await;
            gate.rollback().await.unwrap();
            ending.await.unwrap();
            let outcome = writing.await.unwrap();
            if write_first {
                assert!(outcome.unwrap(), "{case}");
            } else {
                ended(outcome, &case);
            }
            let expected = i64::from(write_first);
            assert_eq!(created(&ctx).await, (expected, 0, 0), "{case}");
        }
    }
}

/// Another transaction holds only the account's row, so the grant cannot be
/// what makes a write wait. The write must then check the account as it now
/// is, even though its grant still exists.
#[tokio::test]
async fn a_write_waits_for_its_account_and_then_checks_it() {
    for deleted in [false, true] {
        let ctx = TestContext::new().await;
        let (target, _) = local(&ctx, 1, "viewer").await;
        let grant = sign_in(ctx.repo.as_ref()).await;
        for write in [Write::Operator, Write::Password(target), Write::Token] {
            // The write starts with a live account. A deleted one is refused
            // without waiting.
            sqlx::query("UPDATE oidc_identities SET deleted_at = NULL")
                .execute(&ctx.pool)
                .await
                .unwrap();
            let mut gate = ctx.pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_identities FOR UPDATE")
                .execute(&mut *gate)
                .await
                .unwrap();
            let writing = write.spawn(&ctx, &directory(&grant));
            blocked(&ctx.pool, 1).await;
            if deleted {
                sqlx::query("UPDATE oidc_identities SET deleted_at = NOW()")
                    .execute(&mut *gate)
                    .await
                    .unwrap();
            }
            gate.commit().await.unwrap();
            let outcome = writing.await.unwrap();
            if deleted {
                ended(outcome, &format!("{write:?}"));
            } else {
                assert!(outcome.unwrap(), "{write:?}");
            }
        }
        let expected = if deleted { (0, 0, 0) } else { (1, 1, 1) };
        assert_eq!(created(&ctx).await, expected, "deleted={deleted}");
        let reset = hash(&ctx, target).await.unwrap() == "reset-hash";
        assert_eq!(reset, !deleted, "deleted={deleted}");
    }
}

/// Both wait for the target's row, the reset first. If the deletion locked the
/// Admins before the target, it would already hold the row the reset needs next.
#[tokio::test]
async fn a_deletion_that_waits_for_its_target_holds_no_other_row() {
    let ctx = TestContext::new().await;
    let (target, _) = local(&ctx, 1, "viewer").await;
    let (_, admin) = local(&ctx, 2, "admin").await;
    let mut gate = ctx.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM operators WHERE operator_id = $1 FOR UPDATE")
        .bind(target)
        .execute(&mut *gate)
        .await
        .unwrap();
    let resetting = Write::Password(target).spawn(&ctx, &admin);
    blocked(&ctx.pool, 1).await;
    let repo = ctx.repo.clone();
    let deleting = tokio::spawn(async move { repo.delete_operator(target, "admin").await });
    blocked(&ctx.pool, 2).await;
    gate.rollback().await.unwrap();
    let (reset, deleted) = (resetting.await.unwrap(), deleting.await.unwrap());
    assert!(
        matches!((&reset, &deleted), (Ok(true), Ok(true))),
        "reset: {reset:?}, deleted: {deleted:?}"
    );
    assert_eq!(hash(&ctx, target).await, None);
}
