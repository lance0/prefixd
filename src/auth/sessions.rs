use std::{cell::Cell, fmt, sync::Arc};

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use tokio::time::Instant;
use tower_sessions::{
    ExpiredDeletion, SessionStore,
    session::{Id, Record},
    session_store,
};

use crate::{
    db::{Repository, RepositoryTrait},
    error::PrefixdError,
};

// axum-login and tower-sessions erase errors into empty 500s. Only a
// password sign-in is waiting for the session write to complete its work, and
// only a failed store write makes its 500 a storage outage. Never turn an
// unrelated post-handler 500 into a pre-handler refusal.
enum SessionStatus {
    Unchanged,
    LookupFailed,
    SigningIn(String),
    SignInWriteFailed,
}

tokio::task_local! {
    static STATUS: Cell<SessionStatus>;
}

pub(crate) fn signing_in(username: String) {
    let _ = STATUS.try_with(|status| status.set(SessionStatus::SigningIn(username)));
}

// axum-login flushes a stale auth hash while loading it. A diagnostic
// request must reject that session without deleting it from shared storage.
tokio::task_local! {
    static INVALIDATED: Cell<Option<Id>>;
}

pub(crate) async fn inspection<T>(request: impl Future<Output = T>) -> T {
    INVALIDATED.scope(Cell::new(None), request).await
}

pub(crate) fn inspecting() -> bool {
    INVALIDATED.try_with(|_| ()).is_ok()
}

#[derive(Clone, Debug)]
pub(crate) struct InspectionStore<S>(pub(super) S);

#[async_trait::async_trait]
impl<S: SessionStore> SessionStore for InspectionStore<S> {
    async fn load(&self, id: &Id) -> session_store::Result<Option<Record>> {
        if INVALIDATED.with(Cell::get) == Some(*id) {
            return Ok(None);
        }
        self.0.load(id).await
    }

    async fn delete(&self, id: &Id) -> session_store::Result<()> {
        INVALIDATED.with(|current| current.set(Some(*id)));
        Ok(())
    }

    async fn save(&self, _: &Record) -> session_store::Result<()> {
        Err(session_store::Error::Backend("read-only session".into()))
    }
}

/// Whether a credential read failed because storage could not answer, as
/// opposed to returning a row that will not decode.
pub(super) fn is_outage(error: &PrefixdError) -> bool {
    match error {
        PrefixdError::CredentialStoreUnavailable | PrefixdError::DatabaseBudgetExceeded => true,
        PrefixdError::Database(error) => !matches!(
            error,
            sqlx::Error::ColumnDecode { .. }
                | sqlx::Error::Decode(_)
                | sqlx::Error::ColumnNotFound(_)
                | sqlx::Error::TypeNotFound { .. }
        ),
        _ => false,
    }
}

pub(super) fn lookup_failed() -> PrefixdError {
    let _ = STATUS.try_with(|status| status.set(SessionStatus::LookupFailed));
    PrefixdError::CredentialStoreUnavailable
}

pub(crate) async fn with_session_status(request: impl Future<Output = Response>) -> Response {
    STATUS
        .scope(Cell::new(SessionStatus::Unchanged), async {
            let response = request.await;
            match STATUS.with(|status| status.replace(SessionStatus::Unchanged)) {
                SessionStatus::LookupFailed
                    if response.status() == StatusCode::INTERNAL_SERVER_ERROR =>
                {
                    return crate::api::handlers::AppError(
                        PrefixdError::CredentialStoreUnavailable,
                    )
                    .into_response();
                }
                // The handler maps its own store errors, so an empty 500 here
                // is the session layer's final save.
                SessionStatus::SignInWriteFailed
                    if response.status() == StatusCode::INTERNAL_SERVER_ERROR =>
                {
                    return crate::api::handlers::AppError(PrefixdError::StorageUnavailable)
                        .into_response();
                }
                SessionStatus::SigningIn(username) if response.status().is_success() => {
                    tracing::info!(%username, "login successful");
                }
                _ => {}
            }
            response
        })
        .await
}

/// PostgresStore cannot take a caller-supplied transaction. Keep its schema
/// and MessagePack format, but apply the repository limits before each write.
#[derive(Clone)]
pub struct BoundedSessionStore {
    pool: PgPool,
    repo: Arc<dyn RepositoryTrait>,
}

impl BoundedSessionStore {
    pub fn new(pool: PgPool, repo: Arc<dyn RepositoryTrait>) -> Self {
        Self { pool, repo }
    }

    async fn put(
        &self,
        record: &Record,
        statement: &'static str,
        deadline: Instant,
    ) -> session_store::Result<bool> {
        let data = rmp_serde::to_vec(record)
            .map_err(|_| session_store::Error::Encode("invalid session record".into()))?;
        Repository::credential_write(&self.pool, deadline, async |conn| {
            let result = sqlx::query(statement)
                .bind(record.id.to_string())
                .bind(data)
                .bind(record.expiry_date)
                .execute(conn)
                .await?;
            Ok(result.rows_affected() == 1)
        })
        .await
        .map_err(write_failed)
    }
}

fn write_failed(error: PrefixdError) -> session_store::Error {
    tracing::warn!(
        error = %error,
        sqlstate = error.sqlstate().as_deref(),
        "session write failed"
    );
    store_failed()
}

fn store_failed() -> session_store::Error {
    let _ = STATUS.try_with(|status| {
        let current = status.replace(SessionStatus::Unchanged);
        status.set(match current {
            SessionStatus::SigningIn(_) => SessionStatus::SignInWriteFailed,
            other => other,
        });
    });
    session_store::Error::Backend("session write failed".into())
}

impl fmt::Debug for BoundedSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedSessionStore")
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl ExpiredDeletion for BoundedSessionStore {
    async fn delete_expired(&self) -> session_store::Result<()> {
        let deadline = Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
        Repository::credential_write(&self.pool, deadline, async |conn| {
            sqlx::query(
                "DELETE FROM tower_sessions.session WHERE expiry_date < (now() at time zone 'utc')",
            )
            .execute(conn)
            .await?;
            Ok(())
        })
        .await
        .map_err(|error| session_store::Error::Backend(error.to_string()))
    }
}

#[async_trait::async_trait]
impl SessionStore for BoundedSessionStore {
    async fn create(&self, record: &mut Record) -> session_store::Result<()> {
        let deadline = Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
        // Test and reserve the ID atomically. Never overwrite another
        // session or reuse the encoded bytes after changing the ID.
        while !self
            .put(
                record,
                "INSERT INTO tower_sessions.session (id, data, expiry_date)
             VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING",
                deadline,
            )
            .await?
        {
            record.id = Id::default();
        }
        Ok(())
    }

    async fn save(&self, record: &Record) -> session_store::Result<()> {
        let deadline = Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
        let saved = self
            .put(
                record,
                "INSERT INTO tower_sessions.session (id, data, expiry_date)
             VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE
             SET data = EXCLUDED.data, expiry_date = EXCLUDED.expiry_date",
                deadline,
            )
            .await?;
        if !saved {
            return Err(store_failed());
        }
        Ok(())
    }

    async fn load(&self, id: &Id) -> session_store::Result<Option<Record>> {
        self.repo
            .session_data(&id.to_string())
            .await
            .map_err(|error| {
                if is_outage(&error) {
                    session_store::Error::Backend(lookup_failed().to_string())
                } else {
                    session_store::Error::Decode("invalid session record".into())
                }
            })?
            .map(|bytes| {
                rmp_serde::from_slice(&bytes)
                    .map_err(|_| session_store::Error::Decode("invalid session record".into()))
            })
            .transpose()
    }

    async fn delete(&self, id: &Id) -> session_store::Result<()> {
        let deadline = Instant::now() + crate::bgp::GUARDED_RPC_DEADLINE;
        Repository::credential_write(&self.pool, deadline, async |conn| {
            sqlx::query("DELETE FROM tower_sessions.session WHERE id = $1")
                .bind(id.to_string())
                .execute(conn)
                .await?;
            Ok(())
        })
        .await
        .map_err(write_failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn sign_in_500(store_write_failed: bool) -> Response {
        with_session_status(async move {
            signing_in("operator".into());
            if store_write_failed {
                let _ = store_failed();
            }
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })
        .await
    }

    /// An encode or serde failure during sign-in stays a 500; only a failed
    /// store write is a storage outage.
    #[tokio::test]
    async fn sign_in_500_is_unavailable_only_after_a_failed_store_write() {
        assert_eq!(
            sign_in_500(false).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let failed = sign_in_500(true).await;
        assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(failed.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "storage_unavailable");
    }
}
