use std::{cell::Cell, fmt, sync::Arc};

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use tower_sessions::{
    SessionStore,
    session::{Id, Record},
    session_store,
};
use tower_sessions_sqlx_store::PostgresStore;

use crate::{db::RepositoryTrait, error::PrefixdError};

// axum-login converts both session and get_user errors into empty 500s.
// Only a failed credential read is a known pre-handler refusal. In particular
// a session save can fail after a withdrawal has already been recorded.
tokio::task_local! {
    static LOOKUP_FAILED: Cell<bool>;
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
        PrefixdError::CredentialStoreUnavailable => true,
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
    let _ = LOOKUP_FAILED.try_with(|failed| failed.set(true));
    PrefixdError::CredentialStoreUnavailable
}

pub(crate) async fn with_lookup_status(request: impl Future<Output = Response>) -> Response {
    LOOKUP_FAILED
        .scope(Cell::new(false), async {
            let response = request.await;
            if response.status() == StatusCode::INTERNAL_SERVER_ERROR
                && LOOKUP_FAILED.with(Cell::get)
            {
                // axum-login's empty 500 carries nothing worth keeping.
                return crate::api::handlers::AppError(PrefixdError::CredentialStoreUnavailable)
                    .into_response();
            }
            response
        })
        .await
}

/// PostgresStore loads through a pool, not a caller-supplied transaction.
/// Keep its record format and all its writes, including collision handling.
/// Loads go through the controller's repository so they share its limit on
/// concurrent credential reads.
#[derive(Clone)]
pub struct BoundedSessionStore {
    store: PostgresStore,
    repo: Arc<dyn RepositoryTrait>,
}

impl BoundedSessionStore {
    pub fn new(pool: PgPool, repo: Arc<dyn RepositoryTrait>) -> Self {
        Self {
            store: PostgresStore::new(pool),
            repo,
        }
    }
}

impl fmt::Debug for BoundedSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedSessionStore")
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl SessionStore for BoundedSessionStore {
    async fn create(&self, record: &mut Record) -> session_store::Result<()> {
        self.store.create(record).await
    }

    async fn save(&self, record: &Record) -> session_store::Result<()> {
        self.store.save(record).await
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
        self.store.delete(id).await
    }
}
