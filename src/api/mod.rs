pub(crate) mod auth;
mod body_deadline;
pub(crate) mod build_identity;
mod connection_close;
pub(crate) mod error;
pub mod handlers;
mod https;
mod listener;
mod metrics;
mod openapi;
pub mod ratelimit;
mod request_id;
mod routes;

/// Run a mutation to completion even if the client disconnects, so an
/// ambiguous database or speaker outcome is always recorded. Dropping the
/// caller drops the task's handle, never its work.
pub(crate) async fn detached<T, F>(
    state: &std::sync::Arc<crate::AppState>,
    work: impl FnOnce(std::sync::Arc<crate::AppState>) -> F,
) -> crate::error::Result<T>
where
    T: Send + 'static,
    F: Future<Output = crate::error::Result<T>> + Send + 'static,
{
    use tracing::Instrument;

    // Keep the mutation's log lines on the request that asked for it. The
    // span is attached to the spawned future, never entered on this thread.
    let span = tracing::Span::current();
    tokio::spawn(work(state.clone()).instrument(span))
        .await
        .unwrap_or_else(|_| {
            Err(crate::error::PrefixdError::Internal(
                "detached mutation task failed".into(),
            ))
        })
}

pub use auth::require_auth;
pub use https::HttpsAcceptor;
pub use listener::{GRACEFUL_SHUTDOWN_TIMEOUT, bounded_server, drain_and_close};
pub use openapi::ApiDoc;
pub use ratelimit::RateLimiter;
pub use routes::*;
