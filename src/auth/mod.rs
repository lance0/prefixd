mod backend;
pub mod oidc;
pub mod token;

pub use backend::{AuthBackend, Credentials, SessionId, SessionUser};

use axum_login::AuthManagerLayerBuilder;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tower_sessions::{ExpiredDeletion, Expiry, cookie::time::OffsetDateTime};
use tower_sessions_sqlx_store::PostgresStore;

use crate::db::RepositoryTrait;

pub type AuthSession = axum_login::AuthSession<AuthBackend>;

/// Sign the browser in as `user`, replacing whatever it was signed in as. Every
/// sign-in, password or directory, goes through here after it has succeeded.
///
/// `login` alone rotates the session ID only when the session holds no auth
/// hash, and an earlier sign-in leaves one behind even after its account or
/// grant is gone. `flush` first is not enough: the session can then be saved
/// under its old ID. So rotate explicitly, every time.
pub async fn establish_session(
    auth: &mut AuthSession,
    user: &SessionUser,
) -> Result<(), axum_login::Error<AuthBackend>> {
    // Unknown when no user was loaded. That grant loses its only session here
    // and ends at its deadline.
    let replaced = auth.user.as_ref().and_then(SessionUser::grant);
    auth.session.cycle_id().await?;
    auth.login(user).await?;
    if let Some(deadline) = user.deadline {
        // Only cleanup: a later save recalculates it. The grant is what ends
        // the session.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        auth.session.set_expiry(Some(Expiry::AtDateTime(
            OffsetDateTime::now_utc() + remaining,
        )));
    }
    if let Some(grant) = replaced {
        auth.backend.revoke_grant(grant).await;
    }
    Ok(())
}

/// Remove expired sessions, pending sign-ins and grants every `period`, for as
/// long as the controller runs. A failed pass is logged and the next one
/// retries; the library's own loop stops at its first error.
async fn delete_expired_forever(
    sessions: impl ExpiredDeletion,
    repo: Arc<dyn RepositoryTrait>,
    period: Duration,
) {
    let mut interval = tokio::time::interval(period);
    loop {
        interval.tick().await;
        if let Err(error) = sessions.delete_expired().await {
            tracing::warn!(error = %error, "session cleanup failed; retrying");
        }
        if let Err(error) = repo.delete_expired_oidc().await {
            tracing::warn!(error = %error, "SSO cleanup failed; retrying");
        }
    }
}

/// Session cookie attributes shared by production and test routers.
pub fn session_layer<S: tower_sessions::SessionStore>(
    store: S,
    secure: bool,
) -> tower_sessions::SessionManagerLayer<S> {
    tower_sessions::SessionManagerLayer::new(store)
        .with_secure(secure)
        .with_same_site(tower_sessions::cookie::SameSite::Lax)
        .with_http_only(true)
        .with_expiry(tower_sessions::Expiry::OnInactivity(
            tower_sessions::cookie::time::Duration::days(7),
        ))
}

/// Create the auth manager layer for the router
///
/// # Arguments
/// * `pool` - PostgreSQL connection pool for session storage
/// * `repo` - Repository for operator lookups
/// * `config` - Authentication settings used for login and session restoration
/// * `secure_cookies` - Whether browsers see HTTPS, natively or at a proxy; see `http.secure_cookies`
pub async fn create_auth_layer(
    pool: PgPool,
    repo: Arc<dyn RepositoryTrait>,
    config: impl Into<crate::config::AuthConfig>,
    secure_cookies: bool,
) -> axum_login::AuthManagerLayer<AuthBackend, PostgresStore> {
    tokio::spawn(delete_expired_forever(
        PostgresStore::new(pool.clone()),
        repo.clone(),
        Duration::from_secs(60),
    ));

    let session_layer = session_layer(PostgresStore::new(pool), secure_cookies);

    // Auth backend
    let backend = AuthBackend::new(repo, config);

    // Build the auth manager layer
    AuthManagerLayerBuilder::new(backend, session_layer).build()
}
