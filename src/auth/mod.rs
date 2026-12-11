mod backend;
pub mod oidc;
pub mod token;

pub use backend::{AuthBackend, Credentials, SessionId, SessionUser};

use axum::extract::{Request, State};
use axum::http::{HeaderValue, header::SET_COOKIE};
use axum::middleware::Next;
use axum::response::Response;
use axum_login::AuthManagerLayerBuilder;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tower_sessions::cookie::{Cookie, SameSite, time::Duration as CookieDuration};
use tower_sessions::{ExpiredDeletion, Expiry, Session, cookie::time::OffsetDateTime};
use tower_sessions_sqlx_store::PostgresStore;

use crate::AppState;
use crate::db::RepositoryTrait;

pub type AuthSession = axum_login::AuthSession<AuthBackend>;

/// A dashboard session ends after this long without a request.
pub const SESSION_IDLE: Duration = Duration::from_secs(7 * 86_400);
/// A password session ends this long after its sign-in, however active.
pub const SESSION_MAX: Duration = Duration::from_secs(30 * 86_400);
/// A request extends a session only when that moves its expiry later by more
/// than this, so a busy dashboard writes at most once per step.
const REFRESH_STEP: Duration = Duration::from_secs(60 * 60);
/// The session data key that holds the sign-in time, in Unix seconds. A session
/// stored before it existed has none and is never extended.
pub const SIGNED_IN_AT: &str = "prefixd.signed_in_at";
const SESSION_COOKIE: &str = "id";

/// Sign the browser in as `user`, replacing whatever it was signed in as. Every
/// sign-in, password or directory, goes through here after it has succeeded.
///
/// `login` alone rotates the session ID only when the session holds no auth
/// hash, and an earlier sign-in leaves one behind even after its account or
/// grant is gone. `flush` first is not enough: the session can then be saved
/// under its old ID. So rotate explicitly, every time.
///
/// `session` is the request's `Session` extractor. It shares its state with the
/// session inside `auth`, which axum-login no longer exposes.
pub async fn establish_session(
    auth: &AuthSession,
    session: &Session,
    user: &SessionUser,
) -> Result<(), axum_login::Error<AuthBackend>> {
    // Unknown when no user was loaded. That grant loses its only session here
    // and ends at its deadline.
    let replaced = auth.user().await.as_ref().and_then(SessionUser::grant);
    session.cycle_id().await?;
    auth.login(user).await?;
    // The rotated session is saved anyway, so this adds no write. It replaces
    // the time of any sign-in this one replaces.
    session
        .insert(SIGNED_IN_AT, OffsetDateTime::now_utc().unix_timestamp())
        .await?;
    if let Some(deadline) = user.deadline {
        // Only cleanup: a later save recalculates it. The grant is what ends
        // the session.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        session.set_expiry(Some(Expiry::AtDateTime(
            OffsetDateTime::now_utc() + remaining,
        )));
    }
    if let Some(grant) = replaced {
        auth.backend().revoke_grant(grant).await;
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
            tracing::warn!(error = %error, "expired sign-in cleanup failed; retrying");
        }
    }
}

/// Session cookie attributes shared by production and test routers. The layer
/// sets the cookie and the stored expiry only when a session changes, such as
/// at sign-in; [`refresh_session`] extends them on later requests.
pub fn session_layer<S: tower_sessions::SessionStore>(
    store: S,
    secure: bool,
) -> tower_sessions::SessionManagerLayer<S> {
    tower_sessions::SessionManagerLayer::new(store)
        .with_name(SESSION_COOKIE)
        .with_path("/")
        .with_secure(secure)
        .with_same_site(SameSite::Lax)
        .with_http_only(true)
        .with_expiry(Expiry::OnInactivity(CookieDuration::seconds(
            SESSION_IDLE.as_secs() as i64,
        )))
}

/// Extend an active password session after its request, so it ends after
/// [`SESSION_IDLE`] without a request, and never later than [`SESSION_MAX`]
/// after its sign-in. Sits directly inside the auth layer.
///
/// The session layer saves a session, and re-sends its cookie, only when the
/// session changed. Saving on every request instead would write a session back
/// after a concurrent logout or sign-in had deleted it. So this never saves or
/// changes the session. It moves only the stored expiry of a row that still
/// exists, and re-sends the cookie only when that row changed.
///
/// It skips a session the request changed, which the session layer saves; a
/// request without a signed-in user, including a logout and a token request,
/// whose cookie is removed first; a directory session, which ends with its
/// grant, at most 24 hours after sign-in; and a session stored before the
/// sign-in time was.
pub async fn refresh_session(
    State(state): State<Arc<AppState>>,
    auth: AuthSession,
    session: Session,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    if session.is_modified() {
        return response;
    }
    let local = matches!(
        auth.user().await.map(|user| user.id),
        Some(SessionId::Local(_))
    );
    let Some(id) = session.id().filter(|_| local) else {
        return response;
    };
    let Ok(Some(signed_in)) = session.get::<i64>(SIGNED_IN_AT).await else {
        return response;
    };
    let max = signed_in.saturating_add(SESSION_MAX.as_secs() as i64);
    let Some(cap) = chrono::DateTime::from_timestamp(max, 0) else {
        return response;
    };
    let left = match state
        .repo
        .extend_session(&id.to_string(), SESSION_IDLE, REFRESH_STEP, cap)
        .await
    {
        Ok(Some(left)) => left,
        Ok(None) => return response,
        Err(error) => {
            // Never the session ID: it is the credential.
            tracing::warn!(error = %error, "session refresh failed");
            return response;
        }
    };
    let cookie = Cookie::build((SESSION_COOKIE, id.to_string()))
        .path("/")
        .secure(state.settings.http.secure_cookies())
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(CookieDuration::seconds(left))
        .build();
    if let Ok(value) = HeaderValue::try_from(cookie.to_string()) {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use tower_sessions::{
        SessionStore,
        session::{Id, Record},
        session_store,
    };

    /// A store whose first `failing` cleanups fail.
    #[derive(Debug, Clone)]
    struct Store {
        cleanups: Arc<AtomicUsize>,
        failing: usize,
    }

    #[async_trait::async_trait]
    impl SessionStore for Store {
        async fn save(&self, _: &Record) -> session_store::Result<()> {
            Ok(())
        }
        async fn load(&self, _: &Id) -> session_store::Result<Option<Record>> {
            Ok(None)
        }
        async fn delete(&self, _: &Id) -> session_store::Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl ExpiredDeletion for Store {
        async fn delete_expired(&self) -> session_store::Result<()> {
            if self.cleanups.fetch_add(1, SeqCst) < self.failing {
                return Err(session_store::Error::Backend("unavailable".into()));
            }
            Ok(())
        }
    }

    /// Both kinds of cleanup keep running after either fails, and one failing
    /// does not skip the other in the same pass. Time is paused, so the passes
    /// are exact: one at once, then one per period.
    #[tokio::test(start_paused = true)]
    async fn cleanup_continues_after_errors() {
        for (failing_sessions, failing_oidc) in [(2, 0), (0, 2), (2, 2)] {
            let cleanups = Arc::new(AtomicUsize::new(0));
            let store = Store {
                cleanups: cleanups.clone(),
                failing: failing_sessions,
            };
            let repo = Arc::new(crate::db::MockRepository::new());
            repo.failing_oidc_cleanups.store(failing_oidc, SeqCst);
            let period = Duration::from_secs(60);
            let task = tokio::spawn(delete_expired_forever(store, repo.clone(), period));
            for pass in 1..=4 {
                tokio::time::sleep(Duration::from_secs(if pass == 1 { 1 } else { 60 })).await;
                assert!(!task.is_finished(), "cleanup stopped");
                assert_eq!(cleanups.load(SeqCst), pass);
                assert_eq!(repo.oidc_cleanups.load(SeqCst), pass);
            }
            task.abort();
        }
    }
}
