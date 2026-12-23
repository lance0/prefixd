mod backend;
mod failures;
#[cfg(all(test, feature = "test-utils"))]
mod lookup_tests;
pub mod oidc;
mod sessions;
pub use sessions::BoundedSessionStore;
pub(crate) use sessions::{inspecting, inspection, signing_in, with_session_status};
pub mod token;

pub use backend::{AuthBackend, Credentials, SessionId, SessionUser};
pub(crate) use failures::Repeatable;
pub use failures::SignInFailures;

use axum::extract::{Request, State};
use axum::http::{HeaderValue, header::SET_COOKIE};
use axum::middleware::Next;
use axum::response::Response;
use axum_login::{AuthManagerLayer, AuthManagerLayerBuilder};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tower_sessions::cookie::{Cookie, SameSite, time::Duration as CookieDuration};
use tower_sessions::{
    ExpiredDeletion, Expiry, Session, SessionManagerLayer, SessionStore,
    cookie::time::OffsetDateTime,
};
use tower_sessions_sqlx_store::PostgresStore;

use crate::AppState;
use crate::config::AuthMode;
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
    //
    // Only a sign-in and a logout may change a session. Any later change makes
    // the session layer save it with a fresh 7-day expiry, which would lift
    // the 30-day limit that [`refresh_session`] keeps.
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

/// The session cookie's attributes. The session layer sets the cookie when a
/// session changes, such as at sign-in, and [`refresh_session`] re-sends it on
/// later requests. Both build it from one value, so they cannot differ.
#[derive(Clone, Copy, Debug)]
pub struct SessionCookie {
    secure: bool,
}

impl SessionCookie {
    /// `secure` is whether browsers see HTTPS, natively or at a proxy; see
    /// `http.secure_cookies`.
    pub fn new(secure: bool) -> Self {
        Self { secure }
    }

    /// The session layer, which saves a changed session with a fresh
    /// [`SESSION_IDLE`] expiry and sets its cookie.
    pub fn layer<S: SessionStore>(self, store: S) -> SessionManagerLayer<S> {
        SessionManagerLayer::new(store)
            .with_name(SESSION_COOKIE)
            .with_path("/")
            .with_secure(self.secure)
            .with_same_site(SameSite::Lax)
            .with_http_only(true)
            .with_expiry(Expiry::OnInactivity(CookieDuration::seconds(
                SESSION_IDLE.as_secs() as i64,
            )))
    }

    /// The cookie the layer would set for `id`, with `max_age` seconds left.
    fn build(self, id: String, max_age: i64) -> Cookie<'static> {
        Cookie::build((SESSION_COOKIE, id))
            .path("/")
            .secure(self.secure)
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(CookieDuration::seconds(max_age))
            .build()
    }
}

/// The auth layer and the session cookie it sets. [`crate::api::with_sessions`]
/// applies both.
#[derive(Clone)]
pub struct AuthLayer<S: SessionStore + Clone> {
    store: S,
    backend: AuthBackend,
    pub(crate) cookie: SessionCookie,
}

impl<S: SessionStore + Clone> AuthLayer<S> {
    pub fn new(store: S, backend: AuthBackend, cookie: SessionCookie) -> Self {
        Self {
            store,
            backend,
            cookie,
        }
    }

    pub(crate) fn manager(self) -> AuthManagerLayer<AuthBackend, S> {
        AuthManagerLayerBuilder::new(self.backend, self.cookie.layer(self.store)).build()
    }

    pub(crate) fn read_only(self) -> AuthManagerLayer<AuthBackend, sessions::InspectionStore<S>> {
        AuthManagerLayerBuilder::new(
            self.backend,
            self.cookie.layer(sessions::InspectionStore(self.store)),
        )
        .build()
    }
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
/// Only a sign-in and a logout may change a session: the layer would save any
/// other change with a fresh 7-day expiry, lifting the 30-day limit.
///
/// It skips every auth mode but `credentials`, where no session authenticates
/// a request; a session the request changed, which the session layer saves; a
/// request without a signed-in user, including a logout and a token request,
/// whose cookie is removed first; a directory session, which ends with its
/// grant, at most 24 hours after sign-in; and a session stored before the
/// sign-in time was.
pub async fn refresh_session(
    State((state, cookie)): State<(Arc<AppState>, SessionCookie)>,
    auth: AuthSession,
    session: Session,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    if state.settings.http.auth.mode != AuthMode::Credentials || session.is_modified() {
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
    let Ok(cap) = jiff::Timestamp::from_second(max) else {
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
            // A driver message can include the session ID, which is a credential.
            tracing::warn!(
                error = %error,
                sqlstate = error.sqlstate().as_deref(),
                "session refresh failed"
            );
            return response;
        }
    };
    let cookie = cookie.build(id.to_string(), left);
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
) -> AuthLayer<BoundedSessionStore> {
    tokio::spawn(delete_expired_forever(
        PostgresStore::new(pool.clone()),
        repo.clone(),
        Duration::from_secs(60),
    ));
    AuthLayer::new(
        BoundedSessionStore::new(pool, repo.clone()),
        AuthBackend::new(repo, config),
        SessionCookie::new(secure_cookies),
    )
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
