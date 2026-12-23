use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum_login::{AuthUser, AuthnBackend, UserId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::LazyLock;
use tokio::time::Instant;
use uuid::Uuid;

use crate::config::AuthMode;
use crate::db::RepositoryTrait;
use crate::domain::{
    ActingSession, OidcGrant, Operator, SecretString, Sha256Hash, directory_actor,
};

static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    Argon2::default()
        .hash_password(b"dummy-password-not-a-real-password")
        .map(|h| h.to_string())
        .unwrap_or_default()
});

#[derive(Clone, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: SecretString,
}

/// Auth backend for axum-login
#[derive(Clone)]
pub struct AuthBackend {
    repo: Arc<dyn RepositoryTrait>,
    mode: AuthMode,
    /// Set only when directory sign-in is configured.
    oidc_config: Option<Sha256Hash>,
}

impl AuthBackend {
    pub fn new(
        repo: Arc<dyn RepositoryTrait>,
        config: impl Into<crate::config::AuthConfig>,
    ) -> Self {
        let config = config.into();
        Self {
            repo,
            mode: config.mode,
            oidc_config: config.oidc.map(|oidc| oidc.config_hash()),
        }
    }

    /// Delete one directory sign-in's grant. A failure is logged only: without
    /// its session the grant is unreachable, and it still ends at its deadline.
    pub async fn revoke_grant(&self, grant: Uuid) {
        if let Err(error) = self.repo.delete_oidc_grant(grant).await {
            tracing::warn!(error = %error, "failed to delete an SSO grant");
        }
    }
}

/// What a session is signed in as. axum-login stores this and passes it, and
/// nothing else, to `get_user`, so a directory session names its own grant. A
/// local session stays the bare operator UUID that earlier releases stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SessionId {
    Local(Uuid),
    Directory { account: Uuid, grant: Uuid },
}

/// The account UUID, which is what the `user.id` log field records.
impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(account) | Self::Directory { account, .. } => account.fmt(f),
        }
    }
}

/// A signed-in user. `operator` is the effective one: its role comes from the
/// `operators` row or from this session's own grant.
#[derive(Clone)]
pub struct SessionUser {
    pub id: SessionId,
    pub operator: Operator,
    pub display_name: Option<String>,
    /// What a write that creates lasting access checks again.
    pub session: ActingSession,
    /// When a directory session ends. Monotonic, so clock changes cannot move it.
    pub deadline: Option<Instant>,
}

/// Only the account. axum-login logs the whole user at debug level, and a
/// display name is never logged.
impl std::fmt::Debug for SessionUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SessionUser")
            .field(&format_args!("{}", self.id))
            .finish()
    }
}

impl SessionUser {
    /// `config_hash` is the one the grant matched. `read_at` is a time before
    /// the grant was read, so a slow query can only bring the deadline forward.
    pub fn directory(grant: OidcGrant, config_hash: Sha256Hash, read_at: Instant) -> Self {
        Self {
            session: ActingSession::Directory {
                identity_id: grant.identity_id,
                grant_id: grant.grant_id,
                config_hash,
            },
            id: SessionId::Directory {
                account: grant.identity_id,
                grant: grant.grant_id,
            },
            operator: Operator {
                operator_id: grant.identity_id,
                username: directory_actor(grant.identity_id),
                password_hash: Default::default(),
                role: grant.role,
                created_at: grant.created_at,
                created_by: None,
                last_login_at: Some(grant.last_login_at),
            },
            display_name: grant.display_name,
            deadline: Some(read_at + grant.remaining),
        }
    }

    pub fn grant(&self) -> Option<Uuid> {
        match self.id {
            SessionId::Local(_) => None,
            SessionId::Directory { grant, .. } => Some(grant),
        }
    }
}

impl From<Operator> for SessionUser {
    fn from(operator: Operator) -> Self {
        Self {
            id: SessionId::Local(operator.operator_id),
            session: ActingSession::Local {
                operator_id: operator.operator_id,
                password_hash: operator.password_hash.clone(),
            },
            operator,
            display_name: None,
            deadline: None,
        }
    }
}

impl std::fmt::Debug for AuthBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthBackend").finish()
    }
}

impl AuthUser for SessionUser {
    type Id = SessionId;

    fn id(&self) -> Self::Id {
        self.id
    }

    /// A local session ends when the password changes. A directory session
    /// ends when its grant does, so its hash is only the grant ID.
    fn session_auth_hash(&self) -> &[u8] {
        match &self.id {
            SessionId::Local(_) => self.operator.password_hash.expose_secret().as_bytes(),
            SessionId::Directory { grant, .. } => grant.as_bytes(),
        }
    }
}

impl AuthnBackend for AuthBackend {
    type User = SessionUser;
    type Credentials = Credentials;
    type Error = crate::error::PrefixdError;

    async fn authenticate(
        &self,
        creds: Self::Credentials,
    ) -> Result<Option<Self::User>, Self::Error> {
        if matches!(self.mode, AuthMode::None) {
            return Ok(None);
        }

        // Look up operator by username
        let operator = match self.repo.get_operator_by_username(&creds.username).await {
            Ok(Some(op)) => op,
            Ok(None) => {
                // Run dummy Argon2 verify to prevent timing-based username enumeration
                if let Ok(dummy_hash) = PasswordHash::new(&DUMMY_HASH) {
                    let _ = Argon2::default()
                        .verify_password(creds.password.expose_secret().as_bytes(), &dummy_hash);
                }
                return Ok(None);
            }
            Err(e) => return Err(unavailable(e)),
        };

        // Verify password with argon2
        let parsed_hash = match PasswordHash::new(operator.password_hash.expose_secret()) {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(error = %e, "invalid password hash format");
                return Ok(None);
            }
        };

        if Argon2::default()
            .verify_password(creds.password.expose_secret().as_bytes(), &parsed_hash)
            .is_ok()
        {
            // Advisory only. Session persistence still has to succeed.
            if let Err(error) = self
                .repo
                .update_operator_last_login(operator.operator_id)
                .await
            {
                tracing::warn!(
                    error = %error,
                    sqlstate = error.sqlstate().as_deref(),
                    "failed to update last login time"
                );
            }
            Ok(Some(operator.into()))
        } else {
            Ok(None)
        }
    }

    async fn get_user(&self, user_id: &UserId<Self>) -> Result<Option<Self::User>, Self::Error> {
        // Ignore retained named sessions before axum-login records a user identity.
        if matches!(self.mode, AuthMode::None) {
            return Ok(None);
        }

        let user = match *user_id {
            SessionId::Local(id) => self
                .repo
                .get_operator_by_id(id)
                .await
                .map(|operator| operator.map(SessionUser::from)),
            SessionId::Directory { account, grant } => {
                let Some(config) = &self.oidc_config else {
                    return Ok(None);
                };
                let read_at = Instant::now();
                self.repo
                    .get_oidc_grant(account, grant, config)
                    .await
                    .map(|grant| grant.map(|grant| SessionUser::directory(grant, *config, read_at)))
            }
        };
        // No user refuses the session but keeps it. A different auth hash would
        // delete it, which would let one controller end a session that only
        // another controller's configuration accepts.
        // mTLS authenticates by certificate. A leftover session still names
        // its user for `/v1/auth/me`, but failing to read that user must not
        // refuse a verified client.
        if matches!(self.mode, AuthMode::Mtls) {
            return Ok(user.unwrap_or_default());
        }
        user.map_err(unavailable)
    }
}

/// A failed read is an outage. A corrupt row, such as an unknown role or a
/// column that will not decode, is not: retrying will not fix it, so it stays
/// an internal error.
fn unavailable(error: crate::error::PrefixdError) -> crate::error::PrefixdError {
    if super::sessions::is_outage(&error) {
        super::sessions::lookup_failed()
    } else {
        error
    }
}
