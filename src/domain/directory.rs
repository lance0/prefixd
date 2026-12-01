//! Directory sign-in records (ADR 035).

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{OperatorRole, SecretString};

/// The audit actor prefix of a directory account, `oidc:<identity_id>`. A local
/// username cannot contain `:`, so the two kinds of actor never collide.
pub const DIRECTORY_ACTOR_PREFIX: &str = "oidc:";

/// The SHA-256 hashes the sign-in tables store.
pub type Sha256Hash = [u8; 32];

/// The audit actor and username of a directory account.
pub fn directory_actor(identity_id: Uuid) -> String {
    format!("{DIRECTORY_ACTOR_PREFIX}{identity_id}")
}

/// A sign-in waiting for its callback. The stored row holds only these hashes
/// of the state and of the browser's cookie.
#[derive(Clone, Debug)]
pub struct NewOidcLogin {
    pub state_hash: Sha256Hash,
    pub browser_hash: Sha256Hash,
    pub config_hash: Sha256Hash,
    pub secrets: OidcLoginSecrets,
    pub lifetime: Duration,
}

/// The values a claimed sign-in needs to finish.
#[derive(Clone, Debug)]
pub struct OidcLoginSecrets {
    pub nonce: SecretString,
    pub pkce_verifier: SecretString,
}

/// A sign-in its callback has consumed.
#[derive(Clone, Debug)]
pub struct ClaimedOidcLogin {
    pub secrets: OidcLoginSecrets,
    pub start_order: i64,
}

/// A verified directory user and the role its sign-in maps to.
#[derive(Clone, Debug)]
pub struct NewOidcGrant<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub display_name: Option<&'a str>,
    pub role: OperatorRole,
    pub config_hash: Sha256Hash,
    pub lifetime: Duration,
    /// When this sign-in started, in the order it shares with deletions
    pub start_order: i64,
}

/// One unexpired sign-in and the account it belongs to.
#[derive(Clone, Debug)]
pub struct OidcGrant {
    pub grant_id: Uuid,
    pub identity_id: Uuid,
    pub role: OperatorRole,
    pub display_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
    /// Time left by the database clock when the row was read.
    pub remaining: Duration,
}

/// A directory account, deleted ones included, so an audit actor can always be
/// matched to its issuer and subject.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct SsoAccount {
    pub account_id: Uuid,
    /// The audit actor and username: `oidc:<account_id>`
    pub actor: String,
    pub issuer: String,
    pub subject: String,
    /// The name from the latest sign-in. Users may be able to choose it.
    pub display_name: Option<String>,
    pub first_login_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
    /// Set while the account is deleted; a sign-in that starts later clears it
    pub deleted_at: Option<DateTime<Utc>>,
}
