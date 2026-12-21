use crate::api::error::{Json, Path};
use axum::{
    extract::{ConnectInfo, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{AppError, ErrorResponse};
use crate::AppState;
use crate::api::auth::AuthPrincipal;
use crate::auth::Repeatable;
use crate::db::NotificationPreferences;
use crate::domain::{AccessWriter, SecretString, is_valid_username};
use crate::error::{ForbiddenCause, PrefixdError, UnauthorizedCause};

const LOGIN_MAX_ATTEMPTS: u32 = 5;

const LOGIN_WINDOW_SECS: u64 = 60;

const LOGIN_MAX_TRACKED_USERS: usize = 10_000;

static LOGIN_ATTEMPTS: std::sync::LazyLock<Mutex<HashMap<String, (u32, Instant)>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn prune_login_attempts_locked(attempts: &mut HashMap<String, (u32, Instant)>, now: Instant) {
    attempts.retain(|_, (_, started)| {
        now.saturating_duration_since(*started).as_secs() < LOGIN_WINDOW_SECS
    });

    if attempts.len() > LOGIN_MAX_TRACKED_USERS {
        let mut by_age: Vec<_> = attempts
            .iter()
            .map(|(key, (_, started))| (key.clone(), *started))
            .collect();
        by_age.sort_by_key(|(_, started)| *started);

        let overflow = attempts.len() - LOGIN_MAX_TRACKED_USERS;
        for (key, _) in by_age.into_iter().take(overflow) {
            attempts.remove(&key);
        }
    }
}

async fn check_and_record_login_attempt(key: &str) -> Result<(), StatusCode> {
    let mut attempts = LOGIN_ATTEMPTS.lock().await;
    record_login_attempt(&mut attempts, key, Instant::now())
}

/// Count one attempt for `key` at `now`. Tests pass their own map and clock.
fn record_login_attempt(
    attempts: &mut HashMap<String, (u32, Instant)>,
    key: &str,
    now: Instant,
) -> Result<(), StatusCode> {
    prune_login_attempts_locked(attempts, now);

    let entry = attempts.entry(key.to_string()).or_insert((0, now));

    if now.saturating_duration_since(entry.1).as_secs() >= LOGIN_WINDOW_SECS {
        *entry = (1, now);
        return Ok(());
    }

    if entry.0 >= LOGIN_MAX_ATTEMPTS {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }

    entry.0 += 1;
    Ok(())
}

async fn clear_login_attempts(key: &str) {
    let mut attempts = LOGIN_ATTEMPTS.lock().await;
    attempts.remove(key);
}

const MAX_PASSWORD_LEN: usize = 256;

/// A failed write that creates lasting access: `401` when the session ended
/// first, `409` for a username already in use, and a sanitized `500` otherwise.
fn access_write_failed(write: &'static str, error: PrefixdError) -> AppError {
    match error {
        PrefixdError::Unauthorized { .. } | PrefixdError::Conflict { .. } => {
            tracing::warn!(target: "prefixd::api::handlers", error = %error, write, "write refused");
            AppError(error)
        }
        _ => {
            tracing::error!(target: "prefixd::api::handlers", error = %error, write, "write failed");
            AppError(PrefixdError::Internal(format!("{write} failed")))
        }
    }
}

// Authentication handlers

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub username: String,
    #[schema(value_type = String)]
    pub password: SecretString,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    pub operator_id: Uuid,
    pub username: String,
    pub role: String,
    /// A directory user's own display name, when the issuer sent one
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl From<crate::auth::SessionUser> for LoginResponse {
    fn from(user: crate::auth::SessionUser) -> Self {
        Self {
            operator_id: user.operator.operator_id,
            username: user.operator.username,
            role: user.operator.role.to_string(),
            display_name: user.display_name,
        }
    }
}

/// Login with username and password
#[utoipa::path(
    post,
    path = "/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Login successful", body = LoginResponse),
        (status = 400, description = "`validation_failed`: the username is malformed or reserved, or the password is empty or longer than 256 bytes. Retrying the same input fails the same way.", body = ErrorResponse),
        (status = 401, description = "Invalid credentials"),
        (status = 403, description = "Login is disabled when authentication mode is none"),
        (status = 500, description = "The operator record is corrupt, such as an unknown role"),
        (status = 503, description = "Session or operator lookup unavailable, or session write unconfirmed. No new cookie.")
    )
)]
pub async fn login(
    State(state): State<Arc<AppState>>,
    connect_info: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    auth_session: crate::auth::AuthSession,
    session: tower_sessions::Session,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    use crate::auth::Credentials;

    if matches!(state.settings.http.auth.mode, crate::config::AuthMode::None) {
        return Err(AppError(PrefixdError::forbidden(
            ForbiddenCause::LoginDisabled,
            "login is disabled when authentication mode is none",
        )));
    }

    // Validate input lengths and username format
    if !is_valid_username(&req.username)
        || req.password.expose_secret().is_empty()
        || req.password.expose_secret().len() > MAX_PASSWORD_LEN
    {
        return Err(AppError(PrefixdError::InvalidRequest(
            "invalid username or password".into(),
        )));
    }

    // Per-username brute-force throttle
    check_and_record_login_attempt(&req.username)
        .await
        .map_err(|_| {
            AppError(PrefixdError::RateLimited {
                retry_after_seconds: LOGIN_WINDOW_SECS as u32,
            })
        })?;

    let username = req.username.clone();

    let creds = Credentials {
        username: req.username,
        password: req.password,
    };

    let user = match auth_session.authenticate(creds).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            // The transport peer, not a forwarded header. The line never names
            // the account or the password, so it cannot say whether one exists.
            if let Some(suppressed) = state.sign_in_failures.record(Repeatable::Password) {
                let client = connect_info
                    .map(|axum::Extension(ConnectInfo(addr))| tracing::field::display(addr.ip()));
                tracing::warn!(client, suppressed, "password sign-in failed");
            }
            return Err(AppError(PrefixdError::unauthorized(
                UnauthorizedCause::InvalidCredentials,
                "invalid username or password",
            )));
        }
        Err(axum_login::Error::Backend(PrefixdError::CredentialStoreUnavailable)) => {
            return Err(AppError(PrefixdError::CredentialStoreUnavailable));
        }
        // A corrupt operator record, such as an unknown role, is not an outage.
        Err(e) => {
            tracing::error!(target: "prefixd::api::handlers", error = %e, "login failed");
            return Err(AppError(PrefixdError::Internal("login failed".into())));
        }
    };

    crate::auth::signing_in(username);
    crate::auth::establish_session(&auth_session, &session, &user)
        .await
        .map_err(|e| {
            tracing::error!(target: "prefixd::api::handlers", error = %e, "login failed");
            // Rotation may have deleted the old session. An encode error is
            // not an outage.
            AppError(match e {
                axum_login::Error::Session(tower_sessions::session::Error::Store(
                    tower_sessions::session_store::Error::Backend(_),
                )) => PrefixdError::StorageUnavailable,
                _ => PrefixdError::Internal("login failed".into()),
            })
        })?;

    clear_login_attempts(&user.operator.username).await;

    Ok(Json(user.into()))
}

/// Logout current session
#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    tag = "auth",
    responses(
        (status = 200, description = "Logout successful, or there was no session to end"),
        (status = 500, description = "The session could not be deleted; it may still be valid"),
        (status = 503, description = "The session store is unavailable while loading or deleting the session; the session may still be valid")
    )
)]
pub async fn logout(auth_session: crate::auth::AuthSession) -> Result<StatusCode, AppError> {
    // For a directory session either deletion ends access. The grant goes first
    // so a session that another request saves again has nothing to use.
    let grant = auth_session
        .user()
        .await
        .as_ref()
        .and_then(crate::auth::SessionUser::grant);
    if let Some(grant) = grant {
        auth_session.backend().revoke_grant(grant).await;
    }
    // A failed delete can leave the session valid, so never report success.
    match auth_session.logout().await {
        Ok(_) => Ok(StatusCode::OK),
        Err(e) => {
            tracing::error!(target: "prefixd::api::handlers", error = %e, "logout failed");
            Err(AppError(match e {
                axum_login::Error::Session(tower_sessions::session::Error::Store(
                    tower_sessions::session_store::Error::Backend(_),
                )) => PrefixdError::StorageUnavailable,
                _ => PrefixdError::Internal("logout failed".into()),
            }))
        }
    }
}

/// Get current authenticated operator
#[utoipa::path(
    get,
    path = "/v1/auth/me",
    tag = "auth",
    responses(
        (status = 200, description = "Current operator. In mtls mode, the certificate principal without a session", body = LoginResponse),
        (status = 401, description = "Not authenticated, or authentication mode is none. In mtls mode, requests without a verified client certificate stop at TLS before reaching a handler"),
        (status = 503, description = "Session lookup unavailable")
    )
)]
pub async fn get_me(
    State(state): State<Arc<AppState>>,
    auth_session: crate::auth::AuthSession,
) -> Result<Json<LoginResponse>, AppError> {
    if matches!(state.settings.http.auth.mode, crate::config::AuthMode::Mtls) {
        // Native TLS verified the client certificate before this handler.
        // Report the same certificate principal every other API route uses,
        // not a leftover session from an earlier credentials deployment.
        let operator = crate::api::auth::mtls_operator();
        return Ok(Json(LoginResponse {
            operator_id: operator.operator_id,
            username: operator.username,
            role: operator.role.to_string(),
            display_name: None,
        }));
    }

    let user = auth_session.user().await.ok_or_else(|| {
        AppError(PrefixdError::unauthorized(
            UnauthorizedCause::AuthenticationRequired,
            "authentication required",
        ))
    })?;
    Ok(Json(user.into()))
}

// Operator management handlers (admin only)

#[derive(Debug, Serialize, ToSchema)]
pub struct OperatorListResponse {
    pub operators: Vec<OperatorInfo>,
    pub count: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OperatorInfo {
    pub operator_id: Uuid,
    pub username: String,
    pub role: String,
    pub created_at: String,
    pub created_by: Option<String>,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateOperatorRequest {
    pub username: String,
    #[schema(value_type = String)]
    pub password: SecretString,
    pub role: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ChangePasswordRequest {
    /// Current password — required for self-change, optional for admin reset
    #[serde(default)]
    #[schema(value_type = String)]
    pub current_password: SecretString,
    #[schema(value_type = String)]
    pub new_password: SecretString,
}

/// List all operators (admin only)
#[utoipa::path(
    get,
    path = "/v1/operators",
    tag = "operators",
    responses(
        (status = 200, description = "List of operators", body = OperatorListResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Insufficient permissions")
    )
)]
pub async fn list_operators(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<OperatorListResponse>, AppError> {
    use crate::api::auth::require_role;
    use crate::domain::OperatorRole;

    require_role(&principal, OperatorRole::Admin)
        .map_err(|status| AppError(super::auth_status_error(status)))?;

    let operators = state.repo.list_operators().await?;

    let infos: Vec<OperatorInfo> = operators
        .into_iter()
        .map(|op| OperatorInfo {
            operator_id: op.operator_id,
            username: op.username,
            role: op.role.to_string(),
            created_at: op.created_at.to_rfc3339(),
            created_by: op.created_by,
            last_login_at: op.last_login_at.map(|t| t.to_rfc3339()),
        })
        .collect();

    Ok(Json(OperatorListResponse {
        count: infos.len(),
        operators: infos,
    }))
}

/// Create a new operator (admin only)
#[utoipa::path(
    post,
    path = "/v1/operators",
    tag = "operators",
    request_body = CreateOperatorRequest,
    responses(
        (status = 201, description = "Operator created", body = OperatorInfo),
        (status = 400, description = "Invalid input"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires a signed-in session (Admin, or the operator itself for its own password); tokens, mTLS clients and auth mode none are refused"),
        (status = 409, description = "Username already exists")
    )
)]
pub async fn create_operator(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(req): Json<CreateOperatorRequest>,
) -> Result<(StatusCode, Json<OperatorInfo>), AppError> {
    use crate::domain::OperatorRole;
    use argon2::{Argon2, PasswordHasher};

    // Identity management: an Admin session only, never a token.
    let (admin, session) = crate::api::auth::require_admin_session(&principal)?;

    // Validate role
    let role: OperatorRole = req
        .role
        .parse()
        .map_err(|_| AppError(PrefixdError::InvalidRequest("invalid role".into())))?;

    // Validate username
    if !is_valid_username(&req.username) {
        return Err(AppError(PrefixdError::InvalidRequest(
            "invalid username".into(),
        )));
    }

    // Validate password length
    if req.password.expose_secret().len() < 8
        || req.password.expose_secret().len() > MAX_PASSWORD_LEN
    {
        return Err(AppError(PrefixdError::InvalidRequest(
            "invalid password length".into(),
        )));
    }

    // Hash the password before the transaction. The insert finds a username
    // that is already in use, after checking the session again.
    let password_hash = Argon2::default()
        .hash_password(req.password.expose_secret().as_bytes())
        .map_err(|_| AppError(PrefixdError::Internal("password hashing failed".into())))?
        .to_string();

    let operator = state
        .repo
        .create_operator(
            &req.username,
            &password_hash,
            role,
            Some(&admin.username),
            &AccessWriter::Session(session),
        )
        .await
        .map_err(|e| access_write_failed("create_operator", e))?;

    tracing::info!(target: "prefixd::api::handlers",
        username = %operator.username,
        role = %operator.role,
        created_by = %admin.username,
        "operator created"
    );

    Ok((
        StatusCode::CREATED,
        Json(OperatorInfo {
            operator_id: operator.operator_id,
            username: operator.username,
            role: operator.role.to_string(),
            created_at: operator.created_at.to_rfc3339(),
            created_by: operator.created_by,
            last_login_at: None,
        }),
    ))
}

/// Delete an operator (admin only)
#[utoipa::path(
    delete,
    path = "/v1/operators/{id}",
    tag = "operators",
    params(
        ("id" = Uuid, Path, description = "Operator ID")
    ),
    responses(
        (status = 204, description = "Operator deleted"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires a signed-in session (Admin, or the operator itself for its own password); tokens, mTLS clients and auth mode none are refused"),
        (status = 404, description = "Operator not found"),
        (status = 409, description = "The last local Admin cannot be deleted")
    )
)]
pub async fn delete_operator(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    // Identity management: an Admin session only, never a token.
    let (admin, _) = crate::api::auth::require_admin_session(&principal)?;

    // Prevent self-deletion
    if admin.operator_id == id {
        tracing::warn!(target: "prefixd::api::handlers", operator_id = %id, "cannot delete self");
        return Err(AppError(PrefixdError::InvalidRequest(
            "cannot delete self".into(),
        )));
    }

    let deleted = state
        .repo
        .delete_operator(id, &admin.username)
        .await
        .map_err(|e| {
            // AppError logs a database failure itself.
            if !matches!(e, PrefixdError::Database(_)) {
                tracing::error!(target: "prefixd::api::handlers", error = %e, "delete_operator failed");
            }
            AppError(e)
        })?;

    if deleted {
        tracing::info!(target: "prefixd::api::handlers", operator_id = %id, deleted_by = %admin.username, "operator deleted");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError(PrefixdError::NotFound(
            "operator not found".into(),
        )))
    }
}

/// Change operator password (admin or self)
#[utoipa::path(
    put,
    path = "/v1/operators/{id}/password",
    tag = "operators",
    params(
        ("id" = Uuid, Path, description = "Operator ID")
    ),
    request_body = ChangePasswordRequest,
    responses(
        (status = 204, description = "Password changed"),
        (status = 400, description = "Invalid password"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Requires a signed-in session (Admin, or the operator itself for its own password); tokens, mTLS clients and auth mode none are refused"),
        (status = 404, description = "Operator not found")
    )
)]
pub async fn change_password(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id): Path<Uuid>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<StatusCode, AppError> {
    use crate::domain::OperatorRole;
    use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};

    // Allow self or admin to change password, from a session only: no token,
    // mTLS client or `none` mode sets or resets a password.
    let (caller, session) = crate::api::auth::require_session(&principal, OperatorRole::Viewer)?;

    let is_self = caller.operator_id == id;
    let is_admin = caller.role == OperatorRole::Admin;

    if !is_self && !is_admin {
        return Err(AppError(PrefixdError::forbidden(
            ForbiddenCause::Forbidden,
            "operator may change only its own password",
        )));
    }

    // Validate password length
    if req.new_password.expose_secret().len() < 8
        || req.new_password.expose_secret().len() > MAX_PASSWORD_LEN
    {
        return Err(AppError(PrefixdError::InvalidRequest(
            "invalid password length".into(),
        )));
    }

    // Verify current password (required for self-change, skipped for admin reset of other users).
    // Use the hash this session signed in with. The write checks that it has not changed.
    if is_self {
        let crate::domain::ActingSession::Local { password_hash, .. } = &session else {
            // A directory account has no password here.
            return Err(AppError(PrefixdError::InvalidRequest(
                "directory accounts cannot change passwords here".into(),
            )));
        };
        let parsed_hash = match PasswordHash::new(password_hash.expose_secret()) {
            Ok(h) => h,
            Err(_) => {
                return Err(AppError(PrefixdError::Internal(
                    "password hash unavailable".into(),
                )));
            }
        };
        if Argon2::default()
            .verify_password(
                req.current_password.expose_secret().as_bytes(),
                &parsed_hash,
            )
            .is_err()
        {
            return Err(AppError(PrefixdError::InvalidRequest(
                "current password is incorrect".into(),
            )));
        }
    }

    // Hash new password
    let password_hash = Argon2::default()
        .hash_password(req.new_password.expose_secret().as_bytes())
        .map_err(|_| AppError(PrefixdError::Internal("password hashing failed".into())))?
        .to_string();

    let username = state
        .repo
        .update_operator_password(id, &password_hash, &session)
        .await
        .map_err(|e| access_write_failed("change_password", e))?
        .ok_or_else(|| AppError(PrefixdError::NotFound("operator not found".into())))?;

    tracing::info!(target: "prefixd::api::handlers",
        operator_id = %id,
        username = %username,
        changed_by = %caller.username,
        "password changed"
    );

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Notification preferences
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/v1/preferences",
    responses(
        (status = 200, description = "Notification preferences", body = NotificationPreferences),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Not a signed-in session: tokens, mTLS clients and auth mode none have no preferences"),
    ),
    tag = "preferences"
)]
pub async fn get_notification_preferences(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<NotificationPreferences>, AppError> {
    // Preferences belong to an operator account, so only a signed-in session
    // has them: a token, mTLS client or `none` mode gets 403.
    let (operator, _) =
        crate::api::auth::require_session(&principal, crate::domain::OperatorRole::Viewer)?;

    let mut prefs = state
        .repo
        .get_notification_preferences(operator.operator_id)
        .await?
        .unwrap_or_default();
    // The removed escalation event is ignored rather than offered or resent;
    // other mutes and quiet hours stay as stored.
    prefs
        .muted_events
        .retain(|event| event != crate::alerting::REMOVED_ESCALATED_EVENT);

    Ok(Json(prefs))
}

#[utoipa::path(
    put,
    path = "/v1/preferences",
    request_body = NotificationPreferences,
    responses(
        (status = 200, description = "Preferences updated"),
        (status = 400, description = "Invalid preferences"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Not a signed-in session: tokens, mTLS clients and auth mode none have no preferences"),
    ),
    tag = "preferences"
)]
pub async fn update_notification_preferences(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Json(prefs): Json<NotificationPreferences>,
) -> Result<Response, AppError> {
    // Preferences belong to an operator account, so only a signed-in session
    // has them: a token, mTLS client or `none` mode gets 403.
    let (operator, _) =
        crate::api::auth::require_session(&principal, crate::domain::OperatorRole::Viewer)?;

    match (prefs.quiet_hours_start, prefs.quiet_hours_end) {
        (Some(_), None) | (None, Some(_)) => {
            return Err(AppError(PrefixdError::InvalidRequest(
                "quiet_hours_start and quiet_hours_end must be set together".into(),
            )));
        }
        _ => {}
    }
    if let Some(start) = prefs.quiet_hours_start {
        if !(0..=23).contains(&start) {
            return Err(AppError(PrefixdError::InvalidRequest(
                "quiet hours must be between 0 and 23".into(),
            )));
        }
    }
    if let Some(end) = prefs.quiet_hours_end {
        if !(0..=23).contains(&end) {
            return Err(AppError(PrefixdError::InvalidRequest(
                "quiet hours must be between 0 and 23".into(),
            )));
        }
    }
    for evt in &prefs.muted_events {
        if evt.as_str() == crate::alerting::REMOVED_ESCALATED_EVENT {
            return Ok(super::configuration::validation_failed(vec![
                crate::alerting::REMOVED_ESCALATED_MUTE_ERROR.into(),
            ]));
        }
        if !crate::alerting::AlertEventType::ALL_STRINGS.contains(&evt.as_str())
            && !matches!(
                evt.as_str(),
                crate::domain::OPERATIONS_DEGRADED | crate::domain::OPERATIONS_RECOVERED
            )
        {
            return Err(AppError(PrefixdError::InvalidRequest(
                "unknown muted event".into(),
            )));
        }
    }

    state
        .repo
        .upsert_notification_preferences(operator.operator_id, &prefs)
        .await?;

    Ok(StatusCode::OK.into_response())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn test_login_throttle_blocks_after_limit() {
        let user = "throttle_test_user";
        super::clear_login_attempts(user).await;

        for _ in 0..super::LOGIN_MAX_ATTEMPTS {
            assert!(super::check_and_record_login_attempt(user).await.is_ok());
        }

        let blocked = super::check_and_record_login_attempt(user).await;
        assert_eq!(blocked, Err(axum::http::StatusCode::TOO_MANY_REQUESTS));

        super::clear_login_attempts(user).await;
    }

    /// Failed password sign-ins leave one sampled line at the default level,
    /// with the transport peer, and never name the account or the password,
    /// including at debug. An unknown username and a wrong password look alike.
    #[tokio::test(start_paused = true)]
    async fn failed_password_sign_ins_are_sampled_without_naming_the_account() {
        use crate::config::{AuthMode, BgpMode, Inventory, Playbooks, Settings, parse_yaml};
        use crate::db::{MockRepository, RepositoryTrait};
        use crate::domain::{AccessWriter, OperatorRole};
        use crate::test_support::{CapturedLogs, capture};
        use argon2::{Argon2, PasswordHasher};
        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::{Request, StatusCode};
        use std::net::SocketAddr;
        use std::sync::Arc;
        use tower::ServiceExt;

        const KNOWN: &str = "seed-known-account";
        const UNKNOWN: &str = "seed-unknown-account";
        const THIRD: &str = "seed-third-account";
        const PASSWORD: &str = "seed-password-canary";

        let mut settings: Settings =
            parse_yaml(include_str!("../../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::Credentials;
        settings.http.rate_limit.events_per_second = 1000;
        settings.http.rate_limit.burst = 1000;
        let repo = Arc::new(MockRepository::new());
        let hash = Argon2::default()
            .hash_password(b"seed-correct-password")
            .unwrap()
            .to_string();
        repo.create_operator(
            KNOWN,
            &hash,
            OperatorRole::Admin,
            None,
            &AccessWriter::LocalCli,
        )
        .await
        .unwrap();
        let state = crate::AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo,
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = crate::api::create_test_router(state);

        // Every line at debug, as an operator debugging sign-in would see it.
        let logs = CapturedLogs::default();
        let _subscriber = capture(
            tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(logs.clone())
                .finish(),
        );

        let attempt = async |client: [u8; 4], username: &str| {
            let request = Request::post("/v1/auth/login")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.10")
                .extension(ConnectInfo(SocketAddr::from((client, 4000))))
                .body(Body::from(
                    serde_json::json!({"username": username, "password": PASSWORD}).to_string(),
                ))
                .unwrap();
            app.clone().oneshot(request).await.unwrap().status()
        };
        for (octet, username) in [(1, KNOWN), (2, UNKNOWN), (3, THIRD)] {
            assert_eq!(
                attempt([192, 0, 2, octet], username).await,
                StatusCode::UNAUTHORIZED
            );
        }
        tokio::time::advance(crate::api::ratelimit::REFUSAL_LOG_WINDOW).await;
        assert_eq!(
            attempt([192, 0, 2, 4], UNKNOWN).await,
            StatusCode::UNAUTHORIZED
        );

        let output = logs.text();
        for canary in [KNOWN, UNKNOWN, THIRD, PASSWORD, "seed-correct-password"] {
            assert!(!output.contains(canary), "log named {canary}: {output}");
        }
        let warnings: Vec<_> = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|line| line["fields"]["message"] == "password sign-in failed")
            .collect();
        assert_eq!(warnings.len(), 2, "{output}");
        for (line, client, count) in [
            (&warnings[0], "192.0.2.1", 0),
            (&warnings[1], "192.0.2.4", 2),
        ] {
            assert_eq!(line["level"], "WARN");
            assert_eq!(line["fields"]["client"], client);
            assert_eq!(line["fields"]["suppressed"], count);
        }
    }

    /// The count restarts once 60 seconds have passed since the window opened,
    /// and not a moment sooner.
    #[test]
    fn throttle_window_restarts_after_sixty_seconds() {
        use super::{LOGIN_MAX_ATTEMPTS, record_login_attempt};
        use axum::http::StatusCode;
        use std::time::Duration;

        let mut attempts = std::collections::HashMap::new();
        let opened = std::time::Instant::now();
        for _ in 0..LOGIN_MAX_ATTEMPTS {
            assert_eq!(record_login_attempt(&mut attempts, "u", opened), Ok(()));
        }
        let just_inside = opened + Duration::from_millis(59_999);
        assert_eq!(
            record_login_attempt(&mut attempts, "u", just_inside),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        // Blocked attempts do not move the window.
        assert_eq!(attempts["u"], (LOGIN_MAX_ATTEMPTS, opened));

        let reopened = opened + Duration::from_secs(60);
        assert_eq!(record_login_attempt(&mut attempts, "u", reopened), Ok(()));
        assert_eq!(attempts["u"], (1, reopened));
        for _ in 1..LOGIN_MAX_ATTEMPTS {
            assert_eq!(record_login_attempt(&mut attempts, "u", reopened), Ok(()));
        }
        assert_eq!(
            record_login_attempt(&mut attempts, "u", reopened + Duration::from_millis(59_999)),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
    }
}
