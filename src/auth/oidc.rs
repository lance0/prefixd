//! Directory sign-in through one OpenID Connect issuer (ADR 035).
//!
//! `start` stores a pending sign-in and sends the browser to the issuer.
//! `callback` claims it, verifies the issuer's ID token, maps its role and
//! signs the browser in with a new grant. Every failure becomes a redirect to
//! the login page with a fixed code. Warnings use a fixed stage and reason.
//! Library errors are never formatted: some hold provider text, and a
//! token parse error holds the whole response body.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{
    extract::{MatchedPath, Query, Request, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::{
    AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, DiscoveryError,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, ExtraTokenFields, HttpRequest, HttpResponse,
    IdToken, IssuerUrl, JsonWebKey, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    RequestTokenError, Scope, SignatureVerificationError, StandardErrorResponse,
    StandardTokenResponse, TokenResponse, core::*,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;
use tower_sessions::Session;
use tower_sessions::cookie::{Cookie, SameSite, time::Duration as CookieDuration};

use super::failures::{Repeatable, SignInFailures};
use super::{AuthSession, SessionUser, establish_session};
use crate::{
    AppState,
    config::OidcConfig,
    domain::{
        ClaimedOidcLogin, NewOidcGrant, NewOidcLogin, OidcLoginSecrets, OperatorRole, SecretString,
        Sha256Hash,
    },
    error::PrefixdError,
};

pub const LOGIN_PATH: &str = "/v1/auth/oidc/login";
pub const CALLBACK_PATH: &str = "/v1/auth/oidc/callback";

/// Ties a pending sign-in to one browser. `__Host-` stops another host on the
/// same domain from setting it.
const COOKIE: &str = "__Host-prefixd-oidc";
const LOGIN_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// For all issuer requests of one sign-in step, response bodies included.
const ISSUER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// How many starts, and separately how many callbacks, can contact the issuer
/// at once.
const MAX_ISSUER_STEPS: usize = 16;

/// The asymmetric algorithms `openidconnect` can verify. By default it allows
/// whatever the issuer advertises and checks HMAC with the client secret.
const SIGNING_ALGORITHMS: [CoreJwsSigningAlgorithm; 9] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha384,
    CoreJwsSigningAlgorithm::RsaSsaPssSha512,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    CoreJwsSigningAlgorithm::EdDsa,
];

/// The smallest RSA modulus that may verify an ID token. The RSA library sets
/// a maximum of 4096 bits and no minimum.
const MIN_RSA_BITS: usize = 2048;

/// What the login page is told. It maps each code to fixed text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Code {
    NotEnabled,
    LoginExpired,
    ProviderError,
    ProviderUnavailable,
    InvalidResponse,
    NoRole,
    RateLimited,
    InternalError,
}

impl Code {
    fn location(self) -> &'static str {
        match self {
            Self::NotEnabled => "/login?sso_error=not_enabled",
            Self::LoginExpired => "/login?sso_error=login_expired",
            Self::ProviderError => "/login?sso_error=provider_error",
            Self::ProviderUnavailable => "/login?sso_error=provider_unavailable",
            Self::InvalidResponse => "/login?sso_error=invalid_response",
            Self::NoRole => "/login?sso_error=no_role",
            Self::RateLimited => "/login?sso_error=rate_limited",
            Self::InternalError => "/login?sso_error=internal_error",
        }
    }
}

/// A failed step. `stage` and `reason` are fixed strings by type, so nothing
/// the issuer or browser sent can reach the log through them.
#[derive(Debug)]
struct Failure {
    code: Code,
    stage: &'static str,
    reason: &'static str,
    http_status: Option<u16>,
    oauth_error: Option<&'static str>,
    sqlstate: Option<String>,
}

impl Failure {
    fn new(code: Code, stage: &'static str, reason: &'static str) -> Self {
        Self {
            code,
            stage,
            reason,
            http_status: None,
            oauth_error: None,
            sqlstate: None,
        }
    }

    fn http(mut self, status: Option<StatusCode>) -> Self {
        self.http_status = status.map(|status| status.as_u16());
        self
    }

    fn oauth(mut self, error: &str) -> Self {
        self.oauth_error = Some(standard_oauth_error(error));
        self
    }

    fn database(stage: &'static str, error: &PrefixdError) -> Self {
        let mut failure = Self::new(Code::InternalError, stage, "database");
        if let PrefixdError::Database(sqlx::Error::Database(error)) = error {
            failure.sqlstate = error.code().map(Into::into);
        }
        failure
    }

    /// A refused or unreachable issuer request.
    fn issuer(stage: &'static str, error: &HttpError) -> Self {
        Self::new(Code::ProviderUnavailable, stage, error.reason).http(error.status)
    }

    fn log(&self, failures: &SignInFailures) {
        // A claimed state does not prove identity. A browser can start a login
        // and present a bogus code, even when the issuer is healthy.
        let suppressed = match self.stage {
            "id_token" | "role" | "grant" | "session" => None,
            _ => match failures.record(Repeatable::Sso {
                stage: self.stage,
                reason: self.reason,
                oauth_error: self.oauth_error,
            }) {
                Some(count) => Some(count),
                None => return,
            },
        };
        tracing::warn!(
            stage = self.stage,
            reason = self.reason,
            http_status = self.http_status,
            oauth_error = self.oauth_error,
            sqlstate = self.sqlstate.as_deref(),
            suppressed,
            "SSO sign-in failed"
        );
    }

    fn into_response(self, failures: &SignInFailures) -> Response {
        let location = self.code.location();
        self.log(failures);
        Redirect::to(location).into_response()
    }
}

/// The registered OAuth and OpenID Connect error codes. Anything else is
/// provider text.
fn standard_oauth_error(error: &str) -> &'static str {
    const STANDARD: [&str; 18] = [
        "access_denied",
        "account_selection_required",
        "consent_required",
        "interaction_required",
        "invalid_client",
        "invalid_grant",
        "invalid_request",
        "invalid_request_object",
        "invalid_request_uri",
        "invalid_scope",
        "login_required",
        "request_not_supported",
        "request_uri_not_supported",
        "server_error",
        "temporarily_unavailable",
        "unauthorized_client",
        "unsupported_grant_type",
        "unsupported_response_type",
    ];
    STANDARD
        .into_iter()
        .find(|standard| *standard == error)
        .unwrap_or("other")
}

/// Why an issuer request failed, without the library's own message.
#[derive(Debug, thiserror::Error)]
#[error("issuer request failed: {reason}")]
struct HttpError {
    reason: &'static str,
    status: Option<StatusCode>,
}

impl HttpError {
    fn new(reason: &'static str) -> Self {
        Self {
            reason,
            status: None,
        }
    }
}

impl From<reqwest::Error> for HttpError {
    fn from(error: reqwest::Error) -> Self {
        Self::new(if let Some(tls) = tls_error(&error) {
            match tls {
                rustls::Error::InvalidCertificate(_) => "untrusted_certificate",
                _ => "tls",
            }
        } else if error.is_builder() {
            // `https_only` refuses an HTTP URL before connecting.
            "insecure_endpoint"
        } else if error.is_connect() {
            "connect"
        } else {
            "request"
        })
    }
}

/// The TLS failure behind an HTTP error. It sits inside nested `io::Error`s,
/// and an `io::Error`'s `source` skips the error it wraps.
pub fn tls_error<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    if let Some(tls) = error.downcast_ref() {
        return Some(tls);
    }
    let wrapped = error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref);
    match wrapped {
        Some(inner) => tls_error(inner),
        None => error.source().and_then(tls_error),
    }
}

/// What every sign-in on this controller shares: one HTTP client, and the slots
/// that limit how many steps can contact the issuer at once. Starts and
/// callbacks have their own slots, so starts cannot block callbacks.
pub struct IssuerAccess {
    /// `None` when it could not be built, for example with no readable CA.
    client: Option<reqwest::Client>,
    starts: Semaphore,
    callbacks: Semaphore,
}

impl IssuerAccess {
    /// Never fails, so a bad trust store cannot stop the controller. Sign-ins
    /// fail instead, until a restart.
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            // Turns off the pool, for HTTP/2 too. The issuer may already have
            // closed a kept connection, and a failed token request cannot be
            // retried, because its code works only once.
            .pool_max_idle_per_host(0)
            .build()
            .ok();
        if client.is_none() {
            tracing::error!(
                stage = "configuration",
                reason = "http_client",
                "SSO sign-in does not work until the controller restarts; check its CA certificates"
            );
        }
        Self {
            client,
            starts: Semaphore::new(MAX_ISSUER_STEPS),
            callbacks: Semaphore::new(MAX_ISSUER_STEPS),
        }
    }
}

impl Default for IssuerAccess {
    fn default() -> Self {
        Self::new()
    }
}

/// Take a slot, or refuse the step at once. Dropping the slot releases it, so
/// an error, a timeout or a dropped request does too.
fn issuer_slot(slots: &Semaphore) -> Result<SemaphorePermit<'_>, Failure> {
    slots
        .try_acquire()
        .map_err(|_| Failure::new(Code::RateLimited, "provider", "issuer_busy"))
}

/// Every type `openidconnect` accepts for metadata, keys or tokens, and no
/// narrower: it does its own check for each response.
fn is_json(content_type: &HeaderValue) -> bool {
    content_type.to_str().is_ok_and(|kind| {
        let kind = kind.trim_start().to_ascii_lowercase();
        kind.starts_with("application/json") || kind.starts_with("application/jwk-set+json")
    })
}

/// Issuer requests for one sign-in step: HTTPS only, the system trust store, no
/// redirects, one deadline for all of them, and a bounded body.
#[derive(Clone)]
struct IssuerHttp {
    client: reqwest::Client,
    deadline: Instant,
}

impl IssuerHttp {
    fn new(access: &IssuerAccess) -> Result<Self, Failure> {
        let client = access
            .client
            .clone()
            .ok_or_else(|| Failure::new(Code::InternalError, "configuration", "http_client"))?;
        Ok(Self {
            client,
            deadline: Instant::now() + ISSUER_TIMEOUT,
        })
    }

    async fn send(self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        tokio::time::timeout_at(self.deadline, self.exchange(request))
            .await
            .map_err(|_| HttpError::new("timeout"))?
    }

    async fn exchange(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let mut response = self.client.execute(request.try_into()?).await?;
        // A token endpoint reports OAuth errors with these two.
        let status = response.status();
        if !matches!(
            status,
            StatusCode::OK | StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED
        ) {
            return Err(HttpError {
                reason: "http_status",
                status: Some(status),
            });
        }
        // The library refuses these too, but with an error that covers other
        // failures. A missing type is allowed, as it is there.
        let content_type = response.headers().get(header::CONTENT_TYPE);
        if status == StatusCode::OK && content_type.is_some_and(|kind| !is_json(kind)) {
            return Err(HttpError::new("unexpected_content_type"));
        }
        // Count what arrives. `Content-Length` may be missing or wrong.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(HttpError::new("response_too_large"));
            }
            body.extend_from_slice(&chunk);
        }
        let mut result = HttpResponse::new(body);
        *result.status_mut() = status;
        *result.headers_mut() = std::mem::take(response.headers_mut());
        Ok(result)
    }
}

/// Every ID token claim that is not a standard one, including the role claim.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Claims(BTreeMap<String, Value>);
impl openidconnect::AdditionalClaims for Claims {}

type ClaimsToken =
    IdToken<Claims, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>;

/// Keeps the ID token as an opaque string while the token response is parsed.
/// `openidconnect`'s own field parses it there, so a bad ID token would look
/// like a malformed response, in an error that holds every token.
#[derive(Debug, Deserialize, Serialize)]
struct RawIdToken {
    #[serde(default, skip_serializing, deserialize_with = "opaque")]
    id_token: Option<SecretString>,
}
impl ExtraTokenFields for RawIdToken {}

/// A value that is not a string is a bad ID token, not a bad response. It
/// becomes an empty string, which no ID token parses from.
fn opaque<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<SecretString>, D::Error> {
    Ok(match Value::deserialize(deserializer)? {
        Value::Null => None,
        Value::String(token) => Some(token.into()),
        _ => Some(SecretString::default()),
    })
}

type RawTokenResponse = StandardTokenResponse<RawIdToken, CoreTokenType>;

/// Required by the client type. The ID token is read only by [`verify`].
impl
    TokenResponse<
        Claims,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    > for RawTokenResponse
{
    fn id_token(&self) -> Option<&ClaimsToken> {
        None
    }
}

type Client = openidconnect::Client<
    Claims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    RawTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// The issuer as discovered for one sign-in step. Nothing is cached, so key
/// rotation needs no invalidation.
struct Provider {
    client: Client,
    http: IssuerHttp,
    algorithms: Vec<CoreJwsSigningAlgorithm>,
    removed: RemovedKeys,
}

/// How many RSA signing keys were left out, by fixed reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RemovedKeys {
    too_small: usize,
    invalid: usize,
}

/// The bit length of an RSA key's modulus, or `None` when it is missing, empty,
/// zero or not base64url. `openidconnect` exposes `n` only by serializing the
/// key. Leading zeros do not count: padding must not make a key look larger.
fn rsa_modulus_bits(key: &CoreJsonWebKey) -> Option<usize> {
    let key = serde_json::to_value(key).ok()?;
    let modulus = URL_SAFE_NO_PAD.decode(key.get("n")?.as_str()?).ok()?;
    let start = modulus.iter().position(|byte| *byte != 0)?;
    Some((modulus.len() - start) * 8 - modulus[start].leading_zeros() as usize)
}

/// Leave out RSA keys that are too small or have no usable modulus, and keep
/// every other key. One bad key must not block tokens the others signed.
fn usable_keys(keys: &[CoreJsonWebKey]) -> (Vec<CoreJsonWebKey>, RemovedKeys) {
    let mut removed = RemovedKeys::default();
    let usable = keys
        .iter()
        .filter(|key| {
            if *key.key_type() != CoreJsonWebKeyType::RSA {
                return true;
            }
            match rsa_modulus_bits(key) {
                Some(bits) if bits >= MIN_RSA_BITS => return true,
                Some(_) => removed.too_small += 1,
                None => removed.invalid += 1,
            }
            false
        })
        .cloned()
        .collect();
    (usable, removed)
}

impl Provider {
    async fn discover(config: &OidcConfig, access: &IssuerAccess) -> Result<Self, Failure> {
        let invalid = |reason| Failure::new(Code::InternalError, "configuration", reason);
        let unavailable = |reason| Failure::new(Code::ProviderUnavailable, "discovery", reason);
        let secret = config
            .client_secret()
            .map_err(|_| invalid("client_secret"))?;
        let issuer = IssuerUrl::new(config.issuer.clone()).map_err(|_| invalid("issuer"))?;
        let redirect =
            RedirectUrl::new(config.redirect_uri.clone()).map_err(|_| invalid("redirect_uri"))?;
        let http = IssuerHttp::new(access)?;

        let metadata =
            CoreProviderMetadata::discover_async(issuer, &|request| http.clone().send(request))
                .await
                .map_err(|error| match error {
                    DiscoveryError::Request(error) => Failure::issuer("discovery", &error),
                    // A refused content type keeps its 200 status.
                    DiscoveryError::Response(StatusCode::OK, ..) => {
                        unavailable("unexpected_content_type")
                    }
                    DiscoveryError::Response(status, ..) => {
                        unavailable("http_status").http(Some(status))
                    }
                    DiscoveryError::Parse(_) => unavailable("malformed_response"),
                    DiscoveryError::Validation(_) => unavailable("issuer_mismatch"),
                    _ => unavailable("other"),
                })?;
        // The browser follows this one, so the client's HTTPS rule misses it.
        if metadata.authorization_endpoint().url().scheme() != "https" {
            return Err(unavailable("insecure_endpoint"));
        }
        let algorithms: Vec<_> = metadata
            .id_token_signing_alg_values_supported()
            .iter()
            .filter(|advertised| SIGNING_ALGORITHMS.contains(advertised))
            .cloned()
            .collect();
        if algorithms.is_empty() {
            return Err(unavailable("no_supported_signing_algorithm"));
        }
        let auth_type = token_auth_method(
            metadata
                .token_endpoint_auth_methods_supported()
                .map(Vec::as_slice),
        )
        .ok_or_else(|| unavailable("no_supported_client_authentication"))?;
        // The client copies its keys from the metadata, so replacing them here
        // leaves the verifier only the usable ones.
        let (keys, removed) = usable_keys(metadata.jwks().keys());
        let client = Client::from_provider_metadata(
            metadata.set_jwks(CoreJsonWebKeySet::new(keys)),
            ClientId::new(config.client_id.clone()),
            Some(ClientSecret::new(secret.expose_secret().to_owned())),
        )
        .set_auth_type(auth_type)
        .set_redirect_uri(redirect);
        Ok(Self {
            client,
            http,
            algorithms,
            removed,
        })
    }

    /// Exchange the code for the raw ID token.
    async fn exchange(&self, code: String, verifier: String) -> Result<SecretString, Failure> {
        let unavailable =
            |reason| Failure::new(Code::ProviderUnavailable, "token_exchange", reason);
        let response = self
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|_| unavailable("missing_token_endpoint"))?
            .set_pkce_verifier(PkceCodeVerifier::new(verifier))
            .request_async(&|request| self.http.clone().send(request))
            .await
            .map_err(|error| match error {
                RequestTokenError::Request(error) => Failure::issuer("token_exchange", &error),
                RequestTokenError::ServerResponse(response) => {
                    unavailable("oauth_error").oauth(response.error().as_ref())
                }
                RequestTokenError::Parse(..) | RequestTokenError::Other(_) => {
                    unavailable("malformed_response")
                }
            })?;
        response
            .extra_fields()
            .id_token
            .clone()
            .ok_or_else(|| Failure::new(Code::InvalidResponse, "id_token", "missing"))
    }

    /// Parse the ID token once and verify its signature, issuer, audience,
    /// expiry and nonce.
    fn verify(&self, token: &SecretString, nonce: String) -> Result<Verified, Failure> {
        let invalid = |reason| Failure::new(Code::InvalidResponse, "id_token", reason);
        // Serde errors can quote claim values, so this one is dropped.
        let token: ClaimsToken = token
            .expose_secret()
            .parse()
            .map_err(|_| invalid("malformed"))?;
        let verifier = self
            .client
            .id_token_verifier()
            .set_allowed_algs(self.algorithms.iter().cloned());
        let claims = token
            .claims(&verifier, &Nonce::new(nonce))
            .map_err(|error| {
                invalid(match error {
                    ClaimsVerificationError::Expired(_) => "expired",
                    ClaimsVerificationError::InvalidAudience(_) => "wrong_audience",
                    ClaimsVerificationError::InvalidIssuer(_) => "wrong_issuer",
                    ClaimsVerificationError::InvalidNonce(_) => "wrong_nonce",
                    // `openidconnect` refuses `none` before it checks the list.
                    ClaimsVerificationError::SignatureVerification(
                        SignatureVerificationError::DisallowedAlg(_)
                        | SignatureVerificationError::UnsupportedAlg(_)
                        | SignatureVerificationError::NoSignature,
                    ) => "disallowed_algorithm",
                    ClaimsVerificationError::SignatureVerification(_) => "bad_signature",
                    _ => "other",
                })
            })?;
        let subject = claims.subject().as_str();
        // PostgreSQL text cannot hold a NUL, and the index needs a bound.
        if !(1..=1024).contains(&subject.len()) || subject.contains('\0') {
            return Err(invalid("invalid_subject"));
        }
        Ok(Verified {
            subject: subject.to_owned(),
            display_name: claims
                .preferred_username()
                .and_then(|name| clean_name(name))
                .or_else(|| {
                    claims
                        .name()
                        .and_then(|names| names.get(None))
                        .and_then(|name| clean_name(name))
                }),
            claims: claims.additional_claims().clone(),
        })
    }
}

/// The parts of a verified ID token that a sign-in uses.
struct Verified {
    subject: String,
    display_name: Option<String>,
    claims: Claims,
}

fn token_auth_method(methods: Option<&[CoreClientAuthMethod]>) -> Option<openidconnect::AuthType> {
    use CoreClientAuthMethod::{ClientSecretBasic, ClientSecretPost};
    match methods {
        None => Some(openidconnect::AuthType::BasicAuth),
        Some(methods) if methods.contains(&ClientSecretBasic) => {
            Some(openidconnect::AuthType::BasicAuth)
        }
        Some(methods) if methods.contains(&ClientSecretPost) => {
            Some(openidconnect::AuthType::RequestBody)
        }
        _ => None,
    }
}

/// A display name without control characters, line separators, bidirectional
/// controls or the zero-width characters listed here. `None` when that leaves
/// it empty. Other invisible or look-alike characters can remain, so the
/// account ID is always shown beside it.
fn clean_name(name: &str) -> Option<String> {
    let kept: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
                    // Line and paragraph separators.
                    '\u{2028}' | '\u{2029}'
                    // Bidirectional marks, embeddings, overrides and isolates.
                    | '\u{061C}' | '\u{200E}' | '\u{200F}'
                    | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                    // Zero-width space, word joiner and byte order mark.
                    | '\u{200B}' | '\u{2060}' | '\u{FEFF}')
        })
        .collect();
    let name: String = kept.trim().chars().take(128).collect();
    (!name.is_empty()).then_some(name)
}

/// The highest role the claim's values map to. An incomplete or malformed
/// claim is refused, because it could hide a membership.
fn mapped_role(config: &OidcConfig, claims: &Claims) -> Result<OperatorRole, &'static str> {
    let Claims(claims) = claims;
    let distributed = claims
        .get("_claim_names")
        .and_then(|names| names.get(&config.role_claim))
        .is_some();
    if distributed || (config.role_claim == "groups" && claims.contains_key("hasgroups")) {
        return Err("incomplete_claim");
    }
    let values = claims
        .get(&config.role_claim)
        .ok_or("missing_claim")?
        .as_array()
        .ok_or("malformed_claim")?;
    let mut role = None;
    for value in values {
        let value = value.as_str().ok_or("malformed_claim")?;
        role = role.max(config.role_mappings.get(value));
    }
    role.cloned().ok_or("no_mapped_role")
}

fn sha256(value: &[u8]) -> Sha256Hash {
    Sha256::digest(value).into()
}

fn browser_cookie(value: String) -> HeaderValue {
    Cookie::build((COOKIE, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(CookieDuration::seconds(LOGIN_LIFETIME.as_secs() as i64))
        .build()
        .to_string()
        .parse()
        .expect("the sign-in cookie is plain ASCII")
}

/// The hash of this browser's sign-in cookie.
fn browser_hash(headers: &HeaderMap) -> Option<Sha256Hash> {
    let value = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(Cookie::split_parse)
        .flatten()
        .find(|cookie| cookie.name() == COOKIE)?;
    let secret = URL_SAFE_NO_PAD.decode(value.value()).ok()?;
    (secret.len() == 32).then(|| sha256(&secret))
}

fn enabled(state: &AppState) -> Result<(&OidcConfig, &IssuerAccess), Failure> {
    let config = state.settings.http.auth.oidc.as_ref();
    config
        .zip(state.issuer.as_ref())
        .ok_or_else(|| Failure::new(Code::NotEnabled, "configuration", "not_enabled"))
}

/// Start directory sign-in (browser only)
#[utoipa::path(get, path = "/v1/auth/oidc/login", tag = "auth", responses(
    (status = 303, description = "Redirect to the identity provider, or to `/login?sso_error=<code>` when sign-in cannot start")
))]
pub async fn start(State(state): State<Arc<AppState>>) -> Response {
    match begin(&state).await {
        Ok(response) => response,
        Err(failure) => failure.into_response(&state.sign_in_failures),
    }
}

async fn begin(state: &AppState) -> Result<Response, Failure> {
    let (config, access) = enabled(state)?;
    let slot = issuer_slot(&access.starts)?;
    let provider = Provider::discover(config, access).await?;
    drop(slot);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut request = provider
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge)
        .add_scope(Scope::new("profile".into()));
    for scope in &config.extra_scopes {
        if scope != "openid" && scope != "profile" {
            request = request.add_scope(Scope::new(scope.clone()));
        }
    }
    let (url, csrf, nonce) = request.url();

    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret)
        .map_err(|_| Failure::new(Code::InternalError, "store_login", "random"))?;
    state
        .repo
        .create_oidc_login(&NewOidcLogin {
            state_hash: sha256(csrf.secret().as_bytes()),
            browser_hash: sha256(&secret),
            config_hash: config.config_hash(),
            secrets: OidcLoginSecrets {
                nonce: nonce.secret().as_str().into(),
                pkce_verifier: verifier.secret().as_str().into(),
            },
            lifetime: LOGIN_LIFETIME,
        })
        .await
        .map_err(|error| Failure::database("store_login", &error))?;

    let mut response = Redirect::to(url.as_str()).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        browser_cookie(URL_SAFE_NO_PAD.encode(secret)),
    );
    Ok(response)
}

/// `error_description` and `error_uri` are provider text and are never read.
#[derive(Deserialize)]
pub struct CallbackParams {
    state: Option<SecretString>,
    code: Option<SecretString>,
    error: Option<String>,
}

/// Finish directory sign-in (browser only)
#[utoipa::path(get, path = "/v1/auth/oidc/callback", tag = "auth", params(
    ("state" = String, Query, description = "Value from the sign-in request"),
    ("code" = Option<String>, Query, description = "Single-use authorization code"),
    ("error" = Option<String>, Query, description = "OAuth error code, instead of `code`")
), responses(
    (status = 303, description = "Redirect to the dashboard when signed in, or to `/login?sso_error=<code>`")
))]
pub async fn callback(
    State(state): State<Arc<AppState>>,
    axum::Extension(pending): axum::Extension<PendingSession>,
    headers: HeaderMap,
    query: Result<Query<CallbackParams>, QueryRejection>,
    auth: AuthSession,
    session: Session,
) -> Response {
    let claimed = match claim(&state, &headers, query).await {
        Ok(claimed) => claimed,
        // Nothing was claimed, so this browser's sign-in may still finish.
        Err(failure) => {
            return failure.into_response(&state.sign_in_failures);
        }
    };
    // Leave the sign-in cookie alone. Another tab may have replaced it since
    // this one started. Once claimed, a leftover cookie matches nothing.
    match finish(&state, claimed, &auth, &session).await {
        Ok((actor, role)) => {
            pending.get_or_init(|| (actor, role, tracing::Span::current()));
            Redirect::to("/").into_response()
        }
        Err(failure) => failure.into_response(&state.sign_in_failures),
    }
}

struct Claimed<'a> {
    config: &'a OidcConfig,
    access: &'a IssuerAccess,
    login: ClaimedOidcLogin,
    params: CallbackParams,
}

/// Consume the pending sign-in before looking at what the issuer sent. It
/// stays consumed whatever happens next.
async fn claim<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
    query: Result<Query<CallbackParams>, QueryRejection>,
) -> Result<Claimed<'a>, Failure> {
    let (config, access) = enabled(state)?;
    let malformed = |reason| Failure::new(Code::InvalidResponse, "claim_login", reason);
    let expired = |reason| Failure::new(Code::LoginExpired, "claim_login", reason);
    let Query(params) = query.map_err(|_| malformed("malformed_query"))?;
    let csrf = params.state.as_ref().ok_or_else(|| malformed("no_state"))?;
    let browser = browser_hash(headers).ok_or_else(|| expired("no_cookie"))?;
    let login = state
        .repo
        .claim_oidc_login(
            &sha256(csrf.expose_secret().as_bytes()),
            &browser,
            &config.config_hash(),
        )
        .await
        .map_err(|error| Failure::database("claim_login", &error))?
        .ok_or_else(|| expired("no_match"))?;
    Ok(Claimed {
        config,
        access,
        login,
        params,
    })
}

// The session layer can replace a successful callback response with a 500
// while saving. Carry only the log fields across that layer, not the session.
type PendingSession = Arc<std::sync::OnceLock<(String, OperatorRole, tracing::Span)>>;

/// Nothing here touches the browser's session until the grant is committed.
async fn finish(
    state: &AppState,
    claimed: Claimed<'_>,
    auth: &AuthSession,
    session: &Session,
) -> Result<(String, OperatorRole), Failure> {
    let Claimed {
        config,
        access,
        login: ClaimedOidcLogin {
            secrets,
            start_order,
        },
        params,
    } = claimed;
    let code = match (params.code, params.error) {
        (Some(code), None) => code,
        (None, Some(error)) => {
            return Err(Failure::new(Code::ProviderError, "provider", "oauth_error").oauth(&error));
        }
        _ => {
            return Err(Failure::new(
                Code::InvalidResponse,
                "provider",
                "malformed_callback",
            ));
        }
    };
    // After the claim, so a refused callback uses up its sign-in.
    let slot = issuer_slot(&access.callbacks)?;
    let provider = Provider::discover(config, access).await?;
    if provider.removed != RemovedKeys::default()
        && let Some(suppressed) = state.sign_in_failures.record(Repeatable::SigningKeys)
    {
        tracing::warn!(
            suppressed,
            rsa_key_too_small = provider.removed.too_small,
            rsa_key_invalid = provider.removed.invalid,
            "ignored unusable SSO issuer signing keys"
        );
    }
    let token = provider
        .exchange(
            code.expose_secret().to_owned(),
            secrets.pkce_verifier.expose_secret().to_owned(),
        )
        .await?;
    drop(slot);
    let verified = provider.verify(&token, secrets.nonce.expose_secret().to_owned())?;
    let role = mapped_role(config, &verified.claims)
        .map_err(|reason| Failure::new(Code::NoRole, "role", reason))?;

    let read_at = Instant::now();
    let grant = state
        .repo
        .create_oidc_grant(&NewOidcGrant {
            // The verifier checked that the token's issuer is this exact string.
            issuer: &config.issuer,
            subject: &verified.subject,
            display_name: verified.display_name.as_deref(),
            role,
            config_hash: config.config_hash(),
            lifetime: Duration::from_secs(config.max_session_seconds.into()),
            start_order,
        })
        .await
        .map_err(|error| Failure::database("grant", &error))?
        .ok_or_else(|| Failure::new(Code::LoginExpired, "grant", "account_deleted"))?;
    let user = SessionUser::directory(grant, config.config_hash(), read_at);
    establish_session(auth, session, &user)
        .await
        .map_err(|_| Failure::new(Code::InternalError, "session", "session_store"))?;
    Ok((user.operator.username, user.operator.role))
}

/// Turn any other response from the two browser routes into the same redirect,
/// such as a `429` or a session-store failure outside the handler. Its other
/// headers are kept. A `429` comes only from the rate limiter, before any
/// sign-in step. These failures use the same per-reason windows as the
/// handlers, so one reason never silences another.
pub async fn redirect_failures(
    State(failures): State<Arc<SignInFailures>>,
    mut request: Request,
    next: Next,
) -> Response {
    let pending = match request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
    {
        Some(CALLBACK_PATH) => {
            let pending = PendingSession::default();
            request.extensions_mut().insert(pending.clone());
            Some(pending)
        }
        Some(LOGIN_PATH) => None,
        _ => return next.run(request).await,
    };
    let response = next.run(request).await;
    let actor = pending.as_ref().and_then(|pending| pending.get());
    // The inner request-ID middleware has exited. Re-enter only for the
    // synchronous completion log, never across an await.
    let _callback = actor.map(|(_, _, span)| span.enter());
    if response.status().is_redirection() {
        if let Some((actor, role, _)) = actor {
            tracing::info!(%actor, %role, "SSO sign-in succeeded");
        }
        return response;
    }
    let failure = match response.status() {
        status if actor.is_some() => {
            Failure::new(Code::InternalError, "session", "session_store").http(Some(status))
        }
        StatusCode::TOO_MANY_REQUESTS => Failure::new(Code::RateLimited, "request", "rate_limited"),
        status => Failure::new(Code::InternalError, "request", "http_status").http(Some(status)),
    };
    failure.log(&failures);
    let (mut parts, _) = response.into_parts();
    parts.status = StatusCode::SEE_OTHER;
    parts.headers.remove(header::CONTENT_TYPE);
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::LOCATION,
        HeaderValue::from_static(failure.code.location()),
    );
    Response::from_parts(parts, axum::body::Body::empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A start and a callback are refused at once when every slot of their kind
    /// is taken. Time is paused, so any wait at all would have to move it.
    #[tokio::test(start_paused = true)]
    async fn a_refused_step_never_waits_for_a_slot() {
        use crate::db::{MockRepository, RepositoryTrait};
        use tower::ServiceExt;

        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = crate::config::AuthMode::Credentials;
        settings.http.secure_cookies = Some(true);
        settings.http.auth.oidc = serde_json::from_value(json!({
            // Nothing listens here, and nothing here may contact it.
            "issuer": "https://127.0.0.1:1", "client_id": "prefixd",
            "client_secret_env": "PATH",
            "redirect_uri": "https://prefixd.example.org/v1/auth/oidc/callback",
            "role_claim": "groups", "role_mappings": {"admins": "admin"},
        }))
        .unwrap();
        let config_hash = settings.http.auth.oidc.as_ref().unwrap().config_hash();
        let repo = Arc::new(MockRepository::new());
        let state = AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo.clone(),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = crate::api::create_test_router(state.clone());
        let access = state.issuer.as_ref().unwrap();
        let cookie = [7; 32];
        let pending = NewOidcLogin {
            state_hash: sha256(b"state-1"),
            browser_hash: sha256(&cookie),
            config_hash,
            secrets: OidcLoginSecrets {
                nonce: "nonce".into(),
                pkce_verifier: "verifier".into(),
            },
            lifetime: LOGIN_LIFETIME,
        };

        for (path, full, other) in [
            (LOGIN_PATH.to_owned(), &access.starts, &access.callbacks),
            (
                format!("{CALLBACK_PATH}?state=state-1&code=code-1"),
                &access.callbacks,
                &access.starts,
            ),
        ] {
            let callback = path.starts_with(CALLBACK_PATH);
            if callback {
                repo.create_oidc_login(&pending).await.unwrap();
            }
            let held = full.try_acquire_many(MAX_ISSUER_STEPS as u32).unwrap();
            assert_eq!(full.available_permits(), 0, "{path}: every slot is held");

            let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
            let writer = logs.clone();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_writer(move || LogWriter(writer.clone()))
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            let request = Request::get(&path)
                .header(
                    "cookie",
                    format!("{COOKIE}={}", URL_SAFE_NO_PAD.encode(cookie)),
                )
                .body(axum::body::Body::empty())
                .unwrap();
            let start = Instant::now();
            // Waiting for a slot would end here, after an hour of paused time.
            let reply =
                tokio::time::timeout(Duration::from_secs(60 * 60), app.clone().oneshot(request))
                    .await
                    .unwrap_or_else(|_| panic!("{path}: waited for a slot"))
                    .unwrap();
            drop(guard);
            assert_eq!(start.elapsed(), Duration::ZERO, "{path}: time passed");
            assert_eq!(full.available_permits(), 0, "{path}: a slot was released");
            assert_eq!(other.available_permits(), MAX_ISSUER_STEPS, "{path}");

            assert_eq!(
                reply.headers()[header::LOCATION],
                Code::RateLimited.location(),
                "{path}"
            );
            // The HTTP rate limiter would log stage `request`.
            let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
            let failures: Vec<Value> = logs
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].clone())
                .filter(|fields| fields["message"] == "SSO sign-in failed")
                .collect();
            // The first refusal of this repeatable reason logs; the callback's
            // is suppressed until the window opens again.
            if callback {
                assert!(failures.is_empty(), "{path}: {logs}");
            } else {
                assert_eq!(failures.len(), 1, "{path}: {logs}");
                assert_eq!(failures[0]["stage"], "provider", "{path}");
                assert_eq!(failures[0]["reason"], "issuer_busy", "{path}");
            }
            // A start stored nothing, and a callback used up its sign-in.
            assert!(repo.oidc_logins.lock().unwrap().is_empty(), "{path}");
            drop(held);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn repeatable_failures_are_bounded_per_reason_and_real_ones_are_not() {
        use crate::api::ratelimit::REFUSAL_LOG_WINDOW;

        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || LogWriter(writer.clone()))
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let failures = SignInFailures::default();
        let no_cookie = Failure::new(Code::LoginExpired, "claim_login", "no_cookie");
        for failure in [
            &no_cookie,
            &Failure::new(Code::LoginExpired, "claim_login", "no_match"),
            &Failure::new(Code::ProviderUnavailable, "discovery", "timeout"),
            &Failure::new(Code::ProviderUnavailable, "token_exchange", "oauth_error")
                .oauth("invalid_grant"),
            &Failure::new(Code::ProviderUnavailable, "token_exchange", "oauth_error")
                .oauth("invalid_client"),
            &Failure::new(Code::NoRole, "role", "no_mapped_role"),
        ] {
            failure.log(&failures);
            failure.log(&failures);
        }
        tokio::time::advance(REFUSAL_LOG_WINDOW).await;
        no_cookie.log(&failures);
        drop(guard);

        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let failures: Vec<Value> = logs
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].clone())
            .filter(|fields| fields["message"] == "SSO sign-in failed")
            .collect();
        assert_eq!(failures.len(), 8, "{logs}");
        assert_eq!(failures[0]["reason"], "no_cookie");
        assert_eq!(failures[0]["suppressed"], 0);
        assert_eq!(failures[1]["reason"], "no_match");
        assert_eq!(failures[2]["reason"], "timeout");
        assert_eq!(failures[3]["oauth_error"], "invalid_grant");
        assert_eq!(failures[4]["oauth_error"], "invalid_client");
        assert_eq!(failures[5]["reason"], "no_mapped_role");
        assert_eq!(failures[6]["reason"], "no_mapped_role");
        assert_eq!(failures[7]["reason"], "no_cookie");
        assert_eq!(failures[7]["suppressed"], 1);
    }

    struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn rsa(modulus: Vec<u8>) -> CoreJsonWebKey {
        CoreJsonWebKey::new_rsa(modulus, vec![1, 0, 1], None)
    }

    /// A modulus whose top set bit makes it exactly `bits` long.
    fn modulus(bits: usize) -> Vec<u8> {
        let mut modulus = vec![0xff; bits.div_ceil(8)];
        modulus[0] = 0xff >> (modulus.len() * 8 - bits);
        modulus
    }

    #[test]
    fn rsa_keys_need_a_real_2048_bit_modulus() {
        for bits in [1024, 2040, 2041, 2047, 2048, 2049, 3072, 4096] {
            assert_eq!(rsa_modulus_bits(&rsa(modulus(bits))), Some(bits));
        }
        // 1024 real bits in 256 bytes, and 2048 real bits after a sign byte.
        let mut padded = vec![0; 128];
        padded.extend(modulus(1024));
        assert_eq!(padded.len(), 256);
        assert_eq!(rsa_modulus_bits(&rsa(padded.clone())), Some(1024));
        let mut signed = vec![0];
        signed.extend(modulus(2048));
        assert_eq!(rsa_modulus_bits(&rsa(signed.clone())), Some(2048));

        let removed = |too_small, invalid| RemovedKeys { too_small, invalid };
        for (key, expected) in [
            (rsa(modulus(2047)), removed(1, 0)),
            (rsa(padded), removed(1, 0)),
            (rsa(vec![]), removed(0, 1)),
            (rsa(vec![0; 256]), removed(0, 1)),
            (rsa(modulus(2048)), removed(0, 0)),
            (rsa(signed), removed(0, 0)),
        ] {
            let (kept, removed) = usable_keys(std::slice::from_ref(&key));
            assert_eq!(removed, expected);
            assert_eq!(kept.is_empty(), expected != RemovedKeys::default());
        }
        for key in [
            json!({"kty": "RSA", "e": "AQAB"}),
            json!({"kty": "RSA", "e": "AQAB", "n": null}),
            json!({"kty": "RSA", "e": "AQAB", "n": ""}),
            json!({"kty": "RSA", "e": "AQAB", "n": 42}),
            json!({"kty": "RSA", "e": "AQAB", "n": "not base64!"}),
        ] {
            let parsed: CoreJsonWebKey = serde_json::from_value(key.clone()).unwrap();
            assert_eq!(usable_keys(&[parsed]), (vec![], removed(0, 1)), "{key}");
        }
    }

    #[test]
    fn filtering_keeps_the_other_keys_in_order() {
        let ec = CoreJsonWebKey::new_ec(vec![1; 32], vec![2; 32], CoreJsonCurveType::P256, None);
        let good = rsa(modulus(2048));
        let keys = [rsa(modulus(1024)), ec.clone(), rsa(vec![]), good.clone()];
        let (kept, removed) = usable_keys(&keys);
        assert_eq!(kept, [ec, good]);
        assert_eq!((removed.too_small, removed.invalid), (1, 1));
    }

    #[test]
    fn only_registered_oauth_errors_are_named() {
        assert_eq!(standard_oauth_error("access_denied"), "access_denied");
        assert_eq!(standard_oauth_error("invalid_client"), "invalid_client");
        for text in ["", "ACCESS_DENIED", "access_denied ", "provider text"] {
            assert_eq!(standard_oauth_error(text), "other", "{text}");
        }
    }
}
