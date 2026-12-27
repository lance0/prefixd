use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

use super::{DefaultFlowSpecScope, VpnScopeConfig};
use crate::domain::MAX_NAME_LEN;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub pop: String,
    #[serde(default = "default_mode")]
    pub mode: OperationMode,
    pub http: HttpConfig,
    pub bgp: BgpConfig,
    pub guardrails: GuardrailsConfig,
    pub quotas: QuotasConfig,
    pub timers: TimersConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub safelist: SafelistConfig,
    #[serde(default)]
    pub shutdown: ShutdownConfig,
    #[serde(default)]
    pub alerting: crate::alerting::AlertingConfig,
    #[serde(default)]
    pub correlation: crate::correlation::CorrelationConfig,
    #[serde(default)]
    pub blackhole: BlackholeConfig,
    #[serde(default)]
    pub amplification: AmplificationConfig,
    #[serde(default)]
    pub scrubber: crate::scrubber::ScrubberConfig,
}

fn default_mode() -> OperationMode {
    OperationMode::DryRun
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[serde(rename_all = "kebab-case")]
#[sqlx(type_name = "TEXT", rename_all = "kebab-case")]
pub enum OperationMode {
    DryRun,
    Enforced,
}

impl OperationMode {
    /// Configuration spelling, also persisted as a mitigation's origin mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry-run",
            Self::Enforced => "enforced",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::DryRun, Self::Enforced]
            .into_iter()
            .find(|mode| mode.as_str() == value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpConfig {
    pub listen: String,
    pub auth: AuthConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// CORS allowed origin (e.g., "http://localhost:3000"). Omit when using a reverse proxy.
    #[serde(default)]
    pub cors_origin: Option<String>,
    /// Session cookie `Secure` attribute; see [`HttpConfig::secure_cookies`].
    #[serde(default)]
    pub secure_cookies: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: String,
    pub key_path: String,
    /// CA certificate for client verification (required for mTLS)
    pub ca_path: Option<String>,
}

impl TlsConfig {
    /// The HTTPS listener's rustls configuration, read from the configured
    /// files. Startup serves it; `prefixd --check` builds it to prove the files
    /// are readable and the key matches the certificate. Errors name the file,
    /// never key material.
    ///
    /// The policy is set here, not inherited from library features: TLS 1.3
    /// only, with `tls_provider`. mTLS adds a client certificate verifier and
    /// changes nothing else.
    pub fn server_config(&self, require_client_cert: bool) -> Result<rustls::ServerConfig> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::sync::Arc;
        let certificates = |field: &str, path: &str| -> Result<Vec<CertificateDer<'static>>> {
            CertificateDer::pem_file_iter(path)
                .and_then(|certificates| certificates.collect::<Result<Vec<_>, _>>())
                .map_err(|_| anyhow::anyhow!("cannot read http.tls.{field} {path}"))
        };
        let certs = certificates("cert_path", &self.cert_path)?;
        let key = PrivateKeyDer::from_pem_file(&self.key_path).map_err(|_| {
            anyhow::anyhow!(
                "cannot read a private key from http.tls.key_path {}",
                self.key_path
            )
        })?;
        let provider = tls_provider();
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?;
        if !require_client_cert {
            let mut config = builder.with_no_client_auth().with_single_cert(certs, key)?;
            // As axum-server's `RustlsConfig::from_pem_file`, which served this before.
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            return Ok(config);
        }
        let ca_path = self
            .ca_path
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("mTLS requires ca_path to be set"))?;
        let mut root_store = rustls::RootCertStore::empty();
        for cert in certificates("ca_path", ca_path)? {
            root_store.add(cert)?;
        }
        let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            provider,
        )
        .build()
        .map_err(|e| anyhow::anyhow!("failed to build client verifier: {}", e))?;
        Ok(builder
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(certs, key)?)
    }
}

/// prefixd's TLS 1.3 policy, for the HTTPS listener and the rustbgpd client:
/// aws-lc-rs with only the key exchange groups in `TLS_KX_GROUPS` and the
/// cipher suites in `TLS_CIPHER_SUITES`. Pair it with TLS 1.3 only.
pub(crate) fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: TLS_KX_GROUPS.to_vec(),
        cipher_suites: TLS_CIPHER_SUITES.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// Key exchange groups prefixd uses, in preference order: the X25519MLKEM768
/// and SecP256r1MLKEM768 hybrids, pure ML-KEM-1024 for peers following CNSA
/// 2.0, and P-384 as the only classical group. A TLS 1.3 server in rustls
/// picks the first group in the client's list that appears here, so the
/// client's order decides. Plain X25519 and P-256 are left out: the NSA's
/// December 2026 advisory flags elliptic curves other than P-384 and P-521,
/// and P-256 is under unconfirmed suspicion. The hybrids stay safe while
/// ML-KEM holds. A client whose key share is X25519 but that also offers P-384
/// connects after a HelloRetryRequest. The rustbgpd client offers these groups
/// in this order with a key share for X25519MLKEM768, so a server without it
/// answers with a HelloRetryRequest for P-384.
const TLS_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
    rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
];

/// The TLS 1.3 cipher suites prefixd uses: all three, including the
/// mandatory-to-implement AES-128-GCM. Listing them here keeps the policy
/// independent of provider defaults; the client's order decides among them.
const TLS_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
];

impl HttpConfig {
    /// Browsers usually reach prefixd through a TLS-terminating proxy, which the
    /// controller cannot see, so session cookies are `Secure` unless explicitly
    /// disabled or authentication is off without native TLS.
    pub fn secure_cookies(&self) -> bool {
        self.secure_cookies
            .unwrap_or(self.tls.is_some() || self.auth.mode != AuthMode::None)
    }

    /// mTLS authorization trusts the native listener to verify client certificates.
    pub(crate) fn validate_auth_transport(&self) -> crate::error::Result<()> {
        if let Some(oidc) = &self.auth.oidc {
            let error = if self.auth.mode != AuthMode::Credentials {
                Some("http.auth.oidc requires http.auth.mode: credentials")
            } else if !self.secure_cookies() {
                Some(
                    "http.auth.oidc requires secure session cookies; remove http.secure_cookies: false",
                )
            } else {
                oidc.error()
            };
            if let Some(error) = error {
                return Err(crate::error::PrefixdError::Config(error.into()));
            }
        }
        if self.auth.mode != AuthMode::Mtls {
            return Ok(());
        }
        let tls = self.tls.as_ref().ok_or_else(|| {
            crate::error::PrefixdError::Config("auth.mode=mtls requires native http.tls".into())
        })?;
        for (field, path) in [
            ("cert_path", Some(tls.cert_path.as_str())),
            ("key_path", Some(tls.key_path.as_str())),
            ("ca_path", tls.ca_path.as_deref()),
        ] {
            if path.is_none_or(|path| path.trim().is_empty()) {
                return Err(crate::error::PrefixdError::Config(format!(
                    "auth.mode=mtls requires nonempty http.tls.{field}"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub mode: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcConfig>,
}

/// Directory sign-in through one OpenID Connect issuer (ADR 035).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    /// HTTPS URL, equal to the issuer's `iss` byte for byte.
    pub issuer: String,
    pub client_id: String,
    /// Name of the environment variable that holds the client secret.
    pub client_secret_env: String,
    pub redirect_uri: String,
    /// `openid` and `profile` are always requested.
    #[serde(default)]
    pub extra_scopes: Vec<String>,
    /// Top-level ID token claim that holds an array of strings.
    pub role_claim: String,
    pub role_mappings: std::collections::BTreeMap<String, crate::domain::OperatorRole>,
    /// How long one sign-in lasts. Activity never extends it, and the ID
    /// token's own expiry does not affect it.
    #[serde(default = "default_max_session_seconds")]
    pub max_session_seconds: u32,
}

fn default_max_session_seconds() -> u32 {
    8 * 60 * 60
}

impl OidcConfig {
    /// The first invalid setting, named without its value.
    fn error(&self) -> Option<&'static str> {
        let https = |value: &str| {
            reqwest::Url::parse(value).is_ok_and(|url| {
                url.scheme() == "https"
                    && url.host().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
        };
        // The issuer gets the configured text, and the browser follows it as
        // parsed, so check both. Parsing removes tabs and resolves dots.
        let callback = |value: &str| {
            let path = crate::auth::oidc::CALLBACK_PATH;
            value.ends_with(path)
                && reqwest::Url::parse(value).is_ok_and(|url| url.path().ends_with(path))
        };
        let variable = |name: &str| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if self.issuer.contains('\0') {
            Some("http.auth.oidc.issuer must not contain a NUL character")
        } else if !https(&self.issuer) || self.issuer.len() > 1024 {
            Some(
                "http.auth.oidc.issuer must be an HTTPS URL of at most 1024 bytes, without credentials, a query or a fragment",
            )
        } else if self.client_id.trim().is_empty() {
            Some("http.auth.oidc.client_id must not be empty")
        } else if !variable(&self.client_secret_env) {
            Some(
                "http.auth.oidc.client_secret_env must name an environment variable (letters, digits and underscores)",
            )
        } else if !https(&self.redirect_uri) || !callback(&self.redirect_uri) {
            Some(
                "http.auth.oidc.redirect_uri must be an HTTPS URL without credentials, a query or a fragment, and its path must end exactly in /v1/auth/oidc/callback",
            )
        } else if self.role_claim.trim().is_empty() {
            Some("http.auth.oidc.role_claim must not be empty")
        } else if self.role_mappings.is_empty()
            || self
                .role_mappings
                .keys()
                .any(|value| value.trim().is_empty())
        {
            Some("http.auth.oidc.role_mappings needs at least one entry and no empty claim value")
        } else if !(300..=86_400).contains(&self.max_session_seconds) {
            Some("http.auth.oidc.max_session_seconds must be from 300 to 86400")
        } else {
            None
        }
    }

    /// The client secret. The error names the key and variable, never a value.
    pub(crate) fn client_secret(&self) -> crate::error::Result<crate::domain::SecretString> {
        std::env::var(&self.client_secret_env)
            .ok()
            .filter(|secret| !secret.trim().is_empty())
            .map(Into::into)
            .ok_or_else(|| {
                crate::error::PrefixdError::Config(format!(
                    "http.auth.oidc.client_secret_env names environment variable '{}', which is not set, empty or not UTF-8",
                    self.client_secret_env
                ))
            })
    }

    /// Binds pending sign-ins and grants to the whole block, so a field added
    /// later is covered. It includes the secret variable's name, not its value.
    pub(crate) fn config_hash(&self) -> crate::domain::Sha256Hash {
        use sha2::{Digest, Sha256};
        let config = serde_json::to_vec(self).expect("OIDC configuration is serializable");
        Sha256::digest(config).into()
    }
}

impl From<AuthMode> for AuthConfig {
    fn from(mode: AuthMode) -> Self {
        Self { mode, oidc: None }
    }
}

/// The controller no longer reads this variable; `prefixdctl` reads
/// `PREFIXD_TOKEN` instead.
pub const REMOVED_TOKEN_ENV: &str = "PREFIXD_API_TOKEN";

/// Warn, naming only the variable, when the removed shared-token variable is
/// still set. Refusing would crash-loop the controller over a stale variable
/// and drop leased mitigations.
pub fn warn_removed_token_env() -> bool {
    let set = std::env::var_os(REMOVED_TOKEN_ENV).is_some();
    if set {
        tracing::warn!(
            env_var = REMOVED_TOKEN_ENV,
            "the shared bearer token was removed and this variable is ignored; remove it from the controller's environment and use API tokens (see docs/how-to/upgrading.md#source-bound-ingest-tokens)"
        );
    }
    set
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// Mutual TLS - client certificates required
    Mtls,
    /// Operator sessions and API tokens (`Authorization: Bearer prefixd_...`)
    Credentials,
    /// No authentication (development only)
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    #[serde(default = "default_events_per_second")]
    pub events_per_second: u32,
    #[serde(default = "default_burst")]
    pub burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            events_per_second: default_events_per_second(),
            burst: default_burst(),
        }
    }
}

fn default_events_per_second() -> u32 {
    100
}
fn default_burst() -> u32 {
    500
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "BgpConfigInput")]
pub struct BgpConfig {
    pub mode: BgpMode,
    pub gobgp_grpc: String,
    pub rustbgpd: Option<RustBgpdConfig>,
    pub local_asn: u32,
    pub router_id: String,
    pub neighbors: Vec<BgpNeighbor>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vpn_scopes: BTreeMap<String, VpnScopeConfig>,
    #[serde(skip_serializing_if = "DefaultFlowSpecScope::is_global")]
    pub default_scope: DefaultFlowSpecScope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BgpConfigInput {
    #[serde(default, rename = "backend", alias = "mode")]
    mode: Option<BgpMode>,
    #[serde(default)]
    gobgp_grpc: String,
    #[serde(default)]
    rustbgpd: Option<RustBgpdConfig>,
    local_asn: u32,
    router_id: String,
    #[serde(default)]
    neighbors: Vec<BgpNeighbor>,
    #[serde(default)]
    vpn_scopes: BTreeMap<String, VpnScopeConfig>,
    #[serde(default)]
    default_scope: DefaultFlowSpecScope,
}

impl TryFrom<BgpConfigInput> for BgpConfig {
    type Error = String;

    /// An unset backend never moves a configured speaker. v0.19.1 defaulted to
    /// GoBGP and required `gobgp_grpc`, so that endpoint needs an explicit backend.
    fn try_from(input: BgpConfigInput) -> std::result::Result<Self, Self::Error> {
        let mode = match (input.mode, input.gobgp_grpc.is_empty()) {
            (Some(mode), _) => mode,
            (None, false) => {
                return Err(
                    "bgp.backend is required when bgp.gobgp_grpc is set; add bgp.backend: gobgp to keep the GoBGP speaker".into(),
                );
            }
            (None, true) => BgpMode::Rustbgpd,
        };
        let config = Self {
            mode,
            gobgp_grpc: input.gobgp_grpc,
            rustbgpd: input.rustbgpd,
            local_asn: input.local_asn,
            router_id: input.router_id,
            neighbors: input.neighbors,
            vpn_scopes: input.vpn_scopes,
            default_scope: input.default_scope,
        };
        config
            .validate_vpn_scopes()
            .map_err(|error| error.to_string())?;
        Ok(config)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BgpMode {
    Sidecar,
    Gobgp,
    Rustbgpd,
    Mock,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RustBgpdConfig {
    pub endpoint: String,
    #[serde(default)]
    pub bearer_token_env: String,
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub client_cert_path: Option<String>,
    #[serde(default)]
    pub client_key_path: Option<String>,
    /// Add new enforced FlowSpec rules under the controller's injection lease
    /// (rustbgpd 0.88.0 or later), with `blackhole.lease_seconds`.
    #[serde(default)]
    pub leased_flowspec: bool,
}

impl RustBgpdConfig {
    /// Lexical identity survives socket recreation; never resolve a socket symlink.
    pub fn unix_socket_path(&self) -> Result<Option<std::path::PathBuf>> {
        if !self.endpoint.starts_with("unix:") {
            return Ok(None);
        }
        let path = self
            .endpoint
            .strip_prefix("unix://")
            .ok_or_else(|| anyhow::anyhow!("invalid rustbgpd Unix endpoint"))?;
        anyhow::ensure!(
            path.starts_with('/')
                && !path.contains(['@', '?', '#', '%', '\\', '\0'])
                && !path.chars().any(|c| c.is_whitespace() || c.is_control()),
            "invalid rustbgpd Unix endpoint"
        );
        let mut normalized = std::path::PathBuf::new();
        for component in std::path::Path::new(path).components() {
            match component {
                std::path::Component::RootDir | std::path::Component::Normal(_) => {
                    normalized.push(component.as_os_str())
                }
                std::path::Component::CurDir => {}
                _ => anyhow::bail!("invalid rustbgpd Unix endpoint"),
            }
        }
        anyhow::ensure!(
            normalized.file_name().is_some(),
            "invalid rustbgpd Unix endpoint"
        );
        Ok(Some(normalized))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpNeighbor {
    pub name: String,
    pub address: String,
    pub peer_asn: u32,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub afi_safi: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailsConfig {
    #[serde(default = "default_true")]
    pub require_ttl: bool,
    /// Optional total ordinary FlowSpec lifetime, measured from original creation.
    #[serde(default)]
    pub max_lifetime_seconds: Option<u32>,
    #[serde(default = "default_32")]
    pub dst_prefix_minlen: u8,
    #[serde(default = "default_32")]
    pub dst_prefix_maxlen: u8,
    /// Minimum prefix length for IPv6 (default: 128)
    #[serde(default)]
    pub dst_prefix_minlen_v6: Option<u8>,
    /// Maximum prefix length for IPv6 (default: 128)
    #[serde(default)]
    pub dst_prefix_maxlen_v6: Option<u8>,
    /// Cap on each port list (destination and source) separately. The default,
    /// 5, fits FRR's per-component limit and is below the rustbgpd encoder's
    /// per-list cap of 8.
    #[serde(default = "default_max_ports")]
    pub max_ports: usize,
    /// Admits rules with an explicit source CIDR in the destination's address family.
    #[serde(default)]
    pub allow_src_prefix_match: bool,
    /// Admits rules with a TCP flags match.
    #[serde(default)]
    pub allow_tcp_flags_match: bool,
    /// Admits manual rules with an ICMP type and/or code match.
    #[serde(default)]
    pub allow_icmp_type_code_match: bool,
    /// Admits rules with a non-first fragment match.
    #[serde(default)]
    pub allow_fragment_match: bool,
    /// Admits rules with a packet-length match.
    #[serde(default)]
    pub allow_packet_length_match: bool,
    /// Admits automatic FlowSpec rules whose destination is a CIDR rather than
    /// a host. The detector source must also appear in
    /// `detector_prefix_sources`.
    #[serde(default)]
    pub allow_detector_prefix: bool,
    /// Event `source` labels allowed to submit a prefix destination. This
    /// filters a caller-supplied label; it does not authenticate a detector,
    /// so every authorized ingestion caller is trusted to supply it. Empty
    /// refuses all prefix events even when `allow_detector_prefix` is true.
    #[serde(default)]
    pub detector_prefix_sources: Vec<String>,
}

impl GuardrailsConfig {
    /// A rustbgpd `max_ports` above the encoder's per-list cap would save intent
    /// the encoder never announces. GoBGP has no per-list cap.
    pub fn validate_for_backend(&self, backend: BgpMode) -> Result<()> {
        anyhow::ensure!(
            self.max_lifetime_seconds != Some(0),
            "guardrails.max_lifetime_seconds must be nonzero when configured"
        );
        let cap = crate::bgp::RUSTBGPD_MAX_PORTS_PER_LIST;
        anyhow::ensure!(
            backend != BgpMode::Rustbgpd || self.max_ports <= cap,
            "guardrails.max_ports is {} but the rustbgpd backend encodes at most {cap} ports per list; set guardrails.max_ports to {cap} or less",
            self.max_ports
        );
        if self.allow_detector_prefix {
            anyhow::ensure!(
                !self.detector_prefix_sources.is_empty(),
                "guardrails.allow_detector_prefix requires at least one guardrails.detector_prefix_sources entry"
            );
            anyhow::ensure!(
                self.detector_prefix_sources
                    .iter()
                    .all(|source| !source.trim().is_empty() && source.len() <= 1024),
                "guardrails.detector_prefix_sources entries must be nonempty and at most 1024 bytes"
            );
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}
fn default_32() -> u8 {
    32
}
/// FRR 10.7.1 resets the session on a FlowSpec component with more than five
/// values, so the default stays below the rustbgpd encoder's per-list cap.
pub(crate) fn default_max_ports() -> usize {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotasConfig {
    /// Admission-only source quota copied from a resolved VPN scope.
    #[serde(skip)]
    #[doc(hidden)]
    pub source_only_limit: Option<u32>,
    #[serde(default = "default_max_per_customer")]
    pub max_active_per_customer: u32,
    #[serde(default = "default_max_per_pop")]
    pub max_active_per_pop: u32,
    #[serde(default = "default_max_global")]
    pub max_active_global: u32,
    #[serde(default = "default_max_new_per_minute")]
    pub max_new_per_minute: u32,
    #[serde(default = "default_max_per_peer")]
    pub max_announcements_per_peer: u32,
    /// Separate active budget for detector prefix rules. Host rules use the
    /// ordinary customer/POP/global quotas.
    #[serde(default = "default_max_prefix_per_customer")]
    pub max_active_prefix_per_customer: u32,
}

fn default_max_per_customer() -> u32 {
    20
}
fn default_max_per_pop() -> u32 {
    200
}
fn default_max_global() -> u32 {
    500
}
fn default_max_new_per_minute() -> u32 {
    30
}
fn default_max_per_peer() -> u32 {
    100
}
fn default_max_prefix_per_customer() -> u32 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimersConfig {
    #[serde(default = "default_ttl")]
    pub default_ttl_seconds: u32,
    #[serde(default = "default_min_ttl")]
    pub min_ttl_seconds: u32,
    #[serde(default = "default_max_ttl")]
    pub max_ttl_seconds: u32,
    #[serde(default = "default_reconciliation_interval")]
    pub reconciliation_interval_seconds: u32,
    /// Global detector-unban hold in seconds (ADR 036), restart-only. `0` is off.
    #[serde(default)]
    pub unban_hold_seconds: u32,
    /// How long an attack without an end counts as open (ADR 045), restart-only.
    #[serde(default)]
    pub open_attack_max_age_seconds: OpenAttackMaxAge,
}

/// Renewal uses the installed action's age. The attack closes at the longer age.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct OpenAttackMaxAge {
    pub police: u32,
    pub discard: u32,
}

impl Default for OpenAttackMaxAge {
    fn default() -> Self {
        Self {
            police: 21_600,
            discard: 3_600,
        }
    }
}

fn default_ttl() -> u32 {
    120
}
fn default_min_ttl() -> u32 {
    30
}
fn default_max_ttl() -> u32 {
    1800
}
fn default_reconciliation_interval() -> u32 {
    30
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct StorageConfig {
    /// PostgreSQL connection string (e.g., "postgres://user:pass@localhost/prefixd").
    /// Optional when `DATABASE_URL` is set, which takes precedence.
    #[serde(default)]
    pub connection_string: String,
}

impl std::fmt::Debug for StorageConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageConfig").finish_non_exhaustive()
    }
}

impl StorageConfig {
    /// `DATABASE_URL` when set and nonempty, else `connection_string`. Refuses
    /// a missing or malformed URL without repeating it, since it can hold a
    /// password.
    pub fn database_url(&self) -> Result<String> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| self.connection_string.clone());
        anyhow::ensure!(
            !url.is_empty(),
            "set DATABASE_URL or storage.connection_string"
        );
        <sqlx::postgres::PgConnectOptions as std::str::FromStr>::from_str(&url).map_err(|_| {
            anyhow::anyhow!(
                "the database URL from DATABASE_URL or storage.connection_string is not a valid PostgreSQL URL"
            )
        })?;
        Ok(url)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    #[serde(default = "default_log_format")]
    pub log_format: LogFormat,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_log_format() -> LogFormat {
    LogFormat::Json
}
fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SafelistConfig {
    #[serde(default)]
    pub prefixes: Vec<String>,
}

/// Remotely triggered blackhole host routes (ADR 027). Off by default; every
/// key is validated at load whether or not the feature is enabled.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlackholeConfig {
    pub enabled: bool,
    /// Discard next hop for IPv4 victims.
    pub next_hop_ipv4: Option<std::net::IpAddr>,
    /// Discard next hop for IPv6 victims.
    pub next_hop_ipv6: Option<std::net::IpAddr>,
    /// Standard communities (`ASN:value`) added to BLACKHOLE (65535:666).
    pub communities: Vec<String>,
    /// Large communities (`global:local1:local2`).
    pub large_communities: Vec<String>,
    /// Bounds manual requests and extensions; a nonzero TTL is always required.
    pub max_ttl_seconds: u32,
    /// Active blackholes at this POP, separate from FlowSpec active quotas.
    pub max_active_per_pop: u32,
    /// Active blackholes across all POPs sharing the database.
    pub max_active_global: u32,
    /// Event `source` values allowed to trigger a blackhole playbook step. Empty
    /// refuses every detector; a routing guard, not authorization.
    pub detector_sources: Vec<String>,
    /// Inject new enforced blackholes through the owner-scoped rustbgpd
    /// injection lease (rustbgpd 0.88.0 or later); startup refuses it otherwise.
    pub leased: bool,
    /// Owner lease length in seconds, 5..=3600 (rustbgpd ADR-0141).
    pub lease_seconds: u32,
    /// Transit providers an Admin may select for one blackhole (ADR 029).
    pub upstreams: Vec<UpstreamConfig>,
}

/// The name is in every row, answer and log line of a blackhole with this provider.
const MAX_UPSTREAM_NAME_BYTES: usize = 64;

/// One provider behind the operator's edge router (ADR 029).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub name: String,
    /// Internal large community (`global:local1:local2`) that the edge router
    /// matches to pass the route to this provider.
    pub marker: String,
    /// Networks for which the provider agreed to accept blackholes.
    pub prefixes: Vec<ipnet::IpNet>,
    /// Speaker peers that carry the route to this provider.
    pub edge_routers: Vec<std::net::IpAddr>,
    /// Date of the last practice test per family; absent means never tested.
    #[serde(default)]
    pub tested_ipv4: Option<jiff::civil::Date>,
    #[serde(default)]
    pub tested_ipv6: Option<jiff::civil::Date>,
}

impl UpstreamConfig {
    /// Whether a practice test is recorded for the victim's address family.
    /// The other family's date does not count.
    pub fn is_tested(&self, victim: std::net::IpAddr) -> bool {
        match victim {
            std::net::IpAddr::V4(_) => self.tested_ipv4,
            std::net::IpAddr::V6(_) => self.tested_ipv6,
        }
        .is_some()
    }
}

impl Default for BlackholeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            next_hop_ipv4: None,
            next_hop_ipv6: None,
            communities: Vec::new(),
            large_communities: Vec::new(),
            max_ttl_seconds: 3600,
            max_active_per_pop: 10,
            max_active_global: 50,
            detector_sources: Vec::new(),
            leased: false,
            lease_seconds: 60,
            upstreams: Vec::new(),
        }
    }
}

/// Configured entries per blackhole community list. With both lists full and
/// BLACKHOLE added, the worst-case UPDATE a peer receives is 772 octets, inside
/// the 4,096-octet base BGP message with room left for export policy. The
/// arithmetic is in the configuration reference.
pub const MAX_BLACKHOLE_COMMUNITIES: usize = 64;
pub const MAX_BLACKHOLE_LARGE_COMMUNITIES: usize = 32;
/// The longest a blackhole with providers may last, whatever `max_ttl_seconds`
/// says (ADR 029).
pub const MAX_UPSTREAM_TTL_SECONDS: u32 = 3600;

/// RFC 1997 communities that can stop the route from reaching the router.
const REJECTED_BLACKHOLE_COMMUNITIES: [(u32, &str); 3] = [
    (0xFFFF_FF01, "NO_EXPORT"),
    (0xFFFF_FF02, "NO_ADVERTISE"),
    (0xFFFF_FF03, "NO_EXPORT_SUBCONFED"),
];

impl BlackholeConfig {
    /// Configured standard communities; BLACKHOLE is added by `BlackholeRoute`.
    pub fn parsed_communities(&self) -> crate::error::Result<Vec<u32>> {
        self.communities
            .iter()
            .map(|text| {
                let value = match parse_community_parts::<u16, 2>(text) {
                    Some([high, low]) => (u32::from(high) << 16) | u32::from(low),
                    None => {
                        return Err(blackhole_config_error(format!(
                            "communities entry {text:?} must be ASN:value with each part 0-65535"
                        )));
                    }
                };
                match REJECTED_BLACKHOLE_COMMUNITIES
                    .iter()
                    .find(|(rejected, _)| *rejected == value)
                {
                    Some((_, name)) => Err(blackhole_config_error(format!(
                        "communities must not include {name} ({text}); scope the route in router import or speaker export policy"
                    ))),
                    None => Ok(value),
                }
            })
            .collect()
    }

    pub fn parsed_large_communities(&self) -> crate::error::Result<Vec<[u32; 3]>> {
        self.large_communities
            .iter()
            .map(|text| {
                parse_community_parts::<u32, 3>(text).ok_or_else(|| {
                    blackhole_config_error(format!(
                        "large_communities entry {text:?} must be global:local1:local2 with each part 0-4294967295"
                    ))
                })
            })
            .collect()
    }

    /// The configured discard next hop for the victim's family.
    pub fn next_hop_for(&self, victim: std::net::IpAddr) -> Option<std::net::IpAddr> {
        if victim.is_ipv4() {
            self.next_hop_ipv4
        } else {
            self.next_hop_ipv6
        }
    }

    /// Static checks; the speaker capability and safelist are checked at startup
    /// by `guardrails::check_blackhole_startup`.
    pub fn validate(&self) -> crate::error::Result<()> {
        for (key, count, limit) in [
            (
                "communities",
                self.communities.len(),
                MAX_BLACKHOLE_COMMUNITIES,
            ),
            (
                "large_communities",
                self.large_communities.len(),
                MAX_BLACKHOLE_LARGE_COMMUNITIES,
            ),
        ] {
            if count > limit {
                return Err(blackhole_config_error(format!(
                    "{key} has {count} entries; the maximum is {limit}, which leaves room in one BGP UPDATE for export policy"
                )));
            }
        }
        let communities = self.parsed_communities()?;
        let large_communities = self.parsed_large_communities()?;
        for (key, next_hop, ipv4) in [
            ("next_hop_ipv4", self.next_hop_ipv4, true),
            ("next_hop_ipv6", self.next_hop_ipv6, false),
        ] {
            let Some(next_hop) = next_hop else { continue };
            if next_hop.is_ipv4() != ipv4 {
                return Err(blackhole_config_error(format!(
                    "{key} must be an IPv{} address, got {next_hop}",
                    if ipv4 { 4 } else { 6 }
                )));
            }
            // The route constructor is the single definition of a usable next hop.
            crate::bgp::BlackholeRoute::new(
                ipnet::IpNet::from(next_hop),
                next_hop,
                communities.clone(),
                large_communities.clone(),
            )
            .map_err(|_| {
                blackhole_config_error(format!(
                    "{key} must be a nonzero unicast address, got {next_hop}"
                ))
            })?;
        }
        if self.max_ttl_seconds == 0 {
            return Err(blackhole_config_error(
                "max_ttl_seconds must be nonzero".into(),
            ));
        }
        if !(5..=3600).contains(&self.lease_seconds) {
            return Err(blackhole_config_error(format!(
                "lease_seconds must be 5..=3600, got {}",
                self.lease_seconds
            )));
        }
        if self.detector_sources.iter().any(|source| source.is_empty()) {
            return Err(blackhole_config_error(
                "detector_sources entries must be nonempty".into(),
            ));
        }
        if self.enabled && self.next_hop_ipv4.is_none() && self.next_hop_ipv6.is_none() {
            return Err(blackhole_config_error(
                "enabled requires next_hop_ipv4 or next_hop_ipv6".into(),
            ));
        }
        self.validate_upstreams(&large_communities)
    }

    /// Provider prefixes that overlap nothing in the inventory, so no victim can
    /// use them. A warning: the inventory reloads without a restart, and the next
    /// start must not fail on a customer removed since (ADR 029).
    pub fn inventory_warnings(&self, inventory: &crate::config::Inventory) -> Vec<String> {
        let overlaps = |prefix: &ipnet::IpNet| {
            inventory.customers.iter().any(|customer| {
                customer.prefixes.iter().any(|owned| {
                    owned
                        .parse::<ipnet::IpNet>()
                        .is_ok_and(|owned| owned.contains(prefix) || prefix.contains(&owned))
                }) || customer
                    .services
                    .iter()
                    .flat_map(|service| &service.assets)
                    .any(|asset| {
                        asset
                            .ip
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| prefix.contains(&ip))
                    })
            })
        };
        self.upstreams
            .iter()
            .flat_map(|upstream| upstream.prefixes.iter().map(move |prefix| (upstream, prefix)))
            .filter(|(_, prefix)| !overlaps(prefix))
            .map(|(upstream, prefix)| {
                format!(
                    "blackhole.upstreams: provider {}: prefix {prefix} overlaps no inventory prefix or asset",
                    upstream.name
                )
            })
            .collect()
    }

    /// Provider entries (ADR 029). Errors name a provider, never its marker.
    /// The speaker lease check needs more than this section and is in
    /// [`Settings::validate_for_load`].
    fn validate_upstreams(&self, large_communities: &[[u32; 3]]) -> crate::error::Result<()> {
        if self.upstreams.is_empty() {
            return Ok(());
        }
        let refuse = |message: String| Err(blackhole_config_error(format!("upstreams{message}")));
        if !(self.enabled && self.leased) {
            return refuse(" requires blackhole.enabled and blackhole.leased".into());
        }
        let total = self.large_communities.len() + self.upstreams.len();
        if total > MAX_BLACKHOLE_LARGE_COMMUNITIES {
            return refuse(format!(
                ": {} large_communities and {} provider markers are {total} entries; the maximum is {MAX_BLACKHOLE_LARGE_COMMUNITIES} together",
                self.large_communities.len(),
                self.upstreams.len()
            ));
        }
        let mut names = std::collections::HashSet::new();
        let mut markers = std::collections::HashMap::new();
        for (index, upstream) in self.upstreams.iter().enumerate() {
            let name = upstream.name.as_str();
            if name.is_empty()
                || name.len() > MAX_UPSTREAM_NAME_BYTES
                || name.trim() != name
                || name.chars().any(char::is_control)
            {
                return refuse(format!(
                    "[{index}].name must have 1 to {MAX_UPSTREAM_NAME_BYTES} bytes, without surrounding spaces or control characters"
                ));
            }
            if !names.insert(name) {
                return refuse(format!(" lists provider {name} twice"));
            }
            let Some(marker) = parse_community_parts::<u32, 3>(&upstream.marker) else {
                return refuse(format!(
                    ": provider {name}: marker must be global:local1:local2 with each part 0-4294967295"
                ));
            };
            if large_communities.contains(&marker) {
                return refuse(format!(
                    ": provider {name}: marker is also in large_communities, so every blackhole would carry it"
                ));
            }
            if let Some(other) = markers.insert(marker, name) {
                return refuse(format!(
                    ": providers {other} and {name} have the same marker"
                ));
            }
            if upstream.prefixes.is_empty() || upstream.edge_routers.is_empty() {
                return refuse(format!(
                    ": provider {name} needs at least one entry in prefixes and in edge_routers"
                ));
            }
            let mut prefixes = std::collections::HashSet::new();
            for prefix in &upstream.prefixes {
                if let Err(message) = crate::domain::refuse_ipv4_mapped(prefix) {
                    return refuse(format!(": provider {name}: {message}"));
                }
                let network = prefix.trunc();
                if *prefix != network {
                    return refuse(format!(
                        ": provider {name}: prefix {prefix} has host bits set; its network is {network}"
                    ));
                }
                if !prefixes.insert(network) {
                    return refuse(format!(": provider {name} lists prefix {prefix} twice"));
                }
            }
            let mut routers = std::collections::HashSet::new();
            for router in &upstream.edge_routers {
                let canonical = router.to_canonical();
                if *router != canonical {
                    return refuse(format!(
                        ": provider {name}: edge router {router} is an IPv4-mapped address; use {canonical}"
                    ));
                }
                if !routers.insert(*router) {
                    return refuse(format!(
                        ": provider {name} lists edge router {router} twice"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// UDP reflection handling (ADR 028): which event source ports policy may match.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AmplificationConfig {
    /// Minimum share of sampled UDP packets for a source port to count, where a
    /// detector adapter has samples.
    pub min_src_port_share: f64,
    /// Reflector ports policy may match. Absent means the built-in default;
    /// an explicit empty list disables event-derived source ports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reflector_ports: Option<Vec<ReflectorPort>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectorPort {
    pub port: u16,
    pub name: String,
}

/// The built-in reflector-port library. Each entry is cited in ADR 028; changes
/// are release notes. 53 drops a victim's replies from external resolvers.
pub const DEFAULT_REFLECTOR_PORTS: [(u16, &str); 20] = [
    (17, "qotd"),
    (19, "chargen"),
    (53, "dns"),
    (111, "portmap"),
    (123, "ntp"),
    (137, "netbios-ns"),
    (161, "snmp"),
    (389, "cldap"),
    (427, "slp"),
    (520, "ripv1"),
    (1434, "ms-sql-resolution"),
    (1900, "ssdp"),
    (3283, "apple-remote-desktop"),
    (3702, "ws-discovery"),
    (5353, "mdns"),
    (5683, "coap"),
    (10001, "ubiquiti-discovery"),
    (11211, "memcached"),
    (33848, "jenkins-discovery"),
    (37810, "dvr-dhcpdiscover"),
];

impl Default for AmplificationConfig {
    fn default() -> Self {
        Self {
            min_src_port_share: 0.2,
            reflector_ports: None,
        }
    }
}

impl AmplificationConfig {
    /// The effective library: configured ports, or the built-in default when absent.
    pub fn library_ports(&self) -> Vec<u16> {
        match &self.reflector_ports {
            Some(ports) => ports.iter().map(|entry| entry.port).collect(),
            None => DEFAULT_REFLECTOR_PORTS
                .iter()
                .map(|(port, _)| *port)
                .collect(),
        }
    }

    pub fn validate(&self) -> crate::error::Result<()> {
        let error = |message: String| {
            Err(crate::error::PrefixdError::Config(format!(
                "amplification.{message}"
            )))
        };
        if !(self.min_src_port_share > 0.0 && self.min_src_port_share <= 1.0) {
            return error(format!(
                "min_src_port_share must be above 0 and at most 1, got {}",
                self.min_src_port_share
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for entry in self.reflector_ports.iter().flatten() {
            if entry.port == 0 {
                return error(format!("reflector_ports: {} has port 0", entry.name));
            }
            if !seen.insert(entry.port) {
                return error(format!(
                    "reflector_ports: port {} is listed twice",
                    entry.port
                ));
            }
        }
        Ok(())
    }
}

fn blackhole_config_error(message: String) -> crate::error::PrefixdError {
    crate::error::PrefixdError::Config(format!("blackhole.{message}"))
}

/// Exactly `N` colon-separated decimal parts, each parsed as `T`.
pub(crate) fn parse_community_parts<T: std::str::FromStr + Copy + Default, const N: usize>(
    text: &str,
) -> Option<[T; N]> {
    let mut parts = [T::default(); N];
    let mut fields = text.split(':');
    for part in &mut parts {
        let field = fields.next()?;
        if field.is_empty() || !field.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *part = field.parse().ok()?;
    }
    fields.next().is_none().then_some(parts)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShutdownConfig {
    #[serde(default = "default_drain_timeout")]
    pub drain_timeout_seconds: u32,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            drain_timeout_seconds: default_drain_timeout(),
        }
    }
}

fn default_drain_timeout() -> u32 {
    30
}

/// Removed keys and the release that removed each. Settings fail to load while
/// any is present, at startup, on reload and in `prefixd --check`. Any other
/// unknown key keeps its section's existing behavior.
pub const REMOVED_KEYS: &[(&str, &str)] = &[
    ("escalation", "0.20.0"),
    ("http.auth.ldap", "0.20.0"),
    ("http.auth.radius", "0.20.0"),
    ("timers.correlation_window_seconds", "0.20.0"),
    ("observability.audit_log_path", "0.20.0"),
    ("observability.metrics_listen", "0.20.0"),
    ("shutdown.preserve_announcements", "0.20.0"),
    ("http.auth.bearer_token_env", TOKENS_RELEASE),
    ("timers.quiet_period_after_withdraw_seconds", "0.30.0"),
];

/// The release that replaced the shared bearer token with API tokens. It must
/// match the version this change ships in; check it when cutting the release.
pub const TOKENS_RELEASE: &str = "0.28.0";

impl Settings {
    /// The lease shared by blackholes and FlowSpec, if either uses it.
    pub fn injection_lease_seconds(&self) -> Option<u32> {
        let leased_flowspec = self
            .bgp
            .rustbgpd
            .as_ref()
            .is_some_and(|bgp| bgp.leased_flowspec);
        ((self.blackhole.enabled && self.blackhole.leased) || leased_flowspec)
            .then_some(self.blackhole.lease_seconds)
    }
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        Ok(Self::load_with_unknown_keys(path)?.0)
    }

    /// [`Settings::load`], also returning the keys the document contains but
    /// this release ignores. Startup warns about each of them.
    pub fn load_with_unknown_keys<P: AsRef<Path>>(path: P) -> Result<(Self, Vec<String>)> {
        let (settings, unknown_keys) = Self::from_yaml(&std::fs::read_to_string(path)?)?;
        let errors = settings.validate_errors();
        anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok((settings, unknown_keys))
    }

    /// Parse a `prefixd.yaml` document and collect its unknown keys. The
    /// cross-checks are separate ([`Settings::validate_errors`]) so
    /// `--check` can report every error instead of the first.
    pub fn from_yaml(content: &str) -> Result<(Self, Vec<String>)> {
        let parsed = crate::config::parse_secret_yaml(content);
        reject_removed_keys(
            content,
            parsed.as_ref().map_or(&[], |(_, keys)| keys.as_slice()),
        )?;
        let (settings, mut unknown_keys) = parsed?;
        // Alert destinations and webhook adapter `auth` and `transforms` are
        // internally tagged, so serde_ignored cannot see inside them; their
        // modules check them.
        #[derive(Deserialize)]
        struct TaggedSections {
            #[serde(default)]
            alerting: Option<crate::alerting::DestinationKeys>,
            #[serde(default)]
            correlation: Option<crate::correlation::webhook::AdapterKeys>,
        }
        if let Ok(probe) = crate::config::parse_yaml::<TaggedSections>(content) {
            let alerting_keys = probe.alerting.unwrap_or_default();
            let refused = alerting_keys.refused_api_keys("alerting.");
            anyhow::ensure!(refused.is_empty(), "{}", refused.join("; "));
            let alerting = alerting_keys.unknown();
            let correlation = probe.correlation.unwrap_or_default().unknown();
            unknown_keys.extend(alerting.into_iter().map(|key| format!("alerting.{key}")));
            unknown_keys.extend(
                correlation
                    .into_iter()
                    .map(|key| format!("correlation.{key}")),
            );
        }
        Ok((settings, unknown_keys))
    }

    /// The `prefixd.yaml` inputs of the correlation refusals (ADR 034 §5).
    pub fn ingest_authorization(&self) -> crate::correlation::IngestAuthorization<'_> {
        crate::correlation::IngestAuthorization {
            auth_mode: self.http.auth.mode,
            detector_sources: &self.blackhole.detector_sources,
            prefix_sources: &self.guardrails.detector_prefix_sources,
        }
    }

    /// Every cross-check startup runs before it connects, in startup order.
    /// Each message names the key it refuses and never a value.
    pub fn validate_errors(&self) -> Vec<String> {
        self.validate_for_load(true, true)
    }

    pub(crate) fn validate_for_load(
        &self,
        inline_alerting: bool,
        inline_correlation: bool,
    ) -> Vec<String> {
        let mut errors = Vec::new();
        if self.pop.contains('\0') {
            errors.push("pop must not contain a NUL character".to_string());
        }
        if self.pop.len() > MAX_NAME_LEN {
            errors.push(format!(
                "pop exceeds maximum length of {MAX_NAME_LEN} bytes"
            ));
        }
        // Alerting reports in the alerting editor's form, under its section.
        match serde_json::to_value(self) {
            Ok(mut document) => {
                if let Some(object) = document.as_object_mut() {
                    object.remove("alerting");
                    if !inline_correlation {
                        object.remove("correlation");
                    }
                }
                errors.extend(crate::config::env_placeholder_errors(&document));
            }
            Err(error) => errors.push(error.to_string()),
        }
        if inline_alerting {
            errors.extend(
                self.alerting
                    .load_errors()
                    .into_iter()
                    .map(|error| format!("alerting: {error}")),
            );
        }
        if let Err(error) = self.bgp.validate_vpn_scopes() {
            errors.push(error.to_string());
        }
        if let Err(error) = self.http.validate_auth_transport() {
            errors.push(error.to_string());
        }
        if self.http.rate_limit.burst == 0 {
            errors.push("http.rate_limit.burst must be nonzero".to_string());
        }
        if let Err(error) = self.blackhole.validate() {
            errors.push(error.to_string());
        }
        // A mapped safelist entry would never protect the IPv4 host it names.
        for prefix in &self.safelist.prefixes {
            let network = match crate::config::parse_safelist_prefix(prefix) {
                Ok(network) => network,
                Err(crate::config::SafelistPrefixError::Invalid) => {
                    errors.push(format!("safelist.prefixes: invalid prefix {prefix:?}"));
                    continue;
                }
                Err(error) => {
                    errors.push(format!("safelist.prefixes: {error}"));
                    continue;
                }
            };
            if let Err(message) = crate::domain::refuse_ipv4_mapped(&network) {
                errors.push(format!("safelist.prefixes: {message}"));
            }
        }
        if let Err(error) = self.amplification.validate() {
            errors.push(error.to_string());
        }
        if let Err(error) = self.scrubber.validate_with(&self.blackhole, &self.bgp) {
            errors.push(error.to_string());
        }
        if self.scrubber.enabled && self.bgp.mode != BgpMode::Rustbgpd {
            errors.push("scrubber diversion requires the rustbgpd backend".to_string());
        }
        if let Err(error) = self.guardrails.validate_for_backend(self.bgp.mode) {
            errors.push(error.to_string());
        }
        if !self.blackhole.upstreams.is_empty()
            && !crate::config::configured_capabilities(self).blackhole_lease
        {
            errors.push(
                "blackhole.upstreams requires the rustbgpd injection lease, which the configured speaker backend does not provide"
                    .to_string(),
            );
        }
        if self.quotas.max_active_prefix_per_customer == 0 {
            errors.push("quotas.max_active_prefix_per_customer must be nonzero".to_string());
        }
        if self.timers.reconciliation_interval_seconds == 0 {
            errors.push("timers.reconciliation_interval_seconds must be nonzero".to_string());
        }
        let flowspec_ttl_cap = self.timers.max_ttl_seconds;
        if self.timers.unban_hold_seconds > flowspec_ttl_cap {
            errors.push(format!(
                "timers.unban_hold_seconds {} exceeds the FlowSpec TTL cap {}",
                self.timers.unban_hold_seconds, flowspec_ttl_cap
            ));
        }
        let age = &self.timers.open_attack_max_age_seconds;
        for (key, seconds) in [("police", age.police), ("discard", age.discard)] {
            if !(3_600..=86_400).contains(&seconds) {
                errors.push(format!(
                    "timers.open_attack_max_age_seconds.{key} must be 3600 to 86400, got {seconds}"
                ));
            }
        }
        for (key, sources) in [
            (
                "blackhole.detector_sources",
                &self.blackhole.detector_sources,
            ),
            (
                "guardrails.detector_prefix_sources",
                &self.guardrails.detector_prefix_sources,
            ),
        ] {
            // Every allowlisted source must be one a credential can carry.
            if sources
                .iter()
                .any(|source| !crate::domain::is_valid_token_source(source))
            {
                errors.push(format!(
                    "{key} entries must match ^[a-z0-9][a-z0-9_-]{{0,63}}$, the token source pattern"
                ));
            }
        }
        let correlation_errors = self
            .correlation
            .validate_for_load(&self.ingest_authorization(), inline_correlation);
        if !correlation_errors.is_empty() {
            errors.push(format!(
                "invalid correlation config in settings: {}",
                correlation_errors.join("; ")
            ));
        }
        errors
    }
}

/// Names each removed key present, the removed `bearer` auth mode and any
/// removed alert event in the inline `alerting` section, never a value.
/// The typed parser can skip YAML that has no JSON representation, such as
/// a sequence used as a map key. Its ignored paths still identify removed keys.
fn reject_removed_keys(content: &str, ignored: &[String]) -> Result<()> {
    let document = crate::config::parse_yaml::<serde_json::Value>(content).unwrap_or_default();
    let present = |key: &str| {
        if document.is_null() {
            ignored.iter().any(|path| path == key)
        } else {
            document
                .pointer(&format!("/{}", key.replace('.', "/")))
                .is_some()
        }
    };
    // One message per release, naming its keys in list order.
    let mut by_release: Vec<(&str, Vec<String>)> = Vec::new();
    for (key, release) in REMOVED_KEYS {
        if !present(key) {
            continue;
        }
        match by_release.iter_mut().find(|(seen, _)| seen == release) {
            Some((_, keys)) => keys.push(format!("`{key}`")),
            None => by_release.push((release, vec![format!("`{key}`")])),
        }
    }
    let mut errors: Vec<_> = by_release
        .into_iter()
        .map(|(release, keys)| {
            format!(
                "remove {}: configuration keys removed in {release} are no longer accepted",
                keys.join(", ")
            )
        })
        .collect();
    for key in ["min_ttl_seconds", "max_ttl_seconds"] {
        if present(&format!("guardrails.{key}")) {
            errors.push(format!(
                "remove `guardrails.{key}`: move its value to `timers.{key}`"
            ));
        }
    }
    if document
        .pointer("/http/auth/mode")
        .and_then(serde_json::Value::as_str)
        == Some("bearer")
    {
        errors.push(format!(
            "`http.auth.mode: bearer` was removed in {TOKENS_RELEASE}: set `credentials` and use API tokens; see docs/how-to/upgrading.md#source-bound-ingest-tokens"
        ));
    }
    if let Some(alerting) = document.get("alerting") {
        errors.extend(crate::alerting::AlertingConfig::refused_event_errors_at(
            alerting,
            "alerting.",
        ));
    }
    anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_selector_defaults_to_rustbgpd_and_selects_either_speaker() {
        let base = "local_asn: 65010\nrouter_id: 192.0.2.1\n";
        for (selector, expected) in [
            ("", BgpMode::Rustbgpd),
            ("backend: rustbgpd\n", BgpMode::Rustbgpd),
            ("backend: gobgp\n", BgpMode::Gobgp),
        ] {
            let config: BgpConfig =
                crate::config::parse_yaml(&format!("{base}{selector}")).unwrap();
            assert_eq!(config.mode, expected);
            assert_eq!(
                serde_json::to_value(&config).unwrap()["mode"],
                serde_json::to_value(expected).unwrap()
            );
        }
    }

    #[test]
    fn backend_selector_rejects_duplicate_and_unknown_values() {
        let base = "local_asn: 65010\nrouter_id: 192.0.2.1\n";
        for selector in [
            "backend: rustbgpd\nbackend: gobgp\n",
            "backend: rustbgpd\nmode: rustbgpd\n",
            "backend: exabgp\n",
        ] {
            assert!(crate::config::parse_yaml::<BgpConfig>(&format!("{base}{selector}")).is_err());
        }
    }

    #[test]
    fn shipped_speaker_examples_select_the_matching_backend() {
        // Only the rustbgpd Compose profile's main config leases FlowSpec.
        for (yaml, expected, leased) in [
            (
                include_str!("../../configs/prefixd.yaml"),
                BgpMode::Rustbgpd,
                true,
            ),
            (
                include_str!("../../configs/prefixd-gobgp.yaml"),
                BgpMode::Gobgp,
                false,
            ),
        ] {
            let settings = load_yaml(yaml).unwrap();
            assert_eq!(settings.bgp.mode, expected);
            assert_eq!(
                settings
                    .bgp
                    .rustbgpd
                    .as_ref()
                    .is_some_and(|rustbgpd| rustbgpd.leased_flowspec),
                leased
            );
            // Shipped files pin the backend instead of relying on resolution.
            assert!(yaml.contains("\nbgp:\n") && yaml.contains("\n  backend: "));
            assert_eq!(settings.http.auth.mode, AuthMode::Credentials);
            assert_eq!(settings.quotas.max_active_per_customer, 20);
            assert_eq!(
                serde_json::to_value(settings.shutdown).unwrap(),
                serde_json::json!({ "drain_timeout_seconds": 5 })
            );
        }
    }

    #[test]
    fn secure_cookies_default_on_unless_auth_is_off_without_tls() {
        let http = |yaml: &str| crate::config::parse_yaml::<HttpConfig>(yaml).unwrap();
        let base = "listen: \"0.0.0.0:8080\"\n";
        assert!(http(&format!("{base}auth: {{mode: credentials}}\n")).secure_cookies());
        assert!(http(&format!("{base}auth: {{mode: mtls}}\n")).secure_cookies());
        assert!(!http(&format!("{base}auth: {{mode: none}}\n")).secure_cookies());
        assert!(
            http(&format!(
                "{base}auth: {{mode: none}}\ntls: {{cert_path: c, key_path: k}}\n"
            ))
            .secure_cookies()
        );
        assert!(
            !http(&format!(
                "{base}auth: {{mode: credentials}}\nsecure_cookies: false\n"
            ))
            .secure_cookies()
        );
    }

    #[test]
    fn customer_quota_defaults_to_twenty_but_explicit_limits_survive() {
        let defaults: QuotasConfig = crate::config::parse_yaml("{}").unwrap();
        assert_eq!(defaults.max_active_per_customer, 20);
        assert_eq!(defaults.max_active_per_pop, 200);
        assert_eq!(defaults.max_active_global, 500);
        assert_eq!(defaults.max_new_per_minute, 30);
        let explicit: QuotasConfig =
            crate::config::parse_yaml("max_active_per_customer: 5").unwrap();
        assert_eq!(explicit.max_active_per_customer, 5);
    }

    /// Minimal valid YAML for a Settings struct (no correlation section).
    const MINIMAL_SETTINGS_YAML: &str = r#"
pop: iad1
mode: dry-run
http:
  listen: "0.0.0.0:8080"
  auth:
    mode: none
bgp:
  mode: mock
  gobgp_grpc: "localhost:50051"
  local_asn: 65010
  router_id: "10.10.0.10"
guardrails:
  require_ttl: true
  dst_prefix_minlen: 32
  dst_prefix_maxlen: 32
  max_ports: 8
  allow_src_prefix_match: false
quotas:
  max_active_per_customer: 5
  max_active_per_pop: 200
  max_active_global: 500
  max_new_per_minute: 30
timers:
  default_ttl_seconds: 120
  min_ttl_seconds: 30
  max_ttl_seconds: 1800
  reconciliation_interval_seconds: 30
storage:
  connection_string: "postgres://user:pass@localhost/prefixd"
observability:
  log_format: pretty
  log_level: info
"#;

    #[test]
    fn observability_only_configures_logging() {
        for (yaml, expected) in [
            (
                "{}",
                serde_json::json!({ "log_format": "json", "log_level": "info" }),
            ),
            (
                "log_format: pretty\nlog_level: debug\n",
                serde_json::json!({ "log_format": "pretty", "log_level": "debug" }),
            ),
        ] {
            let config: ObservabilityConfig = crate::config::parse_yaml(yaml).unwrap();
            assert_eq!(serde_json::to_value(config).unwrap(), expected);
        }
    }

    #[test]
    fn settings_reject_unknown_observability_keys_without_values() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("prefixd.yaml");
        for key in ["log_levle", "audit_log_paths", "metrics"] {
            let secret = "private-observability-value-must-not-appear";
            std::fs::write(&path, format!("{MINIMAL_SETTINGS_YAML}  {key}: {secret}\n")).unwrap();
            let error = Settings::load(&path).unwrap_err().to_string();
            assert!(error.contains("unknown field"), "{key}: {error}");
            assert!(error.contains(key), "{key}: {error}");
            assert!(!error.contains(secret), "{key}: configuration value leaked");
        }
    }

    #[test]
    fn settings_refuse_placeholders_and_unset_alert_env_and_allow_omitted_storage() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("prefixd.yaml");
        let storage = "storage:\n  connection_string: \"postgres://user:pass@localhost/prefixd\"\n";
        assert!(MINIMAL_SETTINGS_YAML.contains(storage));
        let without_storage = MINIMAL_SETTINGS_YAML.replace(storage, "");
        std::fs::write(&path, &without_storage).unwrap();
        assert!(
            Settings::load(&path)
                .unwrap()
                .storage
                .connection_string
                .is_empty(),
            "DATABASE_URL alone may supply the connection"
        );

        let placeholder = MINIMAL_SETTINGS_YAML.replace(
            "\"postgres://user:pass@localhost/prefixd\"",
            "\"${DATABASE_URL}\"",
        );
        // Negative control: the parser alone accepts the literal placeholder.
        crate::config::parse_yaml::<Settings>(&placeholder).unwrap();
        std::fs::write(&path, &placeholder).unwrap();
        let error = Settings::load(&path).unwrap_err().to_string();
        assert!(
            error.starts_with("storage.connection_string looks like ${VAR} substitution"),
            "{error}"
        );

        std::fs::write(
            &path,
            format!(
                "{without_storage}alerting:\n  destinations:\n    - type: pagerduty\n      \
                 routing_key_env: PREFIXD_TEST_UNSET_ALERT_SECRET\n"
            ),
        )
        .unwrap();
        assert_eq!(
            Settings::load(&path).unwrap_err().to_string(),
            "alerting: destination[0] (pagerduty): routing_key_env names environment variable \
             'PREFIXD_TEST_UNSET_ALERT_SECRET', which is not set or empty"
        );
    }

    #[test]
    fn shutdown_settings_preserve_drain_periods_and_exact_json() {
        assert_eq!(
            serde_json::to_value(ShutdownConfig::default()).unwrap(),
            serde_json::json!({ "drain_timeout_seconds": 30 })
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("prefixd.yaml");
        for (shutdown, expected) in [
            ("", 30),
            ("shutdown: {}\n", 30),
            ("shutdown:\n  drain_timeout_seconds: 7\n", 7),
            ("shutdown:\n  drain_timeout_seconds: 0\n", 0),
        ] {
            std::fs::write(&path, format!("{MINIMAL_SETTINGS_YAML}{shutdown}")).unwrap();
            let settings = Settings::load(&path).unwrap();
            assert_eq!(settings.shutdown.drain_timeout_seconds, expected);
            assert_eq!(
                serde_json::to_value(settings.shutdown).unwrap(),
                serde_json::json!({ "drain_timeout_seconds": expected })
            );
        }
    }

    #[test]
    fn settings_reject_unknown_shutdown_keys() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("prefixd.yaml");
        for (key, value) in [
            ("drain_timeot_seconds", "17"),
            ("preserve_announcement", "true"),
        ] {
            std::fs::write(
                &path,
                format!("{MINIMAL_SETTINGS_YAML}shutdown:\n  {key}: {value}\n"),
            )
            .unwrap();
            let error = Settings::load(&path).unwrap_err().to_string();
            assert!(error.contains("unknown field"), "{key}: {error}");
            assert!(error.contains(key), "{key}: {error}");
        }
    }

    fn load_yaml(yaml: &str) -> Result<Settings> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("prefixd.yaml");
        std::fs::write(&path, yaml).unwrap();
        Settings::load(&path)
    }

    #[test]
    fn nul_in_pop_or_oidc_issuer_is_refused_before_use() {
        let marker = "seed-nul-settings";
        let bad = format!("bad\0{marker}");
        let mut settings = crate::config::parse_yaml::<Settings>(MINIMAL_SETTINGS_YAML).unwrap();
        settings.pop = bad.clone();
        let errors = settings.validate_errors();
        assert!(
            errors
                .iter()
                .any(|error| error == "pop must not contain a NUL character"),
            "{errors:?}"
        );
        assert!(!errors.join("\n").contains(marker), "{errors:?}");

        settings.pop = "iad1".into();
        settings.http.auth.mode = AuthMode::Credentials;
        settings.http.auth.oidc = Some(OidcConfig {
            issuer: format!("https://issuer.example/{bad}"),
            client_id: "prefixd".into(),
            client_secret_env: "PREFIXD_OIDC_CLIENT_SECRET".into(),
            redirect_uri: format!(
                "https://prefixd.example{}",
                crate::auth::oidc::CALLBACK_PATH
            ),
            extra_scopes: vec![],
            role_claim: "groups".into(),
            role_mappings: std::collections::BTreeMap::new(),
            max_session_seconds: 3600,
        });
        let errors = settings.validate_errors();
        assert!(
            errors
                .iter()
                .any(|error| error
                    .contains("http.auth.oidc.issuer must not contain a NUL character")),
            "{errors:?}"
        );
        assert!(!errors.join("\n").contains(marker), "{errors:?}");
    }

    #[test]
    fn load_refuses_a_mixed_family_scoped_scrubber_profile() {
        let yaml = |destinations: &str| {
            MINIMAL_SETTINGS_YAML.replace(
                "  router_id: \"10.10.0.10\"\n",
                "  router_id: \"10.10.0.10\"\n  vpn_scopes:\n    TRANSIT: {family: ipv4, rd: '64500:40', route_targets: ['64500:777']}\n",
            ) + &format!(
                "scrubber:\n  profiles:\n  - {{id: a, revision: v1, scope: TRANSIT, ipv4_target: 192.0.2.99, \
                 destinations: {destinations}, router_peers: [192.0.2.2], policy_binding: p, \
                 qualification_receipt: r, readiness_url: 'https://127.0.0.1:1/ready', \
                 readiness_token_env: PATH, max_ttl_seconds: 300, max_active: 10, max_new_per_minute: 20}}\n"
            )
        };
        // Negative control: the same profile with only its scope's family loads.
        load_yaml(&yaml("['203.0.113.0/24']")).unwrap();
        let error = load_yaml(&yaml("['203.0.113.0/24', '2001:db8:100::/48']"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("scrubber profile a: destination 2001:db8:100::/48 is not ipv4; VPN scope TRANSIT is ipv4"),
            "{error}"
        );
    }

    #[test]
    fn removed_keys_are_rejected_by_path_without_values() {
        const SECRET: &str = "removed-key-value-must-not-appear";
        let cases = [
            (
                "escalation",
                "storage:\n",
                format!("escalation:\n  enabled: true\n  note: {SECRET}\nstorage:\n"),
            ),
            (
                "http.auth.ldap",
                "    mode: none\n",
                format!("    mode: none\n    ldap: {{url: 'ldaps://{SECRET}.invalid'}}\n"),
            ),
            (
                "http.auth.radius",
                "    mode: none\n",
                format!("    mode: none\n    radius: {{secret: {SECRET}}}\n"),
            ),
            (
                "timers.correlation_window_seconds",
                "  reconciliation_interval_seconds: 30\n",
                "  reconciliation_interval_seconds: 30\n  correlation_window_seconds: 300\n"
                    .to_owned(),
            ),
            (
                "observability.audit_log_path",
                "  log_level: info\n",
                format!("  log_level: info\n  audit_log_path: ./{SECRET}.jsonl\n"),
            ),
            (
                "observability.metrics_listen",
                "  log_level: info\n",
                "  log_level: info\n  metrics_listen: 0.0.0.0:9090\n".to_owned(),
            ),
            (
                "shutdown.preserve_announcements",
                "storage:\n",
                "shutdown:\n  drain_timeout_seconds: 7\n  preserve_announcements: false\nstorage:\n"
                    .to_owned(),
            ),
            (
                "http.auth.bearer_token_env",
                "    mode: none\n",
                format!("    mode: none\n    bearer_token_env: {SECRET}\n"),
            ),
        ];
        assert_eq!(
            cases.each_ref().map(|case| case.0),
            std::array::from_fn::<_, 8, _>(|index| REMOVED_KEYS[index].0)
        );
        for ((key, anchor, replacement), (_, release)) in cases.into_iter().zip(REMOVED_KEYS) {
            assert!(MINIMAL_SETTINGS_YAML.contains(anchor), "{key}");
            let yaml = MINIMAL_SETTINGS_YAML.replacen(anchor, &replacement, 1);
            let error = load_yaml(&yaml).unwrap_err().to_string();
            assert_eq!(
                error,
                format!(
                    "remove `{key}`: configuration keys removed in {release} are no longer accepted"
                ),
            );
            assert!(!error.contains(SECRET), "{key}: configuration value leaked");
        }
        assert_eq!(
            REMOVED_KEYS
                .iter()
                .find(|(key, _)| *key == "http.auth.bearer_token_env"),
            Some(&("http.auth.bearer_token_env", TOKENS_RELEASE))
        );
        // Control: the same file without the key loads.
        load_yaml(MINIMAL_SETTINGS_YAML).unwrap();
    }

    #[test]
    fn bearer_mode_is_refused_with_its_removal_release() {
        let bearer = MINIMAL_SETTINGS_YAML.replacen("    mode: none\n", "    mode: bearer\n", 1);
        let error = load_yaml(&bearer).unwrap_err().to_string();
        assert!(
            error.starts_with("`http.auth.mode: bearer` was removed in 0.28.0"),
            "{error}"
        );
        assert!(
            error.contains("upgrading.md#source-bound-ingest-tokens"),
            "{error}"
        );
        // Both removals are reported together, never a value.
        let both = MINIMAL_SETTINGS_YAML.replacen(
            "    mode: none\n",
            "    mode: bearer\n    bearer_token_env: PREFIXD_SEEDED_SECRET_NAME\n",
            1,
        );
        let error = load_yaml(&both).unwrap_err().to_string();
        assert!(
            error.contains("remove `http.auth.bearer_token_env`"),
            "{error}"
        );
        assert!(
            error.contains("`http.auth.mode: bearer` was removed"),
            "{error}"
        );
        assert!(!error.contains("PREFIXD_SEEDED_SECRET_NAME"), "{error}");
        // Control: credentials mode loads.
        load_yaml(&MINIMAL_SETTINGS_YAML.replacen(
            "    mode: none\n",
            "    mode: credentials\n",
            1,
        ))
        .unwrap();
    }

    #[test]
    fn rustbgpd_refuses_max_ports_above_the_encoder_cap_at_load() {
        let shipped = include_str!("../../configs/prefixd.yaml");
        assert_eq!(shipped.matches("max_ports: 5\n").count(), 1);
        // The shipped rustbgpd config loads at its default, still loads at the
        // encoder cap and is refused one above it.
        load_yaml(shipped).unwrap();
        load_yaml(&shipped.replace("max_ports: 5\n", "max_ports: 8\n")).unwrap();
        let error = load_yaml(&shipped.replace("max_ports: 5\n", "max_ports: 9\n"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("guardrails.max_ports is 9")
                && error.contains("encodes at most 8 ports per list"),
            "{error}"
        );
        // GoBGP and the mock have no per-list cap.
        let parse = |yaml: &str| crate::config::parse_yaml::<GuardrailsConfig>(yaml).unwrap();
        for (backend, max_ports, accepted) in [
            (BgpMode::Rustbgpd, 8, true),
            (BgpMode::Rustbgpd, 9, false),
            (BgpMode::Gobgp, 64, true),
            (BgpMode::Sidecar, 64, true),
            (BgpMode::Mock, 64, true),
        ] {
            let result = parse(&format!("max_ports: {max_ports}\n")).validate_for_backend(backend);
            assert_eq!(result.is_ok(), accepted, "{backend:?} {max_ports}");
        }
    }

    #[test]
    fn detector_prefix_requires_a_source_allowlist_when_enabled() {
        let parse = |yaml: &str| crate::config::parse_yaml::<GuardrailsConfig>(yaml).unwrap();
        let disabled = parse("max_ports: 5\n");
        assert!(disabled.validate_for_backend(BgpMode::Rustbgpd).is_ok());
        let missing = parse("max_ports: 5\nallow_detector_prefix: true\n");
        assert!(missing.validate_for_backend(BgpMode::Rustbgpd).is_err());
        let allowed = parse(
            "max_ports: 5\nallow_detector_prefix: true\ndetector_prefix_sources: [fastnetmon]\n",
        );
        assert!(allowed.validate_for_backend(BgpMode::Rustbgpd).is_ok());
    }

    #[test]
    fn total_lifetime_cap_is_optional_and_refuses_zero() {
        for (field, accepted) in [
            ("", true),
            ("max_lifetime_seconds: 600\n", true),
            ("max_lifetime_seconds: 0\n", false),
        ] {
            let config: GuardrailsConfig =
                crate::config::parse_yaml(&format!("max_ports: 5\n{field}")).unwrap();
            assert_eq!(
                config.validate_for_backend(BgpMode::Rustbgpd).is_ok(),
                accepted
            );
            if field.is_empty() {
                assert_eq!(config.max_lifetime_seconds, None);
            }
        }
    }

    #[test]
    fn shipped_configs_keep_match_opt_ins_off() {
        // Shipped configurations opt in to no match flag and set the default max_ports.
        for (shipped, max_ports) in [
            (include_str!("../../configs/prefixd.yaml"), 5),
            (include_str!("../../configs/prefixd-gobgp.yaml"), 5),
        ] {
            let guardrails = crate::config::parse_yaml::<Settings>(shipped)
                .unwrap()
                .guardrails;
            assert!(
                !guardrails.allow_fragment_match
                    && !guardrails.allow_packet_length_match
                    && !guardrails.allow_tcp_flags_match
                    && !guardrails.allow_icmp_type_code_match
            );
            assert_eq!(guardrails.max_ports, max_ports);
        }
    }

    #[test]
    fn v0_19_1_shipped_config_loads_on_gobgp_once_edited_as_documented() {
        let shipped = include_str!("testdata/v0.19.1-prefixd.yaml");
        let error = load_yaml(shipped).unwrap_err().to_string();
        assert!(
            error.starts_with(
                "remove `escalation`, `timers.correlation_window_seconds`, \
                 `observability.audit_log_path`, `observability.metrics_listen`, \
                 `shutdown.preserve_announcements`: "
            ),
            "{error}"
        );

        // The upgrade guide's edit for this file.
        let mut edited = shipped.to_owned();
        for removed in [
            "  correlation_window_seconds: 300\n",
            "escalation:\n  enabled: true\n  min_persistence_seconds: 120\n  min_confidence: 0.7\n",
            "  audit_log_path: \"./data/audit.jsonl\"\n",
            "  metrics_listen: \"0.0.0.0:9090\"\n",
            "  preserve_announcements: true\n",
        ] {
            assert!(edited.contains(removed), "{removed}");
            edited = edited.replacen(removed, "", 1);
        }
        for (selector, expected) in [
            ("  mode: sidecar\n", BgpMode::Sidecar),
            ("  backend: gobgp\n", BgpMode::Gobgp),
        ] {
            let settings = load_yaml(&edited.replacen("  mode: sidecar\n", selector, 1)).unwrap();
            assert_eq!(settings.bgp.mode, expected);
            let target = crate::domain::SpeakerTarget::from_config(&settings.bgp).unwrap();
            assert_eq!(target.backend, "gobgp");
            assert_eq!(target.endpoint, "http://gobgp:50051/");
        }

        // v0.19.1 defaulted an omitted bgp.mode to GoBGP; now the backend must be set.
        let error = load_yaml(&edited.replacen("  mode: sidecar\n", "", 1))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("bgp.backend is required when bgp.gobgp_grpc is set")
                && error.contains("add bgp.backend: gobgp"),
            "{error}"
        );
    }

    #[test]
    fn backend_resolution_never_switches_a_configured_speaker() {
        let gobgp = "  gobgp_grpc: 127.0.0.1:50051\n";
        let rustbgpd = "  rustbgpd: {endpoint: 'unix:///run/rustbgpd/grpc.sock'}\n";
        let original = "  mode: mock\n  gobgp_grpc: \"localhost:50051\"\n";
        assert!(MINIMAL_SETTINGS_YAML.contains(original));
        for (selector, expected) in [
            (String::new(), Some(BgpMode::Rustbgpd)),
            (rustbgpd.to_owned(), Some(BgpMode::Rustbgpd)),
            ("  gobgp_grpc: ''\n".to_owned(), Some(BgpMode::Rustbgpd)),
            (gobgp.to_owned(), None),
            (format!("{gobgp}{rustbgpd}"), None),
            (format!("  mode: sidecar\n{gobgp}"), Some(BgpMode::Sidecar)),
            (format!("  backend: gobgp\n{gobgp}"), Some(BgpMode::Gobgp)),
            (
                format!("  backend: rustbgpd\n{gobgp}{rustbgpd}"),
                Some(BgpMode::Rustbgpd),
            ),
            (
                format!("  backend: gobgp\n{gobgp}{rustbgpd}"),
                Some(BgpMode::Gobgp),
            ),
        ] {
            let yaml = MINIMAL_SETTINGS_YAML.replacen(original, &selector, 1);
            match (load_yaml(&yaml), expected) {
                (Ok(settings), Some(expected)) => {
                    assert_eq!(settings.bgp.mode, expected, "{selector}");
                }
                (Err(error), None) => assert!(
                    error.to_string().contains(
                        "bgp.backend is required when bgp.gobgp_grpc is set; add bgp.backend: gobgp"
                    ),
                    "{error}"
                ),
                (result, _) => panic!("{selector}: unexpected {result:?}"),
            }
        }
    }

    const BLACKHOLE_YAML: &str = "blackhole:\n  enabled: true\n  next_hop_ipv4: 192.0.2.66\n  next_hop_ipv6: '2001:db8::66'\n  communities: ['64496:666', '65535:666']\n  large_communities: ['64496:1:666']\n";

    #[test]
    fn blackhole_is_off_by_default_with_the_decided_caps() {
        let settings = load_yaml(MINIMAL_SETTINGS_YAML).unwrap();
        assert_eq!(
            serde_json::to_value(&settings.blackhole).unwrap(),
            serde_json::json!({
                "enabled": false,
                "next_hop_ipv4": null,
                "next_hop_ipv6": null,
                "communities": [],
                "large_communities": [],
                "max_ttl_seconds": 3600,
                "max_active_per_pop": 10,
                "max_active_global": 50,
                "detector_sources": [],
                "leased": false,
                "lease_seconds": 60,
                "upstreams": [],
            })
        );
        let settings = load_yaml(&format!("{MINIMAL_SETTINGS_YAML}{BLACKHOLE_YAML}")).unwrap();
        let config = settings.blackhole;
        assert!(config.enabled);
        assert_eq!(
            config.parsed_communities().unwrap(),
            [(64496 << 16) | 666, crate::bgp::BLACKHOLE_COMMUNITY]
        );
        assert_eq!(
            config.parsed_large_communities().unwrap(),
            [[64496, 1, 666]]
        );
        assert_eq!(
            config.next_hop_for("203.0.113.10".parse().unwrap()),
            Some("192.0.2.66".parse().unwrap())
        );
        assert_eq!(
            config.next_hop_for("2001:db8::10".parse().unwrap()),
            Some("2001:db8::66".parse().unwrap())
        );
    }

    /// Each list loads at its cap with the other list full too, and one more
    /// entry is refused, naming the key, the count and the limit.
    #[test]
    fn blackhole_community_lists_are_bounded_to_fit_one_update() {
        let block = |standard: usize, large: usize| {
            let standard = (0..standard)
                .map(|n| format!("'64496:{n}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let large = (0..large)
                .map(|n| format!("'64496:{n}:666'"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{MINIMAL_SETTINGS_YAML}blackhole:\n  communities: [{standard}]\n  large_communities: [{large}]\n"
            )
        };
        let config = load_yaml(&block(64, 32)).unwrap().blackhole;
        assert_eq!(
            (config.communities.len(), config.large_communities.len()),
            (MAX_BLACKHOLE_COMMUNITIES, MAX_BLACKHOLE_LARGE_COMMUNITIES)
        );
        for (yaml, expected) in [
            (
                block(65, 32),
                "blackhole.communities has 65 entries; the maximum is 64, which leaves room in one BGP UPDATE for export policy",
            ),
            (
                block(64, 33),
                "blackhole.large_communities has 33 entries; the maximum is 32, which leaves room in one BGP UPDATE for export policy",
            ),
        ] {
            let error = load_yaml(&yaml).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn upstreams_load_with_dates_and_refuse_every_unusable_entry() {
        const LEASED: &str = "  enabled: true\n  leased: true\n";
        const UPSTREAMS: &str = "  upstreams:\n    - {name: transit-a, marker: '64500:900:1', prefixes: [203.0.113.0/24, '2001:db8:1::/48'], edge_routers: [198.51.100.9], tested_ipv4: 2026-12-20}\n    - {name: transit-b, marker: '64500:900:2', prefixes: [203.0.113.0/24], edge_routers: [198.51.100.9]}\n";
        let valid = format!(
            "{MINIMAL_SETTINGS_YAML}{}{UPSTREAMS}",
            BLACKHOLE_YAML.replacen("  enabled: true\n", LEASED, 1)
        );
        let upstreams = load_yaml(&valid).unwrap().blackhole.upstreams;
        assert_eq!(upstreams.len(), 2);
        assert_eq!(
            upstreams[0].tested_ipv4,
            Some(jiff::civil::date(2026, 12, 20))
        );
        assert_eq!(upstreams[0].tested_ipv6, None);

        // 64 bytes fit. A longer name is refused without repeating it.
        let named = |name: &str| load_yaml(&valid.replacen("transit-a", name, 1));
        assert_eq!(
            named(&"é".repeat(32)).unwrap().blackhole.upstreams[0].name,
            "é".repeat(32)
        );
        let error = named(&"x".repeat(65)).unwrap_err().to_string();
        assert!(
            error.contains("upstreams[0].name must have 1 to 64 bytes"),
            "{error}"
        );
        assert!(!error.contains("xx"), "{error}");

        // BLACKHOLE_YAML has one large community, so 31 providers fit and 32 do not.
        let many = |count: usize| {
            let entries: String = (0..count)
                .map(|n| format!("    - {{name: p{n}, marker: '64500:901:{n}', prefixes: [203.0.113.0/24], edge_routers: [198.51.100.9]}}\n"))
                .collect();
            valid.replacen(UPSTREAMS, &format!("  upstreams:\n{entries}"), 1)
        };
        assert_eq!(load_yaml(&many(31)).unwrap().blackhole.upstreams.len(), 31);
        let error = load_yaml(&many(32)).unwrap_err().to_string();
        assert!(
            error.contains("1 large_communities and 32 provider markers are 33 entries"),
            "{error}"
        );

        for (from, to, expected) in [
            (
                "enabled: true",
                "enabled: false",
                "requires blackhole.enabled and blackhole.leased",
            ),
            (
                "leased: true",
                "leased: false",
                "requires blackhole.enabled and blackhole.leased",
            ),
            ("name: transit-a", "name: ''", "upstreams[0].name"),
            ("name: transit-a", "name: ' transit-a'", "upstreams[0].name"),
            (
                "name: transit-a",
                "name: \"transit\\0a\"",
                "upstreams[0].name",
            ),
            (
                "name: transit-b",
                "name: transit-a",
                "lists provider transit-a twice",
            ),
            (
                "64500:900:1",
                "64500:900",
                "provider transit-a: marker must be global:local1:local2",
            ),
            (
                "64500:900:1",
                "4294967296:900:1",
                "provider transit-a: marker must be",
            ),
            // The same value in another spelling.
            (
                "64500:900:2",
                "64500:0900:1",
                "transit-a and transit-b have the same marker",
            ),
            (
                "64500:900:2",
                "64496:1:666",
                "provider transit-b: marker is also in large_communities",
            ),
            (
                "[203.0.113.0/24, '2001:db8:1::/48']",
                "[]",
                "provider transit-a needs at least one entry",
            ),
            (
                "'2001:db8:1::/48'",
                "203.0.113.7/24",
                "provider transit-a: prefix 203.0.113.7/24 has host bits set; its network is 203.0.113.0/24",
            ),
            (
                "203.0.113.0/24, '2001:db8:1::/48'",
                "'2001:0db8:0001::/48', '2001:db8:1::/48'",
                "provider transit-a lists prefix 2001:db8:1::/48 twice",
            ),
            (
                "'2001:db8:1::/48'",
                "'::ffff:203.0.113.0/120'",
                "provider transit-a: destination ::ffff:203.0.113.0/120 is an IPv4-mapped",
            ),
            (
                "'2001:db8:1::/48'",
                "203.0.113.0/33",
                "blackhole.upstreams[0].prefixes",
            ),
            (
                "edge_routers: [198.51.100.9]",
                "edge_routers: []",
                "provider transit-a needs at least one entry",
            ),
            (
                "edge_routers: [198.51.100.9]",
                "edge_routers: [198.51.100.9, 198.51.100.9]",
                "provider transit-a lists edge router",
            ),
            (
                "edge_routers: [198.51.100.9]",
                "edge_routers: ['::ffff:198.51.100.9']",
                "provider transit-a: edge router ::ffff:198.51.100.9 is an IPv4-mapped address; use 198.51.100.9",
            ),
            (
                ", edge_routers: [198.51.100.9], tested",
                ", tested",
                "missing field `edge_routers`",
            ),
            (
                "tested_ipv4: 2026-12-20",
                "tested_ipv4: 2026-13-20",
                "tested_ipv4",
            ),
            ("tested_ipv4:", "tested:", "unknown field"),
        ] {
            assert!(valid.contains(from), "{from}");
            let error = load_yaml(&valid.replacen(from, to, 1))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{to}: {error}");
        }
    }

    #[test]
    fn blackhole_settings_refuse_unsafe_or_malformed_values() {
        let valid = format!("{MINIMAL_SETTINGS_YAML}{BLACKHOLE_YAML}");
        // Negative control: the unmodified block loads.
        load_yaml(&valid).unwrap();
        for (from, to, expected) in [
            (
                "next_hop_ipv4: 192.0.2.66",
                "next_hop_ipv4: '2001:db8::1'",
                "blackhole.next_hop_ipv4 must be an IPv4 address",
            ),
            (
                "next_hop_ipv6: '2001:db8::66'",
                "next_hop_ipv6: 192.0.2.1",
                "blackhole.next_hop_ipv6 must be an IPv6 address",
            ),
            (
                "next_hop_ipv4: 192.0.2.66",
                "next_hop_ipv4: 0.0.0.0",
                "nonzero unicast",
            ),
            (
                "next_hop_ipv4: 192.0.2.66",
                "next_hop_ipv4: 255.255.255.255",
                "nonzero unicast",
            ),
            (
                "next_hop_ipv4: 192.0.2.66",
                "next_hop_ipv4: 224.0.0.1",
                "nonzero unicast",
            ),
            (
                "next_hop_ipv6: '2001:db8::66'",
                "next_hop_ipv6: '::'",
                "nonzero unicast",
            ),
            (
                "next_hop_ipv6: '2001:db8::66'",
                "next_hop_ipv6: 'ff02::1'",
                "nonzero unicast",
            ),
            ("'64496:666'", "'65535:65281'", "must not include NO_EXPORT"),
            (
                "'64496:666'",
                "'65535:65282'",
                "must not include NO_ADVERTISE",
            ),
            // rustbgpd suppresses NO_EXPORT_SUBCONFED toward eBGP exactly like
            // NO_EXPORT (`no_export_export_suppressed` in its
            // crates/rib/src/manager/distribution/mod.rs, pinned by
            // `no_export_predicate_pins`), so it would also keep the route from
            // reaching an eBGP-facing router.
            (
                "'64496:666'",
                "'65535:65283'",
                "must not include NO_EXPORT_SUBCONFED",
            ),
            ("'64496:666'", "'65536:1'", "communities entry"),
            ("'64496:666'", "'64496:666:1'", "communities entry"),
            ("'64496:666'", "'64496'", "communities entry"),
            ("'64496:666'", "'+1:2'", "communities entry"),
            ("'64496:666'", "'no-export'", "communities entry"),
            ("'64496:666'", "''", "communities entry"),
            ("'64496:1:666'", "'64496:666'", "large_communities entry"),
            (
                "'64496:1:666'",
                "'4294967296:1:1'",
                "large_communities entry",
            ),
            ("'64496:1:666'", "'1:2:3:4'", "large_communities entry"),
            (
                "  enabled: true\n",
                "  enabled: true\n  max_ttl_seconds: 0\n",
                "blackhole.max_ttl_seconds must be nonzero",
            ),
            (
                "  enabled: true\n",
                "  enabled: true\n  lease_seconds: 4\n",
                "blackhole.lease_seconds must be 5..=3600, got 4",
            ),
            (
                "  enabled: true\n",
                "  enabled: true\n  lease_seconds: 3601\n",
                "blackhole.lease_seconds must be 5..=3600, got 3601",
            ),
            (
                "  enabled: true\n",
                "  enabled: true\n  detector_sources: ['']\n",
                "detector_sources entries must be nonempty",
            ),
            (
                "  enabled: true\n",
                "  enabled: true\n  lease: true\n",
                "unknown field",
            ),
        ] {
            assert!(valid.contains(from), "{from}");
            let error = load_yaml(&valid.replacen(from, to, 1))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{to}: {error}");
        }
        // Control: the refusal matches the exact well-known value, not its low half.
        let config = load_yaml(&valid.replacen("'64496:666'", "'64496:65283'", 1))
            .unwrap()
            .blackhole;
        assert!(
            config
                .parsed_communities()
                .unwrap()
                .contains(&((64496 << 16) | 65283))
        );
        // Control: the lease bounds and new keys load.
        for lease_seconds in [5, 3600] {
            let config = load_yaml(&valid.replacen(
                "  enabled: true\n",
                &format!(
                    "  enabled: true\n  leased: false\n  lease_seconds: {lease_seconds}\n  detector_sources: [fastnetmon]\n"
                ),
                1,
            ))
            .unwrap()
            .blackhole;
            assert_eq!(config.lease_seconds, lease_seconds);
            assert_eq!(config.detector_sources, ["fastnetmon"]);
        }
        // Enablement needs a next hop; with one family configured it loads.
        let neither = valid
            .replacen("  next_hop_ipv4: 192.0.2.66\n", "", 1)
            .replacen("  next_hop_ipv6: '2001:db8::66'\n", "", 1);
        let error = load_yaml(&neither).unwrap_err().to_string();
        assert!(
            error.contains("blackhole.enabled requires next_hop_ipv4 or next_hop_ipv6"),
            "{error}"
        );
        load_yaml(&valid.replacen("  next_hop_ipv6: '2001:db8::66'\n", "", 1)).unwrap();
        // Disabled still validates every key, but needs no next hop.
        load_yaml(&neither.replacen("enabled: true", "enabled: false", 1)).unwrap();
        let error = load_yaml(
            &valid
                .replacen("enabled: true", "enabled: false", 1)
                .replacen("'64496:666'", "'65535:65281'", 1),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("NO_EXPORT"), "{error}");
    }

    #[test]
    fn shipped_controller_configs_do_not_duplicate_correlation() {
        // AppConfig::load replaces the inline block with correlation.yaml.
        // Keeping a second copy here silently misled operators who edited it.
        for shipped in [
            include_str!("../../configs/prefixd.yaml"),
            include_str!("../../configs/prefixd-gobgp.yaml"),
        ] {
            let settings: Settings = crate::config::parse_yaml(shipped).unwrap();
            assert!(!settings.correlation.enabled);
            assert!(settings.correlation.sources.is_empty());
        }
    }

    #[test]
    fn test_settings_without_correlation_defaults_to_disabled() {
        let settings: Settings = crate::config::parse_yaml(MINIMAL_SETTINGS_YAML).unwrap();
        assert!(!settings.correlation.enabled);
        assert_eq!(settings.correlation.window_seconds, 300);
        assert_eq!(settings.correlation.min_sources, 1);
        assert_eq!(settings.correlation.confidence_threshold, 0.5);
        assert!(settings.correlation.sources.is_empty());
        assert_eq!(settings.correlation.default_weight, 1.0);
    }

    #[test]
    fn test_settings_with_correlation_section() {
        let yaml = format!(
            "{}{}",
            MINIMAL_SETTINGS_YAML,
            r#"
correlation:
  enabled: true
  window_seconds: 600
  min_sources: 2
  confidence_threshold: 0.7
  default_weight: 0.5
  sources:
    fastnetmon:
      weight: 2.0
      type: detector
    alertmanager:
      weight: 0.8
      type: telemetry
"#
        );
        let settings: Settings = crate::config::parse_yaml(&yaml).unwrap();
        assert!(settings.correlation.enabled);
        assert_eq!(settings.correlation.window_seconds, 600);
        assert_eq!(settings.correlation.min_sources, 2);
        assert_eq!(settings.correlation.confidence_threshold, 0.7);
        assert_eq!(settings.correlation.default_weight, 0.5);
        assert_eq!(settings.correlation.sources.len(), 2);
        assert_eq!(settings.correlation.sources["fastnetmon"].weight, 2.0);
        assert_eq!(
            settings.correlation.sources["fastnetmon"].r#type,
            "detector"
        );
    }

    #[test]
    fn test_settings_with_empty_correlation_section() {
        let yaml = format!(
            "{}{}",
            MINIMAL_SETTINGS_YAML,
            r#"
correlation: {}
"#
        );
        let settings: Settings = crate::config::parse_yaml(&yaml).unwrap();
        // Empty section should still use defaults
        assert!(!settings.correlation.enabled);
        assert_eq!(settings.correlation.window_seconds, 300);
    }

    #[test]
    fn amplification_defaults_to_the_cited_library_and_validates_overrides() {
        let settings: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        let config = &settings.amplification;
        assert_eq!(config.min_src_port_share, 0.2);
        let library = config.library_ports();
        assert_eq!(library.len(), 20);
        // DNS is in the default despite its collateral (owner decision).
        for port in [53, 123, 389, 11211, 37810] {
            assert!(library.contains(&port), "{port}");
        }
        // QUIC/DTLS, TFTP, STUN and game ports are deliberately excluded.
        for port in [443, 69, 3478, 27015] {
            assert!(!library.contains(&port), "{port}");
        }
        config.validate().unwrap();

        let parse = |yaml: &str| crate::config::parse_yaml::<AmplificationConfig>(yaml);
        // An explicit empty list disables event-derived source ports.
        let disabled = parse("reflector_ports: []").unwrap();
        assert!(disabled.library_ports().is_empty());
        disabled.validate().unwrap();
        let custom =
            parse("reflector_ports: [{port: 123, name: ntp}, {port: 9999, name: lab}]").unwrap();
        assert_eq!(custom.library_ports(), [123, 9999]);
        custom.validate().unwrap();
        for (yaml, expected) in [
            ("min_src_port_share: 0", "min_src_port_share"),
            ("min_src_port_share: 1.5", "min_src_port_share"),
            ("min_src_port_share: .nan", "min_src_port_share"),
            ("reflector_ports: [{port: 0, name: zero}]", "port 0"),
            (
                "reflector_ports: [{port: 53, name: a}, {port: 53, name: b}]",
                "listed twice",
            ),
        ] {
            let error = parse(yaml).unwrap().validate().unwrap_err().to_string();
            assert!(error.contains(expected), "{yaml}: {error}");
        }
        assert!(parse("reflector_port: []").is_err());
        assert!(parse("reflector_ports: [{port: 53}]").is_err());
    }
}

#[cfg(test)]
mod unban_hold_tests {
    use super::*;

    #[test]
    fn global_hold_must_fit_the_effective_flow_spec_ttl_cap() {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.timers.max_ttl_seconds = 600;
        settings.timers.unban_hold_seconds = 601;
        assert!(settings.validate_errors().iter().any(|error| {
            error.contains("timers.unban_hold_seconds 601 exceeds the FlowSpec TTL cap 600")
        }));
        settings.timers.unban_hold_seconds = 600;
        assert!(
            !settings
                .validate_errors()
                .iter()
                .any(|error| error.contains("timers.unban_hold_seconds"))
        );
    }

    #[test]
    fn quiet_period_is_a_removed_key() {
        let error = Settings::from_yaml("timers:\n  quiet_period_after_withdraw_seconds: 120\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("timers.quiet_period_after_withdraw_seconds"));
        assert!(error.contains("0.30.0"));
    }
}

#[cfg(test)]
mod safelist_prefix_tests {
    use super::*;

    fn setting(prefixes: &[&str]) -> Settings {
        let mut settings: Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.safelist.prefixes = prefixes.iter().map(|prefix| (*prefix).to_owned()).collect();
        settings
    }

    #[test]
    fn safelist_prefixes_refuse_ipv6_length_with_leading_zero() {
        for bad in ["2001:db8::/032", "2001:db8::/03", "2001:db8::/00"] {
            let errors = setting(&[bad]).validate_errors();
            assert!(
                errors.iter().any(|error| error
                    == "safelist.prefixes: IPv6 prefix length must not have a leading zero"),
                "{bad}: {errors:?}"
            );
        }
        for good in [
            "203.0.113.0/08",
            "203.0.113.5/24",
            "2001:DB8::/32",
            "2001:db8::/0",
            "2001:0db8::1/64",
            "203.0.113.10",
        ] {
            let errors = setting(&[good]).validate_errors();
            assert!(
                !errors
                    .iter()
                    .any(|error| error.starts_with("safelist.prefixes")),
                "{good}: {errors:?}"
            );
        }
        for invalid in ["fe80::1%eth0/64", " 2001:db8::/32", "2001:db8::/32 "] {
            let errors = setting(&[invalid]).validate_errors();
            assert!(
                errors
                    .iter()
                    .any(|error| error.starts_with("safelist.prefixes: invalid prefix")),
                "{invalid}: {errors:?}"
            );
        }
    }
}
