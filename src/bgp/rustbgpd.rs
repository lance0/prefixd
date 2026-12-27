use super::{
    AddAuth, AddOutcome, BlackholeInventory, BlackholeRoute, BlackholeRouteRead, BlackholeSpeaker,
    DaemonHealth, DaemonHealthObserver, DoctorPeers, ExportDisposition, ExportObserver,
    FlowSpecAnnouncer, FlowSpecMatchSupport, FlowSpecReader, FlowSpecWriter, GUARDED_RPC_DEADLINE,
    InjectionLeases, LeaseGeneration, LeaseObservation, PeerAdminState, PeerExport, PeerFamilies,
    PeerObserver, PeerStatus, RetryPolicy, SessionState, UnrecognizedRoute,
    announcer::{Attempts, Mutation, Stop, bounded_peer_description},
    rustbgpd_pb as pb,
};
use crate::{
    config::RustBgpdConfig,
    domain::{
        FlowSpecAction, FlowSpecNlri, FlowSpecRule, FragmentMatch, PacketLengthRange,
        TcpFlagsMatch, VpnFlowSpecFamily, VpnFlowSpecIdentity, canonical_route_target,
        route_target_bytes,
    },
    error::{InjectionRefusalReason, PrefixdError, Result},
    fence::Turn,
};
use async_trait::async_trait;
use prost::Message as _;
use std::{borrow::Cow, future::Future, time::Duration};
use tonic::{
    Code, Request,
    transport::{Channel, Endpoint},
};

pub struct RustBgpdAnnouncer {
    channel: Channel,
    token: Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>,
    vpn_families: std::sync::atomic::AtomicU8,
}

/// The oldest daemon prefixd runs against. 0.86.0 adds paged FlowSpec reads;
/// 0.87.0 requires TLS 1.3 with X25519MLKEM768 or P-384 for gRPC TLS, tightens
/// injection checks and validates local blackholes against the local AS. The
/// qualified releases, this one and newer, are in
/// `tests/fixtures/rustbgpd/releases.json`.
pub(crate) const MINIMUM_DAEMON_VERSION: [u64; 3] = [0, 88, 0];

#[path = "rustbgpd_guarded.rs"]
mod guarded;

#[path = "rustbgpd/export_batch.rs"]
mod export_batch;

/// `major.minor.patch`, ignoring any pre-release or build suffix.
pub(crate) fn parse_version(version: &str) -> Option<[u64; 3]> {
    let core = version.split(['-', '+']).next()?;
    let parts: Vec<u64> = core
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()
        .ok()?;
    parts.try_into().ok()
}

fn invalid(message: &str) -> PrefixdError {
    PrefixdError::Internal(format!("rustbgpd: {message}"))
}

/// The standard rich-status envelope; its free-form message is never exposed.
#[derive(Clone, PartialEq, prost::Message)]
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(message, repeated, tag = "3")]
    details: Vec<prost_types::Any>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ErrorInfo {
    #[prost(string, tag = "1")]
    reason: String,
    #[prost(string, tag = "2")]
    domain: String,
}

fn injection_refusal_reason(status: &tonic::Status) -> Option<InjectionRefusalReason> {
    if status.code() != Code::FailedPrecondition {
        return None;
    }
    match error_reason(status)?.as_str() {
        "OWNER_MISMATCH" => Some(InjectionRefusalReason::OwnerMismatch),
        "KEY_UNOWNED" => Some(InjectionRefusalReason::KeyUnowned),
        "GENERATION_NOT_LIVE" => Some(InjectionRefusalReason::GenerationNotLive),
        _ => None,
    }
}

/// The one `rustbgpd` ErrorInfo reason of a status whose rich code matches it.
fn error_reason(status: &tonic::Status) -> Option<String> {
    let rich = RpcStatus::decode(status.details()).ok()?;
    if rich.code != status.code() as i32 {
        return None;
    }
    let mut details = rich
        .details
        .iter()
        .filter(|detail| detail.type_url == "type.googleapis.com/google.rpc.ErrorInfo");
    let detail = details.next()?;
    if details.next().is_some() {
        return None;
    }
    let info = ErrorInfo::decode(detail.value.as_slice()).ok()?;
    (info.domain == "rustbgpd").then_some(info.reason)
}

impl RustBgpdAnnouncer {
    pub async fn connect(config: &RustBgpdConfig) -> anyhow::Result<Self> {
        Self::connect_for_lease(config, None).await
    }

    pub(super) async fn connect_for_lease(
        config: &RustBgpdConfig,
        lease_seconds: Option<u32>,
    ) -> anyhow::Result<Self> {
        let speaker = Self::dial(config, &bearer_token(config)?, lease_seconds).await?;
        speaker.require_minimum_version().await?;
        Ok(speaker)
    }

    /// Every check [`RustBgpdAnnouncer::connect`] makes before it dials: the
    /// bearer token, endpoint, transport security and TLS files. Startup and
    /// `prefixd --check` run it before any speaker contact.
    pub fn check_config(config: &RustBgpdConfig) -> anyhow::Result<()> {
        prepare(config, &bearer_token(config)?).map(drop)
    }

    #[cfg(test)]
    pub(crate) fn test_announcer() -> Self {
        Self::new(
            Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            None,
        )
    }

    /// Startup contract check: refuse a daemon older than 0.88.0, or one whose
    /// version cannot be read, before any intent is read or written.
    async fn require_minimum_version(&self) -> anyhow::Result<()> {
        let version = self
            .daemon_health()
            .await
            .map_err(|error| anyhow::anyhow!("cannot read the rustbgpd version: {error}"))?
            .version
            .unwrap_or_default();
        let minimum = MINIMUM_DAEMON_VERSION
            .map(|part| part.to_string())
            .join(".");
        match parse_version(&version) {
            Some(parsed) if parsed >= MINIMUM_DAEMON_VERSION => Ok(()),
            Some(_) => anyhow::bail!(
                "rustbgpd {version} is older than the minimum {minimum}; upgrade the speaker first"
            ),
            None => anyhow::bail!(
                "rustbgpd reported no readable version ({version:?}); prefixd requires {minimum} or later"
            ),
        }
    }

    #[cfg(all(test, feature = "test-utils"))]
    async fn connect_with_token(config: &RustBgpdConfig, token: &str) -> anyhow::Result<Self> {
        Self::dial(config, token, None).await
    }

    async fn dial(
        config: &RustBgpdConfig,
        token: &str,
        lease_seconds: Option<u32>,
    ) -> anyhow::Result<Self> {
        let (transport, token) = prepare(config, token)?;
        let channel = match transport {
            // The connector bounds each connection itself; see `CONNECT_BUDGET`.
            #[cfg(unix)]
            Transport::Unix(path) => {
                let target = format!("unix:{}", path.display());
                bounded_connect(
                    &target,
                    Endpoint::from_static("http://[::]:50051")
                        .timeout(Duration::from_secs(30))
                        .connect_with_connector(tower::service_fn(move |_| {
                            let path = path.clone();
                            within_connect_budget(async move {
                                connect_owner_socket(&path)
                                    .await
                                    .map(hyper_util::rt::TokioIo::new)
                            })
                        })),
                )
                .await?
            }
            Transport::Tcp(endpoint) => {
                bounded_connect(&host_port(endpoint.uri()), endpoint.connect()).await?
            }
            Transport::Tls(endpoint, tls) => {
                let target = host_port(&tls.uri);
                // tonic applies HTTP/2 settings above the custom connector, with
                // its own Tokio timer. The reply timeout covers a distant peer or a
                // short stall and still leaves a third of a renewal period for
                // redial and the RPC at the minimum five-second lease.
                let interval =
                    Duration::from_millis(u64::from(lease_seconds.unwrap_or(100).min(100)) * 100);
                let endpoint = endpoint
                    .http2_keep_alive_interval(interval)
                    .keep_alive_timeout((interval / 2).max(Duration::from_millis(500)))
                    .keep_alive_while_idle(true);
                // tonic redials on demand. A new dial after a successful one is
                // the first signal it exposes that the previous connection died.
                let mut initial = true;
                let connected = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let connector = tower::service_fn(move |_| {
                    use std::sync::atomic::Ordering::Relaxed;
                    let reconnect = !std::mem::take(&mut initial);
                    let connected = connected.clone();
                    let tls = tls.clone();
                    async move {
                        if connected.swap(false, Relaxed) {
                            tracing::warn!("rustbgpd TLS connection lost");
                        }
                        let stream = tls.connect().await?;
                        connected.store(true, Relaxed);
                        if reconnect {
                            tracing::info!("rustbgpd TLS connection restored");
                        }
                        Ok::<_, std::io::Error>(stream)
                    }
                });
                bounded_connect(&target, endpoint.connect_with_connector(connector)).await?
            }
        };
        Ok(Self::new(channel, token))
    }

    /// Recheck authority and expiry immediately before every dispatch.
    async fn mutation_call<T, F, Fut>(
        &self,
        operation: &'static str,
        policy: RetryPolicy,
        mutation: Mutation<'_>,
        mut call: F,
    ) -> Result<T>
    where
        F: FnMut(Duration) -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, tonic::Status>>,
    {
        let end = mutation.attempt_end(policy);
        let mut attempts = Attempts::new(mutation);
        // The last reply or timeout that left the speaker's state unknown.
        // Nothing later in this call may hide it behind a cleaner error.
        let mut ambiguous: Option<tonic::Status> = None;
        let failed_by = |ambiguous: Option<tonic::Status>, error: PrefixdError| match ambiguous {
            Some(status) => self.mutation_error(operation, &status),
            None => error,
        };
        for attempt in 0..policy.attempts() {
            let status = match attempts.send(end, &mut call).await {
                Ok(Ok(response)) => return Ok(response.into_inner()),
                Ok(Err(status)) => status,
                Err(Stop::Budget) => ambiguous
                    .take()
                    .unwrap_or_else(|| tonic::Status::deadline_exceeded("RPC deadline elapsed")),
                Err(stop) => return Err(failed_by(ambiguous, attempts.stopped(stop, operation))),
            };
            if policy == RetryPolicy::Bounded
                && mutation.is_event_add()
                && super::announcer::rpc_timed_out(&status)
            {
                return Err(PrefixdError::BgpAddTimeout(operation));
            }
            if !transient(&status) {
                // An ownership refusal says that this attempt changed nothing.
                // It cannot say that about an earlier one with an unknown outcome.
                let refused = status.code() == Code::FailedPrecondition;
                return Err(match ambiguous.filter(|_| refused) {
                    Some(earlier) => self.mutation_error(operation, &earlier),
                    None => self.mutation_error(operation, &status),
                });
            }
            if attempt + 1 == policy.attempts() {
                return Err(self.mutation_error(operation, &status));
            }
            let Ok(backoff) = attempts.backoff(end, Duration::from_millis(100 << attempt)) else {
                return Err(self.mutation_error(operation, &status));
            };
            warn_retry(operation, attempt, &status);
            ambiguous = Some(status);
            if let Err(stop) = attempts.prepare(end, backoff).await {
                return Err(failed_by(ambiguous, attempts.stopped(stop, operation)));
            }
        }
        unreachable!()
    }

    fn inventory_families(&self) -> Vec<i32> {
        let required = self.vpn_families.load(std::sync::atomic::Ordering::Relaxed);
        [3, 4]
            .into_iter()
            .chain(
                [(1, 13), (2, 14)]
                    .into_iter()
                    .filter_map(|(bit, family)| (required & bit != 0).then_some(family)),
            )
            .collect()
    }

    fn new(
        channel: Channel,
        token: Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>,
    ) -> Self {
        Self {
            channel,
            token,
            vpn_families: Default::default(),
        }
    }

    fn request<T>(&self, value: T) -> Request<T> {
        self.request_within(value, RetryPolicy::Durable.attempt_deadline())
    }

    /// The client deadline matches the attempt budget, so the daemon and this
    /// call agree on when an outcome became unconfirmed.
    fn request_within<T>(&self, value: T, deadline: Duration) -> Request<T> {
        let mut request = Request::new(value);
        request.set_timeout(deadline);
        if let Some(token) = &self.token {
            request
                .metadata_mut()
                .insert("authorization", token.clone());
        }
        request
    }

    async fn rpc<T, F, Fut>(&self, operation: &str, call: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, tonic::Status>>,
    {
        self.call(operation, call)
            .await
            .map_err(|status| failed(operation, &status))
    }

    /// Retries transient failures; the final status is returned so callers can
    /// branch on its code, never on its message.
    async fn call<T, F, Fut>(
        &self,
        operation: &str,
        call: F,
    ) -> std::result::Result<T, tonic::Status>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, tonic::Status>>,
    {
        self.call_with_policy(operation, RetryPolicy::Durable, call)
            .await
    }

    /// Spends `policy` on one logical operation: `attempts` dispatches, each
    /// bounded by `policy.attempt_deadline()`.
    async fn call_with_policy<T, F, Fut>(
        &self,
        operation: &str,
        policy: RetryPolicy,
        mut call: F,
    ) -> std::result::Result<T, tonic::Status>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, tonic::Status>>,
    {
        for attempt in 0..policy.attempts() {
            let result = tokio::time::timeout(policy.attempt_deadline(), call())
                .await
                .unwrap_or_else(|_| Err(tonic::Status::deadline_exceeded("RPC deadline elapsed")));
            match result {
                Ok(value) => return Ok(value.into_inner()),
                Err(status) if attempt + 1 < policy.attempts() && transient(&status) => {
                    warn_retry(operation, attempt, &status);
                    tokio::time::sleep(Duration::from_millis(100 << attempt)).await;
                }
                Err(status) => return Err(status),
            }
        }
        unreachable!()
    }

    /// Add or delete failure. `FAILED_PRECONDITION` is the daemon's ownership
    /// refusal (rustbgpd ADR-0141 §3): the key is held by another owner or by
    /// no owner, and nothing changed.
    fn mutation_error(&self, operation: &str, status: &tonic::Status) -> PrefixdError {
        if status.code() == Code::FailedPrecondition {
            let reason = match injection_refusal_reason(status) {
                Some(
                    reason @ (InjectionRefusalReason::OwnerMismatch
                    | InjectionRefusalReason::KeyUnowned),
                ) => reason,
                _ => InjectionRefusalReason::Unspecified,
            };
            PrefixdError::InjectionOwnerMismatch {
                reason,
                message: format!("rustbgpd refused {operation}; nothing changed"),
            }
        } else {
            failed(operation, status)
        }
    }
}

/// Worth another attempt. The outcome of this one is unknown.
fn transient(status: &tonic::Status) -> bool {
    matches!(status.code(), Code::Unavailable | Code::DeadlineExceeded)
}

fn failed(operation: &str, status: &tonic::Status) -> PrefixdError {
    let code = status.code();
    match connect_cause(status) {
        Some(cause) => invalid(&format!("{operation} RPC failed: {code:?}: {cause}")),
        None => invalid(&format!("{operation} RPC failed: {code:?}")),
    }
}

/// A reconnect failure reaches a call as a status whose source chain holds the
/// cause, so the retry log names it.
fn warn_retry(operation: &str, attempt: u32, status: &tonic::Status) {
    tracing::warn!(
        operation,
        attempt = attempt + 1,
        code = ?status.code(),
        cause = connect_cause(status).as_deref().unwrap_or_default(),
        "retrying rustbgpd RPC"
    );
}

fn generation(value: Option<pb::LeaseGeneration>) -> Result<LeaseGeneration> {
    value
        .map(|generation| LeaseGeneration {
            incarnation: generation.incarnation,
            sequence: generation.sequence,
        })
        .ok_or_else(|| invalid("missing lease generation"))
}

/// How to reach the daemon, decided from configuration alone.
enum Transport {
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    Tcp(Box<Endpoint>),
    /// `https://`: the endpoint keeps the request origin and timeouts, and
    /// [`TlsDial`] makes each connection.
    Tls(Box<Endpoint>, TlsDial),
}

/// Every new connection to the daemon, initial or reconnect, gets this long
/// for TCP and, with `https://`, TLS.
///
/// A custom connector must enforce it itself and must not rely on
/// `Endpoint::connect_timeout`. tonic wraps that timeout around its connector
/// wrapper, so the error lacks `ConnectError`, a reconnect that times out
/// reaches the caller as `Unknown`, and durable calls do not retry it. An error
/// from inside the connector becomes `Unavailable`, which they do retry.
const CONNECT_BUDGET: Duration = Duration::from_secs(10);

/// Runs one connector call within `CONNECT_BUDGET`; running out is `TimedOut`.
async fn within_connect_budget<T>(
    connect: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    tokio::time::timeout(CONNECT_BUDGET, connect)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out"))?
}

/// The initial connection, bounded as a whole. This bound and the connector's
/// both use `CONNECT_BUDGET`, and either one expiring reports a timeout.
/// `target` is the endpoint's host and port (or Unix socket path), never its
/// userinfo.
async fn bounded_connect(
    target: &str,
    connect: impl Future<Output = std::result::Result<Channel, tonic::transport::Error>>,
) -> anyhow::Result<Channel> {
    let cause = match tokio::time::timeout(CONNECT_BUDGET, connect).await {
        Ok(Ok(channel)) => return Ok(channel),
        Ok(Err(error)) => connect_cause(&error).unwrap_or(Cow::Borrowed(cause::UNCLASSIFIED)),
        Err(_) => Cow::Borrowed(cause::TIMED_OUT),
    };
    anyhow::bail!("rustbgpd connection to {target} failed: {cause}")
}

/// `host:port` of a URI, with the scheme's default port, and never userinfo.
fn host_port(uri: &tonic::codegen::http::Uri) -> String {
    let port = uri
        .port_u16()
        .unwrap_or(if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        });
    format!("{}:{port}", uri.host().unwrap_or_default())
}

/// Why a connection to the daemon failed. Fixed causes never carry
/// peer-supplied text, addresses, certificate fields or credentials. Unix
/// socket owner-check refusals additionally name their safe path, mode and
/// UID. The connection-errors table in `docs/reference/speaker-backends.md`
/// lists every fixed cause; a test holds it to `ALL`.
mod cause {
    pub(super) const UNKNOWN_CA: &str = "TLS handshake failed: unknown CA: the server certificate \
         does not chain to ca_cert_path (or to the system store when ca_cert_path is unset)";
    pub(super) const NAME_MISMATCH: &str = "TLS handshake failed: name mismatch: the server \
         certificate is not valid for the endpoint host";
    pub(super) const CERT_DATES: &str =
        "TLS handshake failed: the server certificate is expired or not yet valid";
    pub(super) const CERT_INVALID: &str = "TLS handshake failed: the server certificate is invalid";
    pub(super) const NO_VERSION: &str =
        "TLS handshake failed: no common protocol version: prefixd requires TLS 1.3";
    /// Only when rustls itself finds no common group or suite.
    pub(super) const NO_KX_OR_SUITE: &str =
        "TLS handshake failed: no common key exchange group or cipher suite";
    /// `handshake_failure` covers any unacceptable parameter (RFC 8446 §6.2).
    pub(super) const REFUSED: &str = "TLS handshake failed: the server refused the handshake";
    pub(super) const CERT_REQUIRED: &str =
        "TLS handshake failed: the server requires a client certificate";
    pub(super) const CLIENT_CERT_REFUSED: &str =
        "TLS handshake failed: the server refused the client certificate";
    /// `access_denied` proves only that access control refused the peer.
    pub(super) const ACCESS_DENIED: &str = "TLS handshake failed: the server denied access, \
         for example because its policy rejects the client certificate";
    pub(super) const ALERT: &str = "TLS handshake failed: the server sent a TLS alert";
    pub(super) const NO_PARAMETERS: &str = "TLS handshake failed: no common TLS parameters";
    pub(super) const NOT_TLS: &str = "TLS handshake failed: the server did not speak TLS as \
         expected; is the endpoint a TLS listener?";
    pub(super) const TLS: &str = "TLS handshake failed: TLS error";
    pub(super) const NO_H2: &str = "the server did not negotiate HTTP/2 (ALPN h2)";
    pub(super) const DNS: &str = "DNS lookup of the endpoint host failed";
    pub(super) const REFUSED_CONNECTION: &str = "connection refused: nothing listens there";
    pub(super) const TIMED_OUT: &str = "connection timed out";
    pub(super) const NO_SOCKET: &str = "no such socket";
    pub(super) const PERMISSION_DENIED: &str = "permission denied";
    pub(super) const UNREACHABLE: &str = "host or network unreachable";
    pub(super) const CLOSED: &str = "the server closed the connection";
    pub(super) const UNCLASSIFIED: &str = "unclassified error";

    /// Every cause above, for the test that holds the reference to them.
    #[cfg(all(test, feature = "test-utils"))]
    pub(super) const ALL: &[&str] = &[
        UNKNOWN_CA,
        NAME_MISMATCH,
        CERT_DATES,
        CERT_INVALID,
        NO_VERSION,
        NO_KX_OR_SUITE,
        REFUSED,
        CERT_REQUIRED,
        CLIENT_CERT_REFUSED,
        ACCESS_DENIED,
        ALERT,
        NO_PARAMETERS,
        NOT_TLS,
        TLS,
        NO_H2,
        DNS,
        REFUSED_CONNECTION,
        TIMED_OUT,
        NO_SOCKET,
        PERMISSION_DENIED,
        UNREACHABLE,
        CLOSED,
        UNCLASSIFIED,
    ];
}

/// A refusal by prefixd's own connector, carrying its cause. A private type,
/// so no OS error of the same kind can pass for it.
#[derive(Debug)]
struct Refusal(&'static str);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Refusal {}

/// Why a connection to the daemon failed, read from the error's source chain.
/// `None` when the chain holds no connection failure, as for a status the
/// daemon returned.
fn connect_cause(error: &(dyn std::error::Error + 'static)) -> Option<Cow<'static, str>> {
    use rustls::{AlertDescription as Alert, CertificateError as Cert, PeerIncompatible as Peer};
    use std::io::ErrorKind;
    // `io::Error::source` skips the error it wraps, so step into it instead.
    fn next<'a>(
        error: &&'a (dyn std::error::Error + 'static),
    ) -> Option<&'a (dyn std::error::Error + 'static)> {
        match error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => Some(inner),
            None => error.source(),
        }
    }
    for error in std::iter::successors(Some(error), next) {
        if let Some(error) = error.downcast_ref::<rustls::Error>() {
            return Some(Cow::Borrowed(match error {
                rustls::Error::InvalidCertificate(Cert::UnknownIssuer) => cause::UNKNOWN_CA,
                rustls::Error::InvalidCertificate(
                    Cert::NotValidForName | Cert::NotValidForNameContext { .. },
                ) => cause::NAME_MISMATCH,
                rustls::Error::InvalidCertificate(
                    Cert::Expired
                    | Cert::ExpiredContext { .. }
                    | Cert::NotValidYet
                    | Cert::NotValidYetContext { .. },
                ) => cause::CERT_DATES,
                rustls::Error::InvalidCertificate(_) => cause::CERT_INVALID,
                rustls::Error::AlertReceived(Alert::ProtocolVersion)
                | rustls::Error::PeerIncompatible(
                    Peer::ServerTlsVersionIsDisabledByOurConfig
                    | Peer::ServerDoesNotSupportTls12Or13
                    | Peer::SupportedVersionsExtensionRequired,
                ) => cause::NO_VERSION,
                rustls::Error::PeerIncompatible(
                    Peer::NoKxGroupsInCommon | Peer::NoCipherSuitesInCommon,
                ) => cause::NO_KX_OR_SUITE,
                rustls::Error::AlertReceived(Alert::HandshakeFailure) => cause::REFUSED,
                rustls::Error::AlertReceived(Alert::NoApplicationProtocol) => cause::NO_H2,
                rustls::Error::AlertReceived(Alert::CertificateRequired) => cause::CERT_REQUIRED,
                rustls::Error::AlertReceived(
                    Alert::BadCertificate
                    | Alert::UnknownCA
                    | Alert::CertificateUnknown
                    | Alert::CertificateExpired
                    | Alert::CertificateRevoked
                    | Alert::UnsupportedCertificate,
                ) => cause::CLIENT_CERT_REFUSED,
                rustls::Error::AlertReceived(Alert::AccessDenied) => cause::ACCESS_DENIED,
                rustls::Error::AlertReceived(_) => cause::ALERT,
                rustls::Error::PeerIncompatible(_) => cause::NO_PARAMETERS,
                rustls::Error::InvalidMessage(_)
                | rustls::Error::PeerMisbehaved(_)
                | rustls::Error::InappropriateMessage { .. }
                | rustls::Error::InappropriateHandshakeMessage { .. } => cause::NOT_TLS,
                _ => cause::TLS,
            }));
        }
        // hyper-util's resolver failure; its type is private, its message fixed.
        if error.to_string() == "dns error" {
            return Some(Cow::Borrowed(cause::DNS));
        }
        if let Some(error) = error.downcast_ref::<std::io::Error>() {
            if let Some(Refusal(cause)) = error.get_ref().and_then(|inner| inner.downcast_ref()) {
                return Some(Cow::Borrowed(cause));
            }
            #[cfg(unix)]
            if let Some(refusal) = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<SocketRefusal>())
            {
                return Some(Cow::Owned(refusal.to_string()));
            }
            return Some(Cow::Borrowed(match error.kind() {
                ErrorKind::ConnectionRefused => cause::REFUSED_CONNECTION,
                ErrorKind::TimedOut => cause::TIMED_OUT,
                ErrorKind::NotFound => cause::NO_SOCKET,
                ErrorKind::PermissionDenied => cause::PERMISSION_DENIED,
                ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => cause::UNREACHABLE,
                ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof => cause::CLOSED,
                _ => continue,
            }));
        }
    }
    None
}

/// A TLS connection to the daemon under prefixd's own policy: TLS 1.3 only,
/// with the groups and cipher suites of `config::tls_provider`. tonic's TLS
/// client would take the process default provider and allow TLS 1.2.
#[derive(Clone)]
struct TlsDial {
    /// The configured `https://` endpoint, which the TCP connector resolves.
    uri: tonic::codegen::http::Uri,
    tcp: hyper_util::client::legacy::connect::HttpConnector,
    server_name: rustls::pki_types::ServerName<'static>,
    config: std::sync::Arc<rustls::ClientConfig>,
}

impl TlsDial {
    /// Built from configuration alone. Credential files are read before the
    /// system CA store loads, as they were with tonic's client, so an
    /// unreadable file is reported as one. `system` loads the system CA store,
    /// and runs only when `ca_cert_path` is unset.
    fn new(
        config: &RustBgpdConfig,
        uri: &tonic::codegen::http::Uri,
        system: impl FnOnce() -> Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> anyhow::Result<Self> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
        let ca = config
            .ca_cert_path
            .as_deref()
            .map(read_tls_file)
            .transpose()?;
        let identity = match (&config.client_cert_path, &config.client_key_path) {
            (Some(cert), Some(key)) => Some((read_tls_file(cert)?, read_tls_file(key)?)),
            _ => None,
        };
        let invalid = || anyhow::anyhow!("invalid rustbgpd TLS configuration");
        // A file without a certificate is a configuration error, not an empty list.
        let certificates = |pem: &[u8]| {
            CertificateDer::pem_slice_iter(pem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .ok()
                .filter(|certificates| !certificates.is_empty())
                .ok_or_else(invalid)
        };
        // `ca_cert_path` replaces the system store, so no public CA can vouch
        // for the speaker on the channel that adds and withdraws rules. Every
        // configured CA certificate must load, as for `http.tls.ca_path`.
        // Without it, the system store is required.
        let mut roots = rustls::RootCertStore::empty();
        match ca {
            Some(ca) => {
                for certificate in certificates(&ca)? {
                    roots.add(certificate).map_err(|_| invalid())?;
                }
            }
            None => {
                roots.add_parsable_certificates(system());
                if roots.is_empty() {
                    return Err(invalid());
                }
            }
        }
        let builder = rustls::ClientConfig::builder_with_provider(crate::config::tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
            .with_root_certificates(roots);
        let mut tls = match identity {
            Some((cert, key)) => builder
                .with_client_auth_cert(
                    certificates(&cert)?,
                    PrivateKeyDer::from_pem_slice(&key).map_err(|_| invalid())?,
                )
                .map_err(|_| invalid())?,
            None => builder.with_no_client_auth(),
        };
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let host = uri
            .host()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']');
        // As tonic configured it: happy eyeballs (300 ms) across address
        // families, and the budget shared among the resolved addresses.
        let mut tcp = hyper_util::client::legacy::connect::HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_nodelay(true);
        tcp.set_connect_timeout(Some(CONNECT_BUDGET));
        Ok(Self {
            server_name: ServerName::try_from(host)
                .map_err(|_| invalid())?
                .to_owned(),
            uri: uri.clone(),
            tcp,
            config: std::sync::Arc::new(tls),
        })
    }

    /// One connection, TCP and TLS together within `CONNECT_BUDGET`.
    async fn connect(
        self,
    ) -> std::io::Result<
        hyper_util::rt::TokioIo<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    > {
        within_connect_budget(async move {
            let tcp = tower::ServiceExt::oneshot(self.tcp, self.uri)
                .await
                .map_err(std::io::Error::other)?
                .into_inner();
            let tls = tokio_rustls::TlsConnector::from(self.config)
                .connect(self.server_name, tcp)
                .await?;
            // gRPC needs HTTP/2, which tonic's client also required.
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(std::io::Error::other(Refusal(cause::NO_H2)));
            }
            Ok(hyper_util::rt::TokioIo::new(tls))
        })
        .await
    }
}

type BearerMetadata = tonic::metadata::MetadataValue<tonic::metadata::Ascii>;

fn bearer_token(config: &RustBgpdConfig) -> anyhow::Result<String> {
    if config.bearer_token_env.is_empty() {
        return Ok(String::new());
    }
    std::env::var(&config.bearer_token_env)
        .map_err(|_| anyhow::anyhow!("rustbgpd bearer token environment variable is missing"))
}

/// Everything connecting checks before it dials, with no network or socket
/// access: the token, endpoint, transport security and TLS files.
fn prepare(
    config: &RustBgpdConfig,
    token: &str,
) -> anyhow::Result<(Transport, Option<BearerMetadata>)> {
    anyhow::ensure!(
        config.client_cert_path.is_some() == config.client_key_path.is_some(),
        "rustbgpd client certificate and key must be configured together"
    );
    anyhow::ensure!(
        !token.chars().any(char::is_whitespace),
        "invalid rustbgpd bearer token"
    );
    let token = if token.is_empty() {
        None
    } else {
        let mut value: BearerMetadata = format!("Bearer {token}")
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid rustbgpd bearer token"))?;
        value.set_sensitive(true);
        Some(value)
    };
    if let Some(path) = config.unix_socket_path()? {
        anyhow::ensure!(
            config.ca_cert_path.is_none() && config.client_cert_path.is_none(),
            "TLS options are not valid for rustbgpd Unix sockets"
        );
        #[cfg(unix)]
        return Ok((Transport::Unix(path), token));
        #[cfg(not(unix))]
        anyhow::bail!("rustbgpd Unix sockets are unsupported on this platform");
    }
    anyhow::ensure!(
        !config.endpoint.contains(['@', '?', '#'])
            && !config
                .endpoint
                .chars()
                .any(|c| c.is_whitespace() || c.is_control()),
        "invalid rustbgpd endpoint"
    );
    let uri: tonic::codegen::http::Uri = config
        .endpoint
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid rustbgpd endpoint"))?;
    anyhow::ensure!(
        uri.authority().is_some() && matches!(uri.path(), "" | "/"),
        "invalid rustbgpd endpoint"
    );
    let endpoint = |uri| Endpoint::from(uri).timeout(Duration::from_secs(30));
    let transport = match uri.scheme_str() {
        Some("http") => {
            let host = uri
                .host()
                .unwrap_or_default()
                .trim_start_matches('[')
                .trim_end_matches(']');
            anyhow::ensure!(
                host.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()),
                "plaintext rustbgpd requires a literal loopback address"
            );
            anyhow::ensure!(
                config.ca_cert_path.is_none() && config.client_cert_path.is_none(),
                "TLS options require HTTPS"
            );
            anyhow::ensure!(token.is_some(), "rustbgpd bearer token is required");
            // tonic's own TCP connector applies this timeout inside its
            // connector wrapper, so a timed-out reconnect is `Unavailable`.
            Transport::Tcp(Box::new(endpoint(uri).connect_timeout(CONNECT_BUDGET)))
        }
        Some("https") => {
            anyhow::ensure!(
                token.is_some() || config.client_cert_path.is_some(),
                "rustbgpd bearer token or client certificate is required"
            );
            let tls = TlsDial::new(config, &uri, || {
                rustls_native_certs::load_native_certs().certs
            })?;
            // tonic 0.14 cannot take a custom rustls `ClientConfig`, so
            // `TlsDial` makes every connection. tonic built with any of its
            // TLS features refuses an `https` URI without its own TLS client,
            // so the channel gets a placeholder that is never dialed, and
            // requests carry the configured scheme and authority through
            // `origin`. Endpoint TCP options (`connect_timeout`,
            // `tcp_nodelay`, `tcp_keepalive`, `local_address`) do not apply on
            // this path; `TlsDial` sets its own. Recheck this when upgrading
            // tonic.
            let placeholder = tonic::codegen::http::Uri::from_static("http://[::]:443");
            Transport::Tls(Box::new(endpoint(placeholder).origin(uri)), tls)
        }
        _ => anyhow::bail!("rustbgpd endpoint must use unix, http or https"),
    };
    Ok((transport, token))
}

/// Small credential files, read once at startup; synchronous so the check can
/// run them without a runtime.
fn read_tls_file(path: &str) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).map_err(|_| anyhow::anyhow!("cannot read rustbgpd TLS credential file"))
}

#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
enum SocketRefusal {
    #[error(
        "socket path {path} has no parent directory; prefixd requires mode 0700 or stricter and owner uid {expected_uid}"
    )]
    NoParent {
        path: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error(
        "socket directory {path} is a symbolic link, not a directory; prefixd requires 0700 or stricter and owner uid {expected_uid}"
    )]
    DirectorySymlink {
        path: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error(
        "socket directory {path} is not a directory; prefixd requires 0700 or stricter and owner uid {expected_uid}"
    )]
    DirectoryNotDirectory {
        path: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error(
        "socket directory {path} is owned by uid {actual}; prefixd requires 0700 or stricter and owner uid {expected_uid}"
    )]
    DirectoryOwner {
        path: std::path::PathBuf,
        actual: u32,
        expected_uid: u32,
    },
    #[error(
        "socket directory {path} has mode {actual:04o}; prefixd requires 0700 or stricter and owner uid {expected_uid}"
    )]
    DirectoryMode {
        path: std::path::PathBuf,
        actual: u32,
        expected_uid: u32,
    },
    #[error(
        "socket ancestor {path} is a symbolic link, not a directory; prefixd requires a directory owned by uid 0 or {expected_uid}"
    )]
    AncestorSymlink {
        path: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error(
        "socket ancestor {path} is not a directory; prefixd requires a directory owned by uid 0 or {expected_uid}"
    )]
    AncestorNotDirectory {
        path: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error(
        "socket ancestor {path} is owned by uid {actual}; prefixd requires owner uid 0 or {expected_uid}"
    )]
    AncestorOwner {
        path: std::path::PathBuf,
        actual: u32,
        expected_uid: u32,
    },
    #[error(
        "socket ancestor {path} has mode {actual:04o}; prefixd requires group and world write to be off or the sticky bit set (for example 0755 or 1777)"
    )]
    AncestorMode {
        path: std::path::PathBuf,
        actual: u32,
    },
    #[error(
        "socket {path} is a symbolic link, not a socket; prefixd requires a socket with mode 0600 or stricter owned by uid {expected_uid}"
    )]
    SocketSymlink {
        path: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error(
        "socket {path} is not a Unix socket; prefixd requires a socket with mode 0600 or stricter owned by uid {expected_uid}"
    )]
    SocketNotSocket {
        path: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error(
        "socket {path} is owned by uid {actual}; prefixd requires a socket with mode 0600 or stricter owned by uid {expected_uid}"
    )]
    SocketOwner {
        path: std::path::PathBuf,
        actual: u32,
        expected_uid: u32,
    },
    #[error(
        "socket {path} has mode {actual:04o}; prefixd requires 0600 or stricter and owner uid {expected_uid}"
    )]
    SocketMode {
        path: std::path::PathBuf,
        actual: u32,
        expected_uid: u32,
    },
    #[error(
        "socket directory {path} resolves to {canonical}; prefixd requires a real directory path with mode 0700 or stricter and owner uid {expected_uid}"
    )]
    ParentNotCanonical {
        path: std::path::PathBuf,
        canonical: std::path::PathBuf,
        expected_uid: u32,
    },
    #[error("socket {path} is served by peer uid {actual}; prefixd requires uid {expected_uid}")]
    PeerUid {
        path: std::path::PathBuf,
        actual: u32,
        expected_uid: u32,
    },
}

/// Filesystem facts used by the socket-path checks. Pure checks below make
/// every refusal testable without privileged owners or modes.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct SocketPathFacts {
    is_directory: bool,
    is_socket: bool,
    is_symlink: bool,
    uid: u32,
    mode: u32,
}

#[cfg(unix)]
impl SocketPathFacts {
    fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let file_type = metadata.file_type();
        Self {
            is_directory: file_type.is_dir(),
            is_socket: file_type.is_socket(),
            is_symlink: file_type.is_symlink(),
            uid: metadata.uid(),
            mode: metadata.mode() & 0o7777,
        }
    }
}

#[cfg(unix)]
fn denied(refusal: SocketRefusal) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, refusal)
}

#[cfg(unix)]
fn check_socket_directory(
    path: &std::path::Path,
    own_uid: u32,
    facts: SocketPathFacts,
) -> std::result::Result<(), SocketRefusal> {
    let path = path.to_path_buf();
    if facts.is_symlink {
        return Err(SocketRefusal::DirectorySymlink {
            path,
            expected_uid: own_uid,
        });
    }
    if !facts.is_directory {
        return Err(SocketRefusal::DirectoryNotDirectory {
            path,
            expected_uid: own_uid,
        });
    }
    if facts.uid != own_uid {
        return Err(SocketRefusal::DirectoryOwner {
            path,
            actual: facts.uid,
            expected_uid: own_uid,
        });
    }
    if facts.mode & 0o077 != 0 {
        return Err(SocketRefusal::DirectoryMode {
            path,
            actual: facts.mode,
            expected_uid: own_uid,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn check_socket_ancestor(
    path: &std::path::Path,
    own_uid: u32,
    facts: SocketPathFacts,
) -> std::result::Result<(), SocketRefusal> {
    let path = path.to_path_buf();
    if facts.is_symlink {
        return Err(SocketRefusal::AncestorSymlink {
            path,
            expected_uid: own_uid,
        });
    }
    if !facts.is_directory {
        return Err(SocketRefusal::AncestorNotDirectory {
            path,
            expected_uid: own_uid,
        });
    }
    if facts.uid != 0 && facts.uid != own_uid {
        return Err(SocketRefusal::AncestorOwner {
            path,
            actual: facts.uid,
            expected_uid: own_uid,
        });
    }
    if facts.mode & 0o022 != 0 && facts.mode & 0o1000 == 0 {
        return Err(SocketRefusal::AncestorMode {
            path,
            actual: facts.mode,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn check_socket_file(
    path: &std::path::Path,
    own_uid: u32,
    facts: SocketPathFacts,
) -> std::result::Result<(), SocketRefusal> {
    let path = path.to_path_buf();
    if facts.is_symlink {
        return Err(SocketRefusal::SocketSymlink {
            path,
            expected_uid: own_uid,
        });
    }
    if !facts.is_socket {
        return Err(SocketRefusal::SocketNotSocket {
            path,
            expected_uid: own_uid,
        });
    }
    if facts.uid != own_uid {
        return Err(SocketRefusal::SocketOwner {
            path,
            actual: facts.uid,
            expected_uid: own_uid,
        });
    }
    if facts.mode & 0o077 != 0 {
        return Err(SocketRefusal::SocketMode {
            path,
            actual: facts.mode,
            expected_uid: own_uid,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn check_socket_parent(
    path: &std::path::Path,
    canonical: &std::path::Path,
    own_uid: u32,
) -> std::result::Result<(), SocketRefusal> {
    if canonical != path {
        return Err(SocketRefusal::ParentNotCanonical {
            path: path.to_path_buf(),
            canonical: canonical.to_path_buf(),
            expected_uid: own_uid,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn check_socket_peer(
    path: &std::path::Path,
    own_uid: u32,
    peer_uid: u32,
) -> std::result::Result<(), SocketRefusal> {
    if peer_uid != own_uid {
        return Err(SocketRefusal::PeerUid {
            path: path.to_path_buf(),
            actual: peer_uid,
            expected_uid: own_uid,
        });
    }
    Ok(())
}

#[cfg(unix)]
async fn connect_owner_socket(path: &std::path::Path) -> std::io::Result<tokio::net::UnixStream> {
    let uid = rustix::process::geteuid().as_raw();
    let parent = path.parent().ok_or_else(|| {
        denied(SocketRefusal::NoParent {
            path: path.to_path_buf(),
            expected_uid: uid,
        })
    })?;
    for (depth, ancestor) in parent.ancestors().enumerate() {
        let directory = tokio::fs::symlink_metadata(ancestor).await?;
        let facts = SocketPathFacts::of(&directory);
        if depth == 0 {
            check_socket_directory(ancestor, uid, facts).map_err(denied)?;
        } else {
            check_socket_ancestor(ancestor, uid, facts).map_err(denied)?;
        }
    }
    let socket = tokio::fs::symlink_metadata(path).await?;
    check_socket_file(path, uid, SocketPathFacts::of(&socket)).map_err(denied)?;
    let canonical = tokio::fs::canonicalize(parent).await?;
    check_socket_parent(parent, &canonical, uid).map_err(denied)?;
    let stream = tokio::net::UnixStream::connect(path).await?;
    check_socket_peer(path, uid, stream.peer_cred()?.uid()).map_err(denied)?;
    Ok(stream)
}

use super::RUSTBGPD_MAX_PORTS_PER_LIST as MAX_PORTS_PER_LIST;

/// Components in strictly ascending type order; the daemon does not reorder them.
fn encode_match(nlri: &FlowSpecNlri) -> Result<(i32, Vec<pb::FlowSpecComponent>)> {
    encode_components(nlri, false)
}

/// `return_leg` admits only a guarded diversion's destination-less return
/// shape (ADR 030 R2); every other rule keeps the ordinary invariants.
fn encode_components(
    nlri: &FlowSpecNlri,
    return_leg: bool,
) -> Result<(i32, Vec<pb::FlowSpecComponent>)> {
    if return_leg {
        if !crate::bgp::is_return_shape(nlri) {
            return Err(invalid("invalid diversion return leg"));
        }
    } else if nlri.src_prefix.is_some()
        || nlri.scope.is_some()
        || nlri.tcp_flags.is_some()
        || nlri.has_icmp_match()
    {
        nlri.validate()
            .map_err(|error| invalid(&error.to_string()))?;
    }
    let prefix = if nlri.dst_prefix.is_empty() && (nlri.scope.is_some() || return_leg) {
        None
    } else {
        let prefix: ipnet::IpNet = nlri
            .dst_prefix
            .parse()
            .map_err(|_| invalid("invalid destination prefix"))?;
        if prefix != prefix.trunc() {
            return Err(invalid("destination prefix has host bits"));
        }
        Some(prefix)
    };
    let mut components = Vec::new();
    if let Some(prefix) = prefix {
        components.push(pb::FlowSpecComponent {
            r#type: 1,
            prefix: prefix.to_string(),
            ..Default::default()
        });
    }
    if let Some(source) = &nlri.src_prefix {
        components.push(pb::FlowSpecComponent {
            r#type: 2,
            prefix: crate::domain::canonical_source_prefix(source)
                .map_err(|error| invalid(&error.to_string()))?,
            ..Default::default()
        });
    }
    if let Some(protocol) = nlri.protocol {
        components.push(pb::FlowSpecComponent {
            r#type: 3,
            value: format!("={protocol}"),
            ..Default::default()
        });
    }
    let mut ports = nlri.dst_ports.clone();
    ports.sort_unstable();
    // Source ports are an equality set (ADR 028); the eight-term cap applies to both lists.
    for (r#type, ports) in [
        (5, ports),
        (6, crate::domain::canonical_ports(&nlri.src_ports)),
    ] {
        if ports.len() > MAX_PORTS_PER_LIST {
            return Err(invalid("at most eight ports per list are supported"));
        }
        if !ports.is_empty() {
            components.push(pb::FlowSpecComponent {
                r#type,
                value: ports
                    .iter()
                    .map(|port| format!("={port}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                ..Default::default()
            });
        }
    }
    for (r#type, value) in [(7, nlri.icmp_type), (8, nlri.icmp_code)] {
        if let Some(value) = value {
            components.push(pb::FlowSpecComponent {
                r#type,
                value: format!("={value}"),
                ..Default::default()
            });
        }
    }
    if let Some(flags) = &nlri.tcp_flags {
        // ANDed bitmask terms; the daemon sets the match bit on each.
        components.push(pb::FlowSpecComponent {
            r#type: 9,
            value: flags
                .terms()
                .iter()
                .map(|&(not, value)| format!("{}{value:#04x}", if not { "!" } else { "" }))
                .collect::<Vec<_>>()
                .join(" & "),
            ..Default::default()
        });
    }
    if let Some(range) = nlri.packet_length {
        components.push(pb::FlowSpecComponent {
            r#type: 10,
            value: format!(">={} & <={}", range.min, range.max),
            ..Default::default()
        });
    }
    if let Some(fragment) = nlri.fragment {
        // The daemon always sets the match bit on injected bitmask terms.
        components.push(pb::FlowSpecComponent {
            r#type: 12,
            value: format!("{:#04x}", fragment.bitmask()),
            ..Default::default()
        });
    }
    let family = match &nlri.scope {
        Some(scope) => scope.family.afi_safi(),
        None if nlri.ip_version() == crate::domain::IpVersion::V4 => 3,
        None => 4,
    };
    Ok((family, components))
}

/// Scope RTs are sorted by encoded value by rustbgpd, including raw duplicates.
fn encode_scope_targets(
    scope: Option<&VpnFlowSpecIdentity>,
    route_targets: &[String],
) -> Result<(Vec<String>, Vec<u64>)> {
    match scope {
        None if !route_targets.is_empty() => {
            return Err(invalid("global FlowSpec cannot carry scope route targets"));
        }
        Some(_) if route_targets.is_empty() => {
            return Err(invalid("VPN FlowSpec requires scope route targets"));
        }
        _ => {}
    }
    let mut targets = route_targets
        .iter()
        .map(|target| {
            Ok((
                route_target_bytes(target).map_err(|error| invalid(&error.to_string()))?,
                canonical_route_target(target).map_err(|error| invalid(&error.to_string()))?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    targets.sort_unstable_by_key(|(bytes, _)| *bytes);
    if targets.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        // Raw replay preserves duplicate scope RTs without a typed/raw twin.
        Ok((
            Vec::new(),
            targets.into_iter().map(|(bytes, _)| bytes).collect(),
        ))
    } else {
        Ok((
            targets.into_iter().map(|(_, text)| text).collect(),
            Vec::new(),
        ))
    }
}

fn encode(rule: &FlowSpecRule) -> Result<pb::AddFlowSpecRequest> {
    super::announcer::validate_add_scope(rule)?;
    let (afi_safi, components) = encode_match(&rule.nlri)?;
    let (route_targets, extended_communities) =
        encode_scope_targets(rule.nlri.scope.as_ref(), &rule.route_targets)?;
    let [action] = rule.actions.as_slice() else {
        return Err(invalid("exactly one FlowSpec action is required"));
    };
    action
        .validate()
        .map_err(|error| invalid(&error.to_string()))?;
    let action = if action.action_type == crate::domain::ActionType::Mark {
        pb::flow_spec_action::Action::TrafficMarking(pb::FlowSpecTrafficMarking {
            dscp: u32::from(action.dscp.ok_or_else(|| invalid("mark requires dscp"))?),
        })
    } else {
        pb::flow_spec_action::Action::TrafficRate(pb::FlowSpecTrafficRate {
            rate: action
                .traffic_rate_bytes_per_second()
                .map_err(|error| invalid(&error.to_string()))?,
        })
    };
    Ok(pb::AddFlowSpecRequest {
        afi_safi,
        components,
        rd: rule
            .nlri
            .scope
            .as_ref()
            .map_or_else(String::new, |scope| scope.rd().to_owned()),
        route_targets,
        extended_communities,
        actions: vec![pb::FlowSpecAction {
            action: Some(action),
        }],
        ..Default::default()
    })
}

fn numbers(value: &str) -> Result<Vec<u16>> {
    value
        .split(',')
        .map(|part| {
            let part = part.trim();
            part.strip_prefix("==")
                .or_else(|| part.strip_prefix('='))
                .ok_or_else(|| invalid("unsupported numeric expression"))?
                .parse()
                .map_err(|_| invalid("invalid numeric value"))
        })
        .collect()
}

fn decode(route: pb::FlowSpecRouteEntry, family: i32) -> Result<FlowSpecRule> {
    let scope = match family {
        3 | 4 if route.rd.is_empty() && route.route_targets.is_empty() => None,
        13 | 14 => {
            let family = if family == 13 {
                VpnFlowSpecFamily::Ipv4
            } else {
                VpnFlowSpecFamily::Ipv6
            };
            Some(
                VpnFlowSpecIdentity::new(family, &route.rd)
                    .map_err(|error| invalid(&error.to_string()))?,
            )
        }
        _ => return Err(invalid("invalid FlowSpec family or scope")),
    };
    // Leased rows carry an owner, generation and remaining time together (rustbgpd ADR-0141 §3).
    let leased = !route.injection_owner.is_empty();
    if leased != route.lease_generation.is_some() || leased != route.lease_remaining_ms.is_some() {
        return Err(invalid("inconsistent local rule lease fields"));
    }
    if route.peer_address != "0.0.0.0"
        || route.afi_safi != family
        || !route.communities.is_empty()
        || !route.as_path.is_empty()
        || !route.ipv6_extended_communities.is_empty()
        || route.admission_revision.is_some()
        || route.injection_owner.starts_with("guarded:")
    {
        return Err(invalid("unsupported local route attributes"));
    }
    let nlri = decode_components(&route.components, family, scope)?;
    if (nlri.dst_prefix.is_empty() && (nlri.scope.is_none() || nlri.src_prefix.is_none()))
        || route.actions.len() != 1
    {
        return Err(invalid("missing destination or unsupported actions"));
    }
    let (action, expected_ec) = match &route.actions[0].action {
        Some(pb::flow_spec_action::Action::TrafficRate(rate)) => {
            let bps = f64::from(rate.rate) * 8.0;
            if !bps.is_finite() || bps < 0.0 || bps >= u64::MAX as f64 || bps.fract() != 0.0 {
                return Err(invalid("invalid traffic rate"));
            }
            let action = if bps == 0.0 {
                FlowSpecAction::discard()
            } else {
                FlowSpecAction::police(bps as u64)
            };
            (action, (0x8006_u64 << 48) | u64::from(rate.rate.to_bits()))
        }
        Some(pb::flow_spec_action::Action::TrafficMarking(mark)) => {
            let dscp = u8::try_from(mark.dscp)
                .ok()
                .filter(|dscp| *dscp <= 63)
                .ok_or_else(|| invalid("DSCP must be between 0 and 63"))?;
            let action = FlowSpecAction::mark(dscp);
            let community = action
                .extended_community()
                .map_err(|error| invalid(&error.to_string()))?;
            (action, community)
        }
        _ => return Err(invalid("unsupported action")),
    };
    let mut expected_communities = vec![expected_ec];
    let mut targets = route
        .route_targets
        .iter()
        .map(|target| route_target_bytes(target).map_err(|error| invalid(&error.to_string())))
        .collect::<Result<Vec<_>>>()?;
    targets.sort_unstable();
    expected_communities.extend(targets);
    if route.extended_communities != expected_communities {
        return Err(invalid("unsupported or inconsistent extended communities"));
    }
    let rule = FlowSpecRule::new(nlri, action)
        .with_owner(route.injection_owner)
        .with_route_targets(route.route_targets);
    encode(&rule)?;
    Ok(rule)
}

/// Strict match components in ascending type order, in the exact form the
/// daemon renders for prefixd's injection; any other operator, term or bit fails.
pub(super) fn decode_components(
    components: &[pb::FlowSpecComponent],
    family: i32,
    scope: Option<VpnFlowSpecIdentity>,
) -> Result<FlowSpecNlri> {
    let mut nlri = FlowSpecNlri {
        scope,
        dst_prefix: String::new(),
        protocol: None,
        dst_ports: vec![],
        ..Default::default()
    };
    let mut previous = 0;
    for component in components {
        if component.r#type <= previous || component.offset != 0 {
            return Err(invalid("invalid component order or offset"));
        }
        previous = component.r#type;
        match component.r#type {
            1 | 2 if component.value.is_empty() => {
                let prefix: ipnet::IpNet = component
                    .prefix
                    .parse()
                    .map_err(|_| invalid("invalid prefix"))?;
                if prefix != prefix.trunc() || (prefix.addr().is_ipv4() != matches!(family, 3 | 13))
                {
                    return Err(invalid("invalid prefix family or host bits"));
                }
                if component.r#type == 1 {
                    nlri.dst_prefix = prefix.to_string();
                } else {
                    nlri.src_prefix = Some(prefix.to_string());
                }
            }
            3 if component.prefix.is_empty() => {
                let values = numbers(&component.value)?;
                if values.len() != 1 || values[0] > 255 {
                    return Err(invalid("unsupported protocol"));
                }
                nlri.protocol = Some(values[0] as u8);
            }
            5 if component.prefix.is_empty() => {
                nlri.dst_ports = numbers(&component.value)?;
                nlri.dst_ports.sort_unstable();
            }
            // ADR 028 components accept only the exact form the daemon renders for
            // prefixd's injection; any other operator, term or bit fails the read.
            6 if component.prefix.is_empty() => {
                let ports: Option<Vec<u16>> = component
                    .value
                    .split(", ")
                    .map(|term| term.strip_prefix("==")?.parse().ok())
                    .collect();
                nlri.src_ports = ports
                    .filter(|ports| {
                        ports.windows(2).all(|pair| pair[0] < pair[1])
                            && ports
                                .iter()
                                .map(|port| format!("=={port}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                                == component.value
                    })
                    .ok_or_else(|| invalid("unsupported source port expression"))?;
            }
            7 | 8 if component.prefix.is_empty() => {
                let value = component
                    .value
                    .strip_prefix("==")
                    .and_then(|text| text.parse::<u8>().ok())
                    .filter(|value| format!("=={value}") == component.value)
                    .ok_or_else(|| invalid("unsupported ICMP type or code expression"))?;
                if component.r#type == 7 {
                    nlri.icmp_type = Some(value);
                } else {
                    nlri.icmp_code = Some(value);
                }
            }
            9 if component.prefix.is_empty() => {
                let terms: Option<Vec<(bool, u16)>> = component
                    .value
                    .split(" & ")
                    .map(|term| {
                        let (not, term) = term
                            .strip_prefix('!')
                            .map_or((false, term), |term| (true, term));
                        let hex = term.strip_prefix("0x")?.strip_suffix("/match")?;
                        u16::from_str_radix(hex, 16)
                            .ok()
                            .filter(|value| format!("{value:04x}") == hex)
                            .map(|value| (not, value))
                    })
                    .collect();
                nlri.tcp_flags = Some(
                    terms
                        .as_deref()
                        .and_then(TcpFlagsMatch::from_terms)
                        .ok_or_else(|| invalid("unsupported TCP flags expression"))?,
                );
            }
            10 if component.prefix.is_empty() => {
                let range = component
                    .value
                    .strip_prefix(">=")
                    .and_then(|value| value.split_once(" & <="))
                    .and_then(|(min, max)| {
                        Some(PacketLengthRange {
                            min: min.parse().ok()?,
                            max: max.parse().ok()?,
                        })
                    })
                    .filter(|range| format!(">={} & <={}", range.min, range.max) == component.value)
                    .ok_or_else(|| invalid("unsupported packet length expression"))?;
                nlri.packet_length = Some(range);
            }
            12 if component.prefix.is_empty() && component.value == "0x0002/match" => {
                nlri.fragment = Some(FragmentMatch::NonFirst);
            }
            _ => return Err(invalid("unsupported component")),
        }
    }
    Ok(nlri)
}

fn encode_blackhole(route: &BlackholeRoute) -> pb::AddPathRequest {
    // ORIGIN IGP, empty AS_PATH, no LOCAL_PREF or MED, path_id 0 (ADR 027).
    pb::AddPathRequest {
        prefix: route.prefix().addr().to_string(),
        prefix_length: route.prefix().prefix_len().into(),
        next_hop: route.next_hop().to_string(),
        origin: 0,
        communities: route.communities().to_vec(),
        large_communities: route
            .large_communities()
            .iter()
            .map(|[global, first, second]| format!("{global}:{first}:{second}"))
            .collect(),
        path_id: 0,
        ..Default::default()
    }
}

fn path_add_outcome(response: Option<pb::AddPathResponse>) -> Result<AddOutcome> {
    match response.map(|response| pb::PathInjectOutcome::try_from(response.outcome)) {
        Some(Ok(pb::PathInjectOutcome::Created)) => Ok(AddOutcome::Created),
        Some(Ok(pb::PathInjectOutcome::Replaced)) => Ok(AddOutcome::Replaced),
        Some(Ok(pb::PathInjectOutcome::Unchanged)) => Ok(AddOutcome::Unchanged),
        _ => Err(invalid("missing or unsupported rustbgpd injection outcome")),
    }
}

/// Malformed rows make the view untrustworthy and fail the whole read. A
/// well-formed local row that is not prefixd-shaped is returned as unrecognized.
fn decode_blackhole(
    route: pb::Route,
    family: i32,
    inventory: &mut BlackholeInventory,
) -> Result<()> {
    if route.peer_address != "0.0.0.0" {
        return Err(invalid("row outside the local intent view"));
    }
    let address: std::net::IpAddr = route
        .prefix
        .parse()
        .map_err(|_| invalid("invalid local route prefix"))?;
    if address.is_ipv4() != (family == pb::AddressFamily::Ipv4Unicast as i32) {
        return Err(invalid("local route family mismatch"));
    }
    let prefix = u8::try_from(route.prefix_length)
        .ok()
        .and_then(|length| ipnet::IpNet::new(address, length).ok())
        .filter(|prefix| *prefix == prefix.trunc())
        .ok_or_else(|| invalid("invalid local route prefix"))?;
    let next_hop: std::net::IpAddr = route
        .next_hop
        .parse()
        .map_err(|_| invalid("invalid local route next hop"))?;
    let large = route
        .large_communities
        .iter()
        .map(|value| {
            let parts = value
                .split(':')
                .map(str::parse)
                .collect::<std::result::Result<Vec<u32>, _>>();
            parts
                .ok()
                .and_then(|parts| <[u32; 3]>::try_from(parts).ok())
                .ok_or_else(|| invalid("invalid local route large community"))
        })
        .collect::<Result<Vec<_>>>()?;
    // Leased rows carry an owner, generation and remaining time together (rustbgpd ADR-0141 §3).
    let leased = !route.injection_owner.is_empty();
    if leased != route.lease_generation.is_some() || leased != route.lease_remaining_ms.is_some() {
        return Err(invalid("inconsistent local route lease fields"));
    }
    let reason = if route.path_id != 0 {
        "nonzero path_id"
    } else if prefix.prefix_len() != prefix.max_prefix_len() {
        "not a host route"
    } else if route.origin != 0
        || !route.as_path.is_empty()
        || route.local_pref_attr.is_some()
        || route.med_attr.is_some()
        || !route.extended_communities.is_empty()
        || route.stale
        || route.llgr_stale
        || route.aggregator.is_some()
        || route.atomic_aggregate
    {
        "unexpected path attributes"
    } else {
        match BlackholeRoute::new(prefix, next_hop, route.communities.clone(), large.clone()) {
            Err(_) => "next hop is not a same-family unicast address",
            // prefixd injects canonical communities that include BLACKHOLE.
            Ok(decoded)
                if decoded.communities() == route.communities
                    && decoded.large_communities() == large =>
            {
                let decoded = decoded.with_owner(route.injection_owner);
                // Zero remaining means expired with its withdrawal pending: lost, not retained.
                if route.lease_remaining_ms == Some(0) {
                    inventory.expired.push(decoded);
                } else {
                    inventory.routes.push(decoded);
                }
                return Ok(());
            }
            Ok(_) => "missing BLACKHOLE or non-canonical communities",
        }
    };
    inventory
        .unrecognized
        .push(UnrecognizedRoute { prefix, reason });
    Ok(())
}

fn acknowledge_local_intent(response: &pb::ListFlowSpecResponse) -> Result<()> {
    if !response.received_view || response.advertised_view || !response.routes.is_empty() {
        return Err(invalid("rustbgpd did not acknowledge local intent view"));
    }
    Ok(())
}

/// Classify discarded attempts only when the walk ends. A deadline or
/// cancellation during a restart leaves the walk failed, not recovered.
struct ReadAborts {
    read: &'static str,
    count: u32,
    recovered: bool,
}

impl ReadAborts {
    fn new(read: &'static str) -> Self {
        Self {
            read,
            count: 0,
            recovered: false,
        }
    }

    fn changed(&mut self) -> PrefixdError {
        self.count += 1;
        invalid(&format!(
            "{}: Aborted: speaker's view changed during the read",
            self.read
        ))
    }

    fn rpc_error(&mut self, status: &tonic::Status) -> PrefixdError {
        if status.code() == Code::Aborted {
            self.changed()
        } else {
            failed(self.read, status)
        }
    }
}

impl Drop for ReadAborts {
    fn drop(&mut self) {
        if self.count != 0 {
            let outcome = if self.recovered {
                "recovered"
            } else {
                "failed"
            };
            crate::observability::RUSTBGPD_READ_ABORTS
                .with_label_values(&[self.read, outcome])
                .inc_by(self.count.into());
        }
    }
}

/// Explicit, so a daemon default change cannot alter the walk.
const ROUTE_PAGE_SIZE: u32 = 100;

/// `ListFlowSpecRoutes` clamps larger pages to this size.
const FLOWSPEC_PAGE_SIZE: u32 = 1000;

/// Whole-walk attempts when the daemon aborts a FlowSpec walk between pages.
const FLOWSPEC_WALK_ATTEMPTS: u32 = 3;

/// 50-100 ms before the second attempt, then 100-200 ms.
fn flowspec_walk_backoff(attempt: u32) -> Duration {
    let base = 50_u64 << (attempt - 1);
    Duration::from_millis(base + u64::from(getrandom::u32().unwrap_or(0)) % base)
}

impl RustBgpdAnnouncer {
    /// Reads one family's retained local intent to the last page (ADR 023,
    /// paged FlowSpec inventory reads). `ABORTED` restarts the walk from the
    /// first page; `budget` bounds every page, attempt and backoff. `error`
    /// maps a final RPC failure into the caller's read-failure path. A walk
    /// never returns a partial set.
    async fn local_intent_rows<F, Fut>(
        read: &'static str,
        family: i32,
        budget: Duration,
        error: impl Fn(&tonic::Status) -> PrefixdError,
        mut page: F,
    ) -> Result<Vec<pb::ReceivedFlowSpecRouteEntry>>
    where
        F: FnMut(pb::ListFlowSpecRequest) -> Fut,
        Fut: Future<Output = std::result::Result<pb::ListFlowSpecResponse, tonic::Status>>,
    {
        let mut aborts = ReadAborts::new(read);
        let walk = async {
            for attempt in 1..=FLOWSPEC_WALK_ATTEMPTS {
                let mut rows = Vec::new();
                let mut token = String::new();
                let mut tokens = std::collections::HashSet::new();
                let mut snapshot = None;
                loop {
                    let request = pb::ListFlowSpecRequest {
                        afi_safi: family,
                        received_peer_address: "0.0.0.0".into(),
                        page_size: FLOWSPEC_PAGE_SIZE,
                        page_token: token.clone(),
                        ..Default::default()
                    };
                    let response = match page(request).await {
                        Ok(response) => response,
                        Err(status) if status.code() == Code::Aborted => {
                            if attempt == FLOWSPEC_WALK_ATTEMPTS {
                                return Err(aborts.changed());
                            }
                            aborts.count += 1;
                            tracing::debug!(
                                family,
                                attempt,
                                "speaker's view changed during the read; restarting FlowSpec walk"
                            );
                            tokio::time::sleep(flowspec_walk_backoff(attempt)).await;
                            break;
                        }
                        Err(status) => return Err(error(&status)),
                    };
                    acknowledge_local_intent(&response)?;
                    // Every paged reply carries its version and total count,
                    // including the final page and an empty view.
                    let page_version = response
                        .page_version
                        .ok_or_else(|| invalid("local intent read carried no page version"))?;
                    let reply_snapshot = (page_version, response.total_count);
                    if *snapshot.get_or_insert(reply_snapshot) != reply_snapshot {
                        return Err(aborts.changed());
                    }
                    // Peer restart retention cannot describe a local injection.
                    // Reject the walk before either reader classifies ownership.
                    for row in response.received_routes {
                        if row.route.as_ref().is_some_and(|r| r.stale || r.llgr_stale) {
                            return Err(invalid("stale local FlowSpec route"));
                        }
                        rows.push(row);
                    }
                    if rows.len() as u64 > response.total_count {
                        return Err(invalid("local intent read count mismatch"));
                    }
                    if response.next_page_token.is_empty() {
                        if rows.len() as u64 != response.total_count {
                            return Err(invalid("local intent read count mismatch"));
                        }
                        aborts.recovered = true;
                        return Ok(rows);
                    }
                    if !tokens.insert(response.next_page_token.clone()) {
                        return Err(invalid("local intent read did not advance"));
                    }
                    token = response.next_page_token;
                }
            }
            unreachable!("the last attempt returns")
        };
        tokio::time::timeout(budget, walk)
            .await
            .unwrap_or_else(|_| {
                Err(error(&tonic::Status::deadline_exceeded(
                    "FlowSpec walk deadline elapsed",
                )))
            })
    }
}

impl FlowSpecAnnouncer for RustBgpdAnnouncer {
    fn guarded_flowspec(&self) -> Option<&dyn super::GuardedFlowSpecSpeaker> {
        Some(self)
    }
    fn backend(&self) -> &'static str {
        "rustbgpd"
    }
    fn blackhole(&self) -> Option<&dyn BlackholeSpeaker> {
        Some(self)
    }
    fn injection_leases(&self) -> Option<&dyn InjectionLeases> {
        Some(self)
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
    fn daemon_health_observer(&self) -> Option<&dyn DaemonHealthObserver> {
        Some(self)
    }

    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(self)
    }
    fn export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
    fn match_support(&self) -> FlowSpecMatchSupport {
        // Types 6, 7, 8, 9, 10 and 12 parse and render alike in v0.88.0 and v0.90.3.
        FlowSpecMatchSupport::ALL
    }
}

impl RustBgpdAnnouncer {
    /// One logical FlowSpec add under `policy`: the reconciler retries durable
    /// intent, a caller holding the lifecycle mutex spends one bounded attempt.
    async fn add_flowspec(
        &self,
        rule: &FlowSpecRule,
        policy: RetryPolicy,
        auth: AddAuth<'_>,
    ) -> Result<()> {
        if !rule.owner.is_empty() {
            return Err(invalid("a leased rule needs AddLeasedFlowSpec"));
        }
        let payload = encode(rule)?;
        self.register_scope(rule.nlri.scope.as_ref())?;
        let response = self
            .mutation_call("AddFlowSpec", policy, Mutation::Add(auth), |left| {
                let request = self.request_within(payload.clone(), left);
                async move {
                    pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                        .add_flow_spec(request)
                        .await
                }
            })
            .await?;
        match pb::FlowSpecInjectOutcome::try_from(response.outcome) {
            Ok(
                pb::FlowSpecInjectOutcome::Created
                | pb::FlowSpecInjectOutcome::Replaced
                | pb::FlowSpecInjectOutcome::Unchanged,
            ) => {
                tracing::debug!(outcome = response.outcome, dst_prefix = %rule.nlri.dst_prefix, routing_scope = ?rule.nlri.scope, route_targets = ?rule.route_targets, "rustbgpd injection accepted");
                Ok(())
            }
            _ => Err(invalid("unsupported rustbgpd injection outcome")),
        }
    }

    async fn add_leased_flowspec(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        policy: RetryPolicy,
        auth: AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        // Never AddFlowSpec: a rejected leased add creates nothing and never falls back.
        if rule.owner.is_empty() {
            return Err(invalid("a leased add needs an injection owner"));
        }
        let encoded = encode(rule)?;
        self.register_scope(rule.nlri.scope.as_ref())?;
        let payload = pb::AddLeasedFlowSpecRequest {
            rule: Some(encoded),
            lease: Some(pb::InjectionLease {
                owner: rule.owner.clone(),
                lease_seconds,
            }),
        };
        let response = self
            .mutation_call("AddLeasedFlowSpec", policy, Mutation::Add(auth), |left| {
                let request = self.request_within(payload.clone(), left);
                async move {
                    pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                        .add_leased_flow_spec(request)
                        .await
                }
            })
            .await?;
        match response
            .result
            .map(|result| pb::FlowSpecInjectOutcome::try_from(result.outcome))
        {
            Some(Ok(
                pb::FlowSpecInjectOutcome::Created
                | pb::FlowSpecInjectOutcome::Replaced
                | pb::FlowSpecInjectOutcome::Unchanged,
            )) => {
                let generation = generation(response.generation)?;
                tracing::debug!(dst_prefix = %rule.nlri.dst_prefix, routing_scope = ?rule.nlri.scope, route_targets = ?rule.route_targets, "rustbgpd leased injection accepted");
                Ok(generation)
            }
            _ => Err(invalid("unsupported rustbgpd leased injection outcome")),
        }
    }

    async fn delete_flowspec(
        &self,
        rule: &FlowSpecRule,
        policy: RetryPolicy,
        turn: &Turn,
    ) -> Result<()> {
        let (afi_safi, components) = encode_match(&rule.nlri)?;
        self.register_scope(rule.nlri.scope.as_ref())?;
        // The recorded owner and never override_owner: a mismatch is FAILED_PRECONDITION.
        let payload = pb::DeleteFlowSpecRequest {
            afi_safi,
            components,
            allow_missing: true,
            owner: rule.owner.clone(),
            rd: rule
                .nlri
                .scope
                .as_ref()
                .map_or_else(String::new, |scope| scope.rd().to_owned()),
            ..Default::default()
        };
        let response = self
            .mutation_call("DeleteFlowSpec", policy, Mutation::Delete(turn), |left| {
                let mut client =
                    pb::injection_service_client::InjectionServiceClient::new(self.channel.clone());
                let request = self.request_within(payload.clone(), left);
                async move {
                    match client.delete_flow_spec(request).await {
                        Err(status) if status.code() == Code::NotFound => {
                            Ok(tonic::Response::new(pb::DeleteFlowSpecResponse {
                                outcome: 2,
                            }))
                        }
                        result => result,
                    }
                }
            })
            .await?;
        match pb::FlowSpecDeleteOutcome::try_from(response.outcome) {
            Ok(pb::FlowSpecDeleteOutcome::Deleted | pb::FlowSpecDeleteOutcome::NotPresent) => {
                tracing::debug!(outcome = response.outcome, dst_prefix = %rule.nlri.dst_prefix, routing_scope = ?rule.nlri.scope, route_targets = ?rule.route_targets, "rustbgpd withdrawal accepted");
                Ok(())
            }
            _ => Err(invalid("unsupported rustbgpd deletion outcome")),
        }
    }
}

#[async_trait]
impl FlowSpecWriter for RustBgpdAnnouncer {
    fn register_scope(&self, scope: Option<&VpnFlowSpecIdentity>) -> Result<()> {
        if let Some(scope) = scope {
            let bit = match scope.family {
                VpnFlowSpecFamily::Ipv4 => 1,
                VpnFlowSpecFamily::Ipv6 => 2,
            };
            self.vpn_families
                .fetch_or(bit, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    fn matches_nlri(&self, left: &FlowSpecNlri, right: &FlowSpecNlri) -> Result<bool> {
        Ok(left.scope == right.scope && encode_match(left)? == encode_match(right)?)
    }

    async fn announce(&self, rule: &FlowSpecRule, auth: AddAuth<'_>) -> Result<()> {
        self.add_flowspec(rule, RetryPolicy::Durable, auth).await
    }

    async fn announce_bounded(&self, rule: &FlowSpecRule, auth: AddAuth<'_>) -> Result<()> {
        self.add_flowspec(rule, RetryPolicy::Bounded, auth).await
    }

    async fn announce_leased(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        self.add_leased_flowspec(rule, lease_seconds, RetryPolicy::Durable, auth)
            .await
    }

    async fn announce_leased_bounded(
        &self,
        rule: &FlowSpecRule,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<LeaseGeneration> {
        self.add_leased_flowspec(rule, lease_seconds, RetryPolicy::Bounded, auth)
            .await
    }

    async fn withdraw(&self, rule: &FlowSpecRule, turn: &Turn) -> Result<()> {
        self.delete_flowspec(rule, RetryPolicy::Durable, turn).await
    }

    async fn withdraw_bounded(&self, rule: &FlowSpecRule, turn: &Turn) -> Result<()> {
        self.delete_flowspec(rule, RetryPolicy::Bounded, turn).await
    }
}
#[async_trait]
impl FlowSpecReader for RustBgpdAnnouncer {
    async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
        let mut rules = vec![];
        // The walk keeps the budget one family's single read could spend.
        let budget = RetryPolicy::Durable.attempt_deadline() * RetryPolicy::Durable.attempts();
        for family in self.inventory_families() {
            let rows = Self::local_intent_rows(
                "ListFlowSpecRoutes",
                family,
                budget,
                |status| failed("ListFlowSpecRoutes", status),
                |request| {
                    self.call("ListFlowSpecRoutes", move || {
                        let request = self.request(request.clone());
                        async move {
                            pb::rib_service_client::RibServiceClient::new(self.channel.clone())
                                .list_flow_spec_routes(request)
                                .await
                        }
                    })
                },
            )
            .await?;
            for row in rows {
                if !matches!(row.validation, 1 | 3) || row.path_id != 0 || !row.reason.is_empty() {
                    return Err(invalid("invalid local intent row"));
                }
                let route = row.route.ok_or_else(|| invalid("missing local route"))?;
                if route.injection_owner.starts_with("guarded:")
                    || route.admission_revision.is_some()
                {
                    // Account for the complete payload of our guarded rows before
                    // routing them to the separate diversion reader and lifecycle.
                    // Another owner's guarded rule is never ours to read or fail on.
                    if !guarded::foreign_guarded(&route) {
                        guarded::decode_guarded(route, family)?;
                    }
                    continue;
                }
                // Zero remaining means expired with its withdrawal pending: lost, not retained.
                let expired = route.lease_remaining_ms == Some(0);
                let rule = decode(route, family)?;
                if !expired {
                    rules.push(rule);
                }
            }
        }
        Ok(rules)
    }
}
impl RustBgpdAnnouncer {
    async fn add_blackhole(
        &self,
        route: &BlackholeRoute,
        policy: RetryPolicy,
        auth: AddAuth<'_>,
    ) -> Result<AddOutcome> {
        if !route.owner().is_empty() {
            return Err(invalid("a leased route needs AddLeasedPath"));
        }
        let payload = encode_blackhole(route);
        // OK is local Adj-RIB-In acceptance only.
        let response = self
            .mutation_call("AddPath", policy, Mutation::Add(auth), |left| {
                let request = self.request_within(payload.clone(), left);
                async move {
                    pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                        .add_path(request)
                        .await
                }
            })
            .await?;
        path_add_outcome(Some(response))
    }

    async fn add_leased_blackhole(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        policy: RetryPolicy,
        auth: AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        // Never AddPath: a rejected leased add creates nothing and never falls back.
        if route.owner().is_empty() {
            return Err(invalid("a leased add needs an injection owner"));
        }
        let payload = pb::AddLeasedPathRequest {
            path: Some(encode_blackhole(route)),
            lease: Some(pb::InjectionLease {
                owner: route.owner().into(),
                lease_seconds,
            }),
        };
        let response = self
            .mutation_call("AddLeasedPath", policy, Mutation::Add(auth), |left| {
                let request = self.request_within(payload.clone(), left);
                async move {
                    pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                        .add_leased_path(request)
                        .await
                }
            })
            .await?;
        let outcome = path_add_outcome(response.result)?;
        Ok((generation(response.generation)?, outcome))
    }

    async fn delete_blackhole(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        policy: RetryPolicy,
        turn: &Turn,
    ) -> Result<()> {
        super::require_host_route(prefix)?;
        // The recorded owner and never override_owner: a mismatch is FAILED_PRECONDITION.
        let payload = pb::DeletePathRequest {
            prefix: prefix.addr().to_string(),
            prefix_length: prefix.prefix_len().into(),
            path_id: 0,
            allow_missing: true,
            owner: owner.into(),
            ..Default::default()
        };
        let response = self
            .mutation_call("DeletePath", policy, Mutation::Delete(turn), |left| {
                let request = self.request_within(payload.clone(), left);
                async move {
                    pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                        .delete_path(request)
                        .await
                }
            })
            .await?;
        // allow_missing makes an absent route OK with NOT_PRESENT, so a retry or a
        // withdrawal after a daemon restart completes; NOT_FOUND is now an error.
        match pb::PathDeleteOutcome::try_from(response.outcome) {
            Ok(pb::PathDeleteOutcome::Deleted) => Ok(()),
            Ok(pb::PathDeleteOutcome::NotPresent) => {
                tracing::debug!(%prefix, "rustbgpd blackhole route already absent");
                Ok(())
            }
            _ => Err(invalid("unsupported rustbgpd deletion outcome")),
        }
    }
}

#[async_trait]
impl BlackholeSpeaker for RustBgpdAnnouncer {
    async fn announce_blackhole(
        &self,
        route: &BlackholeRoute,
        auth: AddAuth<'_>,
    ) -> Result<AddOutcome> {
        self.add_blackhole(route, RetryPolicy::Durable, auth).await
    }

    async fn announce_blackhole_bounded(
        &self,
        route: &BlackholeRoute,
        auth: AddAuth<'_>,
    ) -> Result<AddOutcome> {
        self.add_blackhole(route, RetryPolicy::Bounded, auth).await
    }

    async fn announce_leased_blackhole(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        self.add_leased_blackhole(route, lease_seconds, RetryPolicy::Durable, auth)
            .await
    }

    async fn announce_leased_blackhole_bounded(
        &self,
        route: &BlackholeRoute,
        lease_seconds: u32,
        auth: AddAuth<'_>,
    ) -> Result<(LeaseGeneration, AddOutcome)> {
        self.add_leased_blackhole(route, lease_seconds, RetryPolicy::Bounded, auth)
            .await
    }

    async fn withdraw_blackhole(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &Turn,
    ) -> Result<()> {
        self.delete_blackhole(prefix, owner, RetryPolicy::Durable, turn)
            .await
    }

    async fn withdraw_blackhole_bounded(
        &self,
        prefix: &ipnet::IpNet,
        owner: &str,
        turn: &Turn,
    ) -> Result<()> {
        self.delete_blackhole(prefix, owner, RetryPolicy::Bounded, turn)
            .await
    }

    async fn list_blackholes(&self) -> Result<BlackholeInventory> {
        let mut inventory = BlackholeInventory::default();
        for family in [
            pb::AddressFamily::Ipv4Unicast as i32,
            pb::AddressFamily::Ipv6Unicast as i32,
        ] {
            self.walk_local_blackholes(family, None, &mut inventory)
                .await?;
        }
        Ok(inventory)
    }

    async fn read_blackhole(&self, route: &BlackholeRoute) -> Result<BlackholeRouteRead> {
        super::require_host_route(&route.prefix())?;
        let family = if route.prefix().addr().is_ipv4() {
            pb::AddressFamily::Ipv4Unicast as i32
        } else {
            pb::AddressFamily::Ipv6Unicast as i32
        };
        let mut inventory = BlackholeInventory::default();
        self.walk_local_blackholes(family, Some(&route.prefix()), &mut inventory)
            .await?;
        if inventory
            .routes
            .iter()
            .chain(inventory.expired.iter())
            .any(|found| found.prefix() != route.prefix())
            || inventory
                .unrecognized
                .iter()
                .any(|found| found.prefix != route.prefix())
        {
            return Err(invalid(
                "exact local route read returned a different prefix",
            ));
        }
        let total = inventory.routes.len() + inventory.expired.len() + inventory.unrecognized.len();
        if total == 0 {
            return Ok(BlackholeRouteRead::Absent);
        }
        if total > 1 {
            return Ok(BlackholeRouteRead::Ambiguous);
        }
        if !inventory.expired.is_empty() {
            return Ok(BlackholeRouteRead::Expired);
        }
        if !inventory.unrecognized.is_empty() {
            return Ok(BlackholeRouteRead::Changed);
        }
        let found = &inventory.routes[0];
        if found == route {
            Ok(BlackholeRouteRead::Same)
        } else if found.owner() != route.owner() {
            Ok(BlackholeRouteRead::Foreign)
        } else {
            Ok(BlackholeRouteRead::Changed)
        }
    }
}

#[async_trait]
impl InjectionLeases for RustBgpdAnnouncer {
    async fn incarnation(&self) -> Result<u64> {
        self.rpc("CheckLiveness", || async {
            pb::control_service_client::ControlServiceClient::new(self.channel.clone())
                .check_liveness(self.request(pb::CheckLivenessRequest {}))
                .await
        })
        .await
        .map(|response| response.incarnation)
    }

    async fn observe_lease(&self, owner: &str) -> Result<Option<LeaseObservation>> {
        let request = pb::ListInjectionLeasesRequest {
            owner: owner.into(),
        };
        let response = self
            .call("ListInjectionLeases", || async {
                pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                    .list_injection_leases(self.request(request.clone()))
                    .await
            })
            .await
            .map_err(|status| match status.code() {
                Code::Unimplemented => PrefixdError::LeaseReadUnsupported,
                Code::DeadlineExceeded => PrefixdError::LeaseReadTimeout,
                _ => failed("ListInjectionLeases", &status),
            })?;
        match response.leases.as_slice() {
            [] => Ok(None),
            [lease] if lease.owner == owner => Ok(Some(LeaseObservation {
                generation: generation(lease.generation)?,
                remaining_ms: lease.lease_remaining_ms,
            })),
            _ => Err(invalid("lease listing ignored the owner filter")),
        }
    }

    async fn renew_lease(
        &self,
        owner: &str,
        generation: LeaseGeneration,
        lease_seconds: u32,
    ) -> Result<bool> {
        let request = pb::RenewLeaseRequest {
            owner: owner.into(),
            generation: Some(pb::LeaseGeneration {
                incarnation: generation.incarnation,
                sequence: generation.sequence,
            }),
            lease_seconds,
        };
        match self
            .call("RenewLease", || async {
                pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                    .renew_lease(self.request(request.clone()))
                    .await
            })
            .await
        {
            Ok(_) => Ok(true),
            // The status code remains authoritative even without ErrorInfo.
            Err(status) if status.code() == Code::FailedPrecondition => {
                let reason = match injection_refusal_reason(&status) {
                    Some(InjectionRefusalReason::GenerationNotLive) => {
                        InjectionRefusalReason::GenerationNotLive
                    }
                    _ => InjectionRefusalReason::Unspecified,
                };
                tracing::warn!(
                    reason = reason.as_str(),
                    "rustbgpd refused injection lease renewal"
                );
                Ok(false)
            }
            Err(status) => Err(failed("RenewLease", &status)),
        }
    }
}

#[async_trait]
impl DaemonHealthObserver for RustBgpdAnnouncer {
    async fn daemon_health(&self) -> Result<DaemonHealth> {
        let response = self
            .rpc("GetHealth", || async {
                pb::control_service_client::ControlServiceClient::new(self.channel.clone())
                    .get_health(self.request(pb::HealthRequest {}))
                    .await
            })
            .await?;
        Ok(DaemonHealth {
            version: if response.daemon_version.is_empty() {
                None
            } else {
                Some(response.daemon_version)
            },
            uptime_seconds: response.uptime_seconds,
            ready: response.healthy,
        })
    }
}

// Keep scope in the existing string identity: consumers use it as both a
// metric label and a UI row key. A bare link-local address aliases neighbors.
fn scoped_peer_address(address: &str, interface: &str) -> Result<String> {
    let address = address
        .parse::<std::net::IpAddr>()
        .map_err(|_| invalid("invalid peer address"))?;
    match address {
        std::net::IpAddr::V6(address) if address.is_unicast_link_local() => {
            validate_peer_interface(interface)?;
            Ok(format!("{address}%{interface}"))
        }
        _ if interface.is_empty() => Ok(address.to_string()),
        _ => Err(invalid("numbered peer has an interface scope")),
    }
}

fn validate_peer_interface(interface: &str) -> Result<()> {
    if !super::valid_peer_interface(interface) {
        return Err(invalid("invalid peer interface"));
    }
    Ok(())
}

fn decode_peer_status(peer: pb::NeighborState) -> Result<PeerStatus> {
    if peer.stale {
        return Err(invalid("stale rustbgpd peer state"));
    }
    let config = peer
        .config
        .ok_or_else(|| invalid("missing peer configuration"))?;
    let description = bounded_peer_description(&config.description);
    let admin_state = match peer.admin_state {
        0 => PeerAdminState::Unspecified,
        1 => PeerAdminState::Enabled,
        2 => PeerAdminState::OperatorDisabled,
        3 => PeerAdminState::ConfigAdminDown,
        4 => PeerAdminState::MaxPrefixLatched,
        5 => PeerAdminState::SessionCrashLatched,
        _ => PeerAdminState::AdminStateUnknown,
    };
    let state = match peer.state {
        1 => SessionState::Idle,
        2 => SessionState::Connect,
        3 => SessionState::Active,
        4 => SessionState::OpenSent,
        5 => SessionState::OpenConfirm,
        6 => SessionState::Established,
        _ => return Err(invalid("unknown peer state")),
    };
    let (name, address) = if config.address.is_empty() {
        validate_peer_interface(&config.interface)?;
        let name = format!("interface:{}", config.interface);
        let address = match pb::NeighborDiscoveryState::try_from(peer.discovery_state) {
            Ok(pb::NeighborDiscoveryState::Bound) => {
                let address = peer
                    .learned_peer_address
                    .parse::<std::net::Ipv6Addr>()
                    .map_err(|_| invalid("invalid learned peer address"))?;
                if !address.is_unicast_link_local() {
                    return Err(invalid("learned peer address is not link-local"));
                }
                scoped_peer_address(&peer.learned_peer_address, &config.interface)?
            }
            Ok(
                pb::NeighborDiscoveryState::InterfaceMissing
                | pb::NeighborDiscoveryState::LinkDown
                | pb::NeighborDiscoveryState::AwaitingDiscovery,
            ) if peer.learned_peer_address.is_empty() && !state.is_established() => name.clone(),
            _ => return Err(invalid("inconsistent interface-only peer discovery state")),
        };
        (name, address)
    } else {
        if !peer.learned_peer_address.is_empty()
            || peer.discovery_state != pb::NeighborDiscoveryState::Unspecified as i32
        {
            return Err(invalid("addressed peer has interface-only discovery state"));
        }
        let address = scoped_peer_address(&config.address, &config.interface)?;
        (address.clone(), address)
    };
    Ok(PeerStatus {
        name,
        address,
        state,
        description,
        admin_state,
        session_age_seconds: Some(peer.uptime_seconds as f64),
    })
}

fn decode_peer_statuses(peers: Vec<pb::NeighborState>) -> Result<Vec<PeerStatus>> {
    decode_peer_observations(peers, decode_peer_status)
}

/// Keep only canonical FlowSpec labels, deduplicated in report order.
fn canonical_flowspec_families(families: &[String]) -> Vec<String> {
    crate::doctor::FAMILIES
        .iter()
        .filter(|label| families.iter().any(|reported| reported.as_str() == **label))
        .map(|label| (*label).to_owned())
        .collect()
}

/// One RustBgpd neighbor row as both the session view and doctor family scope.
/// The configured families are the daemon's effective set (peer-group
/// inheritance and defaults resolved; empty means the ipv4_unicast default).
/// Negotiation is authoritative only for a fresh Established row with explicit
/// availability and a present session payload.
fn decode_doctor_peer(peer: pb::NeighborState) -> Result<(PeerStatus, PeerFamilies)> {
    let configured = peer
        .config
        .as_ref()
        .map(|config| canonical_flowspec_families(&config.families));
    let negotiated = if peer.state == pb::SessionState::Established as i32
        && peer.negotiation_available == Some(true)
    {
        peer.negotiated_session
            .as_ref()
            .map(|session| canonical_flowspec_families(&session.families))
    } else {
        None
    };
    let status = decode_peer_status(peer)?;
    Ok((
        status,
        PeerFamilies {
            configured,
            negotiated,
        },
    ))
}

/// The shared ListNeighbors row order and duplicate identity checks.
fn decode_peer_observations(
    peers: Vec<pb::NeighborState>,
    mut decode: impl FnMut(pb::NeighborState) -> Result<PeerStatus>,
) -> Result<Vec<PeerStatus>> {
    let mut names = std::collections::HashSet::new();
    let mut addresses = std::collections::HashSet::new();
    peers
        .into_iter()
        .filter(|peer| peer.retention_only != Some(true))
        .map(|peer| {
            let status = decode(peer)?;
            if !names.insert(status.name.clone()) || !addresses.insert(status.address.clone()) {
                return Err(invalid("peer observation repeated a neighbor identity"));
            }
            Ok(status)
        })
        .collect()
}

fn decode_doctor_peers(peers: Vec<pb::NeighborState>) -> Result<DoctorPeers> {
    let mut families = std::collections::BTreeMap::new();
    let sessions = decode_peer_observations(peers, |peer| {
        let (status, peer_families) = decode_doctor_peer(peer)?;
        families.insert(status.name.clone(), peer_families);
        Ok(status)
    })?;
    Ok(DoctorPeers { sessions, families })
}

fn decode_export(entry: pb::PathExportDispositionEntry) -> Result<PeerExport> {
    let peer_address = scoped_peer_address(&entry.peer_address, &entry.peer_interface)?;
    let disposition = match pb::PathExportDisposition::try_from(entry.disposition) {
        Ok(pb::PathExportDisposition::Committed) => ExportDisposition::Committed,
        Ok(pb::PathExportDisposition::Withheld) => ExportDisposition::Withheld,
        Ok(pb::PathExportDisposition::Pending) => ExportDisposition::Pending,
        Ok(pb::PathExportDisposition::NotEstablished) => ExportDisposition::NotEstablished,
        _ => return Err(invalid("unknown export disposition")),
    };
    Ok(PeerExport {
        peer_address,
        disposition,
        reason: entry.reason,
        explain_code: entry.explain_code,
        detail: entry.detail,
        advertised_path_id: entry.advertised_path_id,
    })
}

impl RustBgpdAnnouncer {
    async fn export_dispositions<F, Fut>(
        &self,
        operation: &'static str,
        page: F,
    ) -> Result<Option<Vec<PeerExport>>>
    where
        F: Fn(String) -> Fut + Send + Sync,
        Fut: Future<
                Output = std::result::Result<
                    tonic::Response<pb::ListPathExportDispositionsResponse>,
                    tonic::Status,
                >,
            > + Send,
    {
        let mut peers: Vec<PeerExport> = Vec::new();
        let mut page_token = String::new();
        let mut tokens = std::collections::HashSet::new();
        let mut aborts = ReadAborts::new(operation);
        loop {
            let response = match self.call(operation, || page(page_token.clone())).await {
                Ok(response) => response,
                // Absence after any page is an incomplete read, never an empty route.
                Err(status) if status.code() == Code::NotFound && page_token.is_empty() => {
                    aborts.recovered = true;
                    return Ok(None);
                }
                Err(status) if status.code() == Code::Aborted && aborts.count == 0 => {
                    tracing::debug!(
                        operation,
                        "speaker's view changed during the read; restarting export disposition walk"
                    );
                    aborts.count += 1;
                    peers.clear();
                    tokens.clear();
                    page_token.clear();
                    continue;
                }
                Err(status) => return Err(aborts.rpc_error(&status)),
            };
            for entry in response.peers {
                let peer = decode_export(entry)?;
                if peers
                    .iter()
                    .any(|seen| seen.peer_address == peer.peer_address)
                {
                    return Err(invalid("export disposition read repeated a peer"));
                }
                peers.push(peer);
            }
            if response.next_page_token.is_empty() {
                aborts.recovered = true;
                return Ok(Some(peers));
            }
            if !tokens.insert(response.next_page_token.clone()) {
                return Err(invalid("export disposition read did not advance"));
            }
            page_token = response.next_page_token;
        }
    }
}

#[async_trait]
impl ExportObserver for RustBgpdAnnouncer {
    async fn blackhole_exports(&self, prefix: &ipnet::IpNet) -> Result<Option<Vec<PeerExport>>> {
        self.export_dispositions("ListPathExportDispositions", |page_token| async move {
            pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                .list_path_export_dispositions(self.request(
                    pb::ListPathExportDispositionsRequest {
                        prefix: prefix.addr().to_string(),
                        prefix_length: prefix.prefix_len().into(),
                        path_id: 0,
                        page_size: ROUTE_PAGE_SIZE,
                        page_token,
                        include_configured: true,
                    },
                ))
                .await
        })
        .await
    }

    async fn flowspec_exports(&self, nlri: &FlowSpecNlri) -> Result<Option<Vec<PeerExport>>> {
        // A read-only key lookup; a diversion return leg is a valid key here.
        let (afi_safi, components) = encode_components(nlri, crate::bgp::is_return_shape(nlri))?;
        self.register_scope(nlri.scope.as_ref())?;
        let rd = nlri
            .scope
            .as_ref()
            .map_or_else(String::new, |scope| scope.rd().to_owned());
        self.export_dispositions("ListFlowSpecExportDispositions", |page_token| {
            let components = components.clone();
            let rd = rd.clone();
            async move {
                pb::injection_service_client::InjectionServiceClient::new(self.channel.clone())
                    .list_flow_spec_export_dispositions(self.request(
                        pb::ListFlowSpecExportDispositionsRequest {
                            afi_safi,
                            components,
                            page_size: ROUTE_PAGE_SIZE,
                            page_token,
                            include_configured: true,
                            rd,
                        },
                    ))
                    .await
            }
        })
        .await
    }

    fn export_batch_size(&self) -> usize {
        crate::bgp::MAX_EXPORT_KEYS
    }

    async fn blackhole_export_batch(
        &self,
        keys: &[ipnet::IpNet],
    ) -> Result<Vec<crate::bgp::ExportRead>> {
        export_batch::blackhole_batch(self, keys).await
    }

    async fn flowspec_export_batch(
        &self,
        keys: &[&FlowSpecNlri],
    ) -> Result<Vec<crate::bgp::ExportRead>> {
        export_batch::flowspec_batch(self, keys).await
    }
}

impl RustBgpdAnnouncer {
    /// Walks retained local injected intent for one family to the last page.
    /// Shared by the complete blackhole inventory and one exact-prefix read.
    async fn walk_local_blackholes(
        &self,
        family: i32,
        exact_prefix: Option<&ipnet::IpNet>,
        inventory: &mut BlackholeInventory,
    ) -> Result<()> {
        let mut page_token = String::new();
        let mut snapshot = None;
        let mut received = 0_u64;
        let (prefix_filter, prefix_filter_length, longer_prefixes) = match exact_prefix {
            Some(prefix) => (
                prefix.addr().to_string(),
                u32::from(prefix.prefix_len()),
                false,
            ),
            None => (String::new(), 0, false),
        };
        let mut aborts = ReadAborts::new("ListReceivedRoutes");
        loop {
            let response = self
                .call("ListReceivedRoutes", || async {
                    pb::rib_service_client::RibServiceClient::new(self.channel.clone())
                        .list_received_routes(self.request(pb::ListRoutesRequest {
                            neighbor_address: "0.0.0.0".into(),
                            afi_safi: family,
                            page_size: ROUTE_PAGE_SIZE,
                            page_token: page_token.clone(),
                            prefix_filter: prefix_filter.clone(),
                            prefix_filter_length,
                            longer_prefixes,
                            // Injected routes are not part of a startup
                            // selection release, so a page read during one
                            // is complete; `selection_release` is ignored.
                            accept_releasing: true,
                            // `live_paging` stays false: a live walk can
                            // miss a row added behind its cursor, so every
                            // page keeps the version fence.
                            ..Default::default()
                        }))
                        .await
                })
                .await
                .map_err(|status| aborts.rpc_error(&status))?;
            let version = response
                .page_version
                .ok_or_else(|| invalid("local intent read carried no page version"))?;
            let page = (version, response.total_count);
            if *snapshot.get_or_insert(page) != page {
                return Err(aborts.changed());
            }
            // Count wire rows, including expired and unrecognized routes.
            received += response.routes.len() as u64;
            if received > response.total_count
                || (response.next_page_token.is_empty() && received != response.total_count)
            {
                return Err(invalid("local intent read count mismatch"));
            }
            for route in response.routes {
                decode_blackhole(route, family, inventory)?;
            }
            if response.next_page_token.is_empty() {
                break;
            }
            if response.next_page_token == page_token {
                return Err(invalid("local intent read did not advance"));
            }
            page_token = response.next_page_token;
        }
        Ok(())
    }

    /// The one complete `ListNeighbors` walk shared by peer observations.
    async fn list_neighbors(&self) -> Result<pb::ListNeighborsResponse> {
        self.rpc("ListNeighbors", || async {
            pb::neighbor_service_client::NeighborServiceClient::new(self.channel.clone())
                .list_neighbors(self.request(pb::ListNeighborsRequest::default()))
                .await
        })
        .await
    }
}

#[async_trait]
impl PeerObserver for RustBgpdAnnouncer {
    async fn session_status(&self) -> Result<Vec<PeerStatus>> {
        let response = self.list_neighbors().await?;
        decode_peer_statuses(response.neighbors)
    }

    async fn doctor_peers(&self) -> Result<DoctorPeers> {
        let response = self.list_neighbors().await?;
        decode_doctor_peers(response.neighbors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ActionType;

    /// Octets of the largest UPDATE a peer can receive for `request`: the
    /// request's own attributes, plus what export may add per peer (a prepended
    /// 4-octet AS in both AS_PATH and AS4_PATH, LOCAL_PREF, MED, a 32-octet
    /// IPv6 next hop and an Add-Path identifier). RFC 4271 §4.3 and RFC 4760.
    fn worst_case_update_octets(request: &pb::AddPathRequest) -> usize {
        // Flags and type, then a 1-octet length or, above 255, a 2-octet one.
        let attribute = |value: usize| value + if value > 255 { 4 } else { 3 };
        let list = |count: usize, octets: usize| {
            if count == 0 {
                0
            } else {
                attribute(count * octets)
            }
        };
        let path_and_prefix = 4 + 1 + (request.prefix_length as usize).div_ceil(8);
        let reach = if request.prefix.parse::<std::net::Ipv4Addr>().is_ok() {
            attribute(4) + path_and_prefix // NEXT_HOP, NLRI in the body
        } else {
            // AFI, SAFI, next-hop length, global and link-local, reserved.
            attribute(2 + 1 + 1 + 32 + 1 + path_and_prefix)
        };
        let as_path = attribute(2 + 4 * (request.as_path.len() + 1));
        19 + 2 + 2 // header, withdrawn length, attribute length
            + attribute(1) // ORIGIN
            + 2 * as_path
            + attribute(4) // LOCAL_PREF
            + attribute(4) // MED
            + reach
            + list(request.communities.len(), 4)
            + list(request.extended_communities.len(), 8)
            + list(request.large_communities.len(), 12)
    }

    /// A blackhole built from a configuration at both community caps fits the
    /// 4,096-octet base BGP message in either family.
    #[test]
    fn blackhole_at_the_community_caps_fits_one_base_bgp_message() {
        use crate::config::{MAX_BLACKHOLE_COMMUNITIES, MAX_BLACKHOLE_LARGE_COMMUNITIES};
        let encoded = |prefix: &str, next_hop: &str, standard: u32, large: u32| {
            encode_blackhole(
                &BlackholeRoute::new(
                    prefix.parse().unwrap(),
                    next_hop.parse().unwrap(),
                    (0..standard).map(|n| (64496 << 16) | n).collect(),
                    (0..large).map(|n| [64496, n, 666]).collect(),
                )
                .unwrap(),
            )
        };
        let (standard, large) = (
            MAX_BLACKHOLE_COMMUNITIES as u32,
            MAX_BLACKHOLE_LARGE_COMMUNITIES as u32,
        );
        let ipv6 = encoded("2001:db8::1/128", "2001:db8::66", standard, large);
        let ipv4 = encoded("192.0.2.1/32", "192.0.2.66", standard, large);
        for request in [&ipv6, &ipv4] {
            // BLACKHOLE is added to the configured communities.
            assert_eq!(request.communities.len(), MAX_BLACKHOLE_COMMUNITIES + 1);
            assert_eq!(
                request.large_communities.len(),
                MAX_BLACKHOLE_LARGE_COMMUNITIES
            );
            assert!(request.as_path.is_empty() && request.extended_communities.is_empty());
            assert!(request.local_pref.is_none() && request.med.is_none());
        }
        // The figures in the configuration reference.
        assert_eq!(worst_case_update_octets(&ipv6), 772);
        assert_eq!(worst_case_update_octets(&ipv4), 727);
        assert!(worst_case_update_octets(&ipv6) <= 4096);
        // Control: the measure refuses lists an unbounded configuration allowed.
        let unbounded = encoded("2001:db8::1/128", "2001:db8::66", 1024, 0);
        assert!(worst_case_update_octets(&unbounded) > 4096);
        let unbounded = encoded("2001:db8::1/128", "2001:db8::66", 16_384, 0);
        assert!(worst_case_update_octets(&unbounded) > 65_535);
    }

    /// Octets of the largest UPDATE a peer can receive for a FlowSpec
    /// `request`: its own attributes plus what export may add per peer, as for
    /// a blackhole. The NLRI follows RFC 8955 §4.1 (a 1-octet length below 240,
    /// otherwise 2) with the 8-octet RD of RFC 8955 §8, and IPv6 prefixes carry
    /// the RFC 8956 offset octet. Each operator term is an operator octet and
    /// the smallest value width. Actions and scope route targets are RFC 4360
    /// extended communities, except an IPv6 target-IP redirect, which is a
    /// 20-octet RFC 5701 community in its own attribute.
    fn worst_case_flowspec_update_octets(request: &pb::AddFlowSpecRequest) -> usize {
        let attribute = |value: usize| value + if value > 255 { 4 } else { 3 };
        let list = |count: usize, octets: usize| {
            if count == 0 {
                0
            } else {
                attribute(count * octets)
            }
        };
        let ipv6 = matches!(request.afi_safi, 4 | 14);
        let components: usize = request
            .components
            .iter()
            .map(|component| {
                1 + if matches!(component.r#type, 1 | 2) {
                    let (_, length) = component.prefix.split_once('/').unwrap();
                    1 + usize::from(ipv6) + length.parse::<usize>().unwrap().div_ceil(8)
                } else {
                    component
                        .value
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .filter(|term| !term.is_empty())
                        .map(|term| {
                            let value = match term.strip_prefix("0x") {
                                Some(hex) => u64::from_str_radix(hex, 16),
                                None => term.parse(),
                            }
                            .unwrap();
                            1 + match value {
                                0..=0xff => 1,
                                0x100..=0xffff => 2,
                                _ => 4,
                            }
                        })
                        .sum()
                }
            })
            .sum();
        let nlri = if request.rd.is_empty() { 0 } else { 8 } + components;
        let nlri = nlri + if nlri < 240 { 1 } else { 2 };
        let ipv6_redirects = request
            .actions
            .iter()
            .filter(|action| {
                matches!(&action.action,
                    Some(pb::flow_spec_action::Action::RedirectIp(target))
                        if target.address.contains(':'))
            })
            .count();
        let extended = request.actions.len() - ipv6_redirects
            + request.route_targets.len()
            + request.extended_communities.len();
        19 + 2 + 2 // header, withdrawn length, attribute length
            + attribute(1) // ORIGIN
            + 2 * attribute(2 + 4) // AS_PATH and AS4_PATH, one prepended AS each
            + attribute(4) // LOCAL_PREF
            + attribute(4) // MED
            // AFI, SAFI, next-hop length, a 32-octet next hop, reserved, Add-Path ID.
            + attribute(2 + 1 + 1 + 32 + 1 + 4 + nlri)
            + list(request.communities.len(), 4)
            + list(extended, 8)
            + list(ipv6_redirects + request.ipv6_extended_communities.len(), 20)
    }

    /// The largest VPN FlowSpec rule prefixd builds, in a scope at the
    /// route-target cap, fits the 4,096-octet base BGP message. A guarded VPN
    /// diversion to an IPv6 target is the largest: its RFC 5701 redirect is
    /// larger than the one extended community of an ordinary rule's action or
    /// a VRF redirect.
    #[test]
    fn vpn_flowspec_at_the_route_target_cap_fits_one_base_bgp_message() {
        use crate::bgp::GuardedRule;
        use crate::config::MAX_VPN_ROUTE_TARGETS;
        // The largest admissible IPv6 match: both host prefixes, UDP, eight
        // two-octet ports in each list and a packet length range. TCP flags
        // need TCP, and a fragment cannot share a rule with source ports.
        let rule = |targets: usize| {
            FlowSpecRule::new(
                FlowSpecNlri {
                    scope: Some(
                        VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv6, "64500:40").unwrap(),
                    ),
                    dst_prefix: "2001:db8::1/128".into(),
                    src_prefix: Some("2001:db8:1::1/128".into()),
                    protocol: Some(17),
                    dst_ports: (1024..1032).collect(),
                    src_ports: (2048..2056).collect(),
                    packet_length: Some(PacketLengthRange {
                        min: 512,
                        max: 1500,
                    }),
                    ..Default::default()
                },
                FlowSpecAction::discard(),
            )
            .with_route_targets((0..targets).map(|n| format!("64500:{n}")).collect())
        };
        let diversion = |rule: FlowSpecRule, target: Option<&str>, vrf: Option<&str>| GuardedRule {
            nlri: rule.nlri,
            route_targets: rule.route_targets,
            target: target.map(|target| target.parse().unwrap()),
            redirect_route_target: vrf.map(str::to_owned),
            owner: "prefixd.scrub.a".into(),
            revision: 1,
            export_community: None,
        };
        let at_cap = rule(MAX_VPN_ROUTE_TARGETS);
        let ordinary = encode(&at_cap).unwrap();
        let to_vrf =
            guarded::encode_guarded(&diversion(at_cap.clone(), None, Some("64500:888"))).unwrap();
        let to_ip = guarded::encode_guarded(&diversion(at_cap.clone(), Some("2001:db8::99"), None))
            .unwrap();
        for request in [&ordinary, &to_vrf, &to_ip] {
            assert_eq!(request.rd, "64500:40");
            assert_eq!(request.route_targets.len(), MAX_VPN_ROUTE_TARGETS);
            assert_eq!(request.components.len(), 6);
            assert_eq!(request.actions.len(), 1);
            assert!(request.communities.is_empty() && request.extended_communities.is_empty());
        }
        // The figures in the configuration reference.
        assert_eq!(worst_case_flowspec_update_octets(&ordinary), 478);
        assert_eq!(worst_case_flowspec_update_octets(&to_vrf), 478);
        assert_eq!(worst_case_flowspec_update_octets(&to_ip), 493);
        // The export community rides only a global return leg, which has no RD
        // or scope targets, and a diversion has exactly one redirect.
        let mut with_community = diversion(at_cap.clone(), Some("2001:db8::99"), None);
        with_community.export_community = Some("64496:100".into());
        assert!(guarded::encode_guarded(&with_community).is_err());
        let both = diversion(at_cap, Some("2001:db8::99"), Some("64500:888"));
        assert!(guarded::encode_guarded(&both).is_err());
        // Control: the measure refuses a scope an unbounded configuration allowed.
        let unbounded =
            guarded::encode_guarded(&diversion(rule(512), Some("2001:db8::99"), None)).unwrap();
        assert!(worst_case_flowspec_update_octets(&unbounded) > 4096);
    }

    #[test]
    fn default_max_ports_guardrail_fits_under_the_encoder_cap() {
        let guardrails: crate::config::GuardrailsConfig = crate::config::parse_yaml("{}").unwrap();
        // The default is FRR's five values per component, below the encoder cap.
        assert_eq!(guardrails.max_ports, 5);
        assert!(guardrails.max_ports <= MAX_PORTS_PER_LIST);
        let at_cap = FlowSpecNlri {
            dst_prefix: "192.0.2.1/32".into(),
            protocol: Some(17),
            dst_ports: (1..=8).collect(),
            src_ports: (11..=18).collect(),
            ..Default::default()
        };
        encode_match(&at_cap).unwrap();
        for over in [
            FlowSpecNlri {
                dst_ports: (1..=9).collect(),
                ..at_cap.clone()
            },
            FlowSpecNlri {
                src_ports: (11..=19).collect(),
                ..at_cap.clone()
            },
        ] {
            assert!(encode_match(&over).is_err());
        }
    }

    #[tokio::test]
    async fn match_identity_uses_the_same_canonicalization_as_add_and_delete() {
        let writer = RustBgpdAnnouncer::new(
            Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            None,
        );
        for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
            let left = FlowSpecNlri {
                dst_prefix: prefix.into(),
                protocol: Some(17),
                dst_ports: vec![443, 53],
                ..Default::default()
            };
            let mut right = left.clone();
            right.dst_ports.reverse();
            if prefix.contains(':') {
                right.dst_prefix = "2001:0DB8:0:0:0:0:0:1/128".into();
            }
            assert!(writer.matches_nlri(&left, &right).unwrap());
            right.dst_ports = vec![443, 53, 53];
            assert!(!writer.matches_nlri(&left, &right).unwrap());
            right.dst_ports = left.dst_ports.clone();
            right.protocol = Some(6);
            assert!(!writer.matches_nlri(&left, &right).unwrap());
            right.dst_prefix = "invalid".into();
            assert!(writer.matches_nlri(&left, &right).is_err());
            assert!(writer.matches_nlri(&right, &left).is_err());
        }
    }

    #[test]
    fn action_boundaries_preserve_exact_rates_in_both_families() {
        for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
            let mut rule = FlowSpecRule::new(
                FlowSpecNlri {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                FlowSpecAction::discard(),
            );
            for action in std::iter::once(FlowSpecAction::discard()).chain(
                [1, 7, 8, 9, 16_777_216, 16_777_218, 1_000_000_000].map(FlowSpecAction::police),
            ) {
                rule.actions = vec![action.clone()];
                let encoded = encode(&rule).unwrap();
                let Some(pb::flow_spec_action::Action::TrafficRate(rate)) =
                    &encoded.actions[0].action
                else {
                    panic!("expected traffic rate");
                };
                let ec = (0x8006_u64 << 48) | u64::from(rate.rate.to_bits());
                let decoded = decode(
                    pb::FlowSpecRouteEntry {
                        components: encoded.components,
                        actions: encoded.actions,
                        afi_safi: encoded.afi_safi,
                        peer_address: "0.0.0.0".into(),
                        extended_communities: vec![ec],
                        ..Default::default()
                    },
                    encoded.afi_safi,
                )
                .unwrap();
                assert_eq!(decoded.actions[0].action_type, action.action_type);
                assert_eq!(decoded.actions[0].rate_bps, action.rate_bps);
            }
            for actions in [
                vec![],
                vec![FlowSpecAction::discard(), FlowSpecAction::police(8)],
                vec![FlowSpecAction {
                    dscp: None,
                    action_type: ActionType::Police,
                    rate_bps: None,
                }],
                vec![FlowSpecAction::police(0)],
                vec![FlowSpecAction::police(16_777_217)],
                vec![FlowSpecAction::police(u64::MAX)],
                vec![FlowSpecAction {
                    dscp: None,
                    action_type: ActionType::Discard,
                    rate_bps: Some(8),
                }],
            ] {
                rule.actions = actions;
                assert!(encode(&rule).is_err());
            }
        }
    }

    #[test]
    fn codec_roundtrip_and_rejects_lossy_values() {
        let rule = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: "192.0.2.1/32".into(),
                protocol: Some(6),
                dst_ports: vec![443, 80],
                ..Default::default()
            },
            FlowSpecAction::police(8000),
        );
        let encoded = encode(&rule).unwrap();
        assert_eq!(
            encoded
                .components
                .iter()
                .map(|c| c.r#type)
                .collect::<Vec<_>>(),
            [1, 3, 5]
        );
        assert_eq!(encoded.components[2].value, "=80, =443");
        let mut route = pb::FlowSpecRouteEntry {
            components: encoded.components,
            actions: encoded.actions,
            peer_address: "0.0.0.0".into(),
            afi_safi: 3,
            extended_communities: vec![(0x8006_u64 << 48) | u64::from(1000.0_f32.to_bits())],
            ..Default::default()
        };
        route.components[2].value = "==80, ==443".into();
        assert_eq!(decode(route.clone(), 3).unwrap().nlri.dst_ports, [80, 443]);
        route.components[2].value = ">80".into();
        assert!(decode(route, 3).is_err());
        let mut bad = rule;
        bad.actions[0].rate_bps = Some(8001);
        assert!(encode(&bad).is_ok());
        bad.actions[0].rate_bps = Some(u64::MAX);
        assert!(encode(&bad).is_err());
    }

    /// Daemon read-back of `encode_match` output (`format_numeric_ops`, `format_bitmask_ops`).
    pub(super) fn read_back(components: &mut [pb::FlowSpecComponent]) {
        for component in components {
            component.value = match component.r#type {
                3 | 5 | 6 | 7 | 8 => component.value.replace('=', "=="),
                9 | 12 => component
                    .value
                    .split(" & ")
                    .map(|term| {
                        let (not, hex) = term.strip_prefix('!').map_or(("", term), |t| ("!", t));
                        let value = u16::from_str_radix(&hex[2..], 16).unwrap();
                        format!("{not}0x{value:04x}/match")
                    })
                    .collect::<Vec<_>>()
                    .join(" & "),
                _ => component.value.clone(),
            };
        }
    }

    fn route(rule: &FlowSpecRule) -> pb::FlowSpecRouteEntry {
        let encoded = encode(rule).unwrap();
        let mut components = encoded.components;
        read_back(&mut components);
        pb::FlowSpecRouteEntry {
            components,
            actions: encoded.actions,
            peer_address: "0.0.0.0".into(),
            afi_safi: encoded.afi_safi,
            extended_communities: vec![0x8006_u64 << 48],
            ..Default::default()
        }
    }

    #[test]
    fn vpn_codec_preserves_family_rd_targets_and_source_only_identity() {
        for (family, destination, source) in [
            (VpnFlowSpecFamily::Ipv4, "192.0.2.1/32", "198.51.100.0/24"),
            (
                VpnFlowSpecFamily::Ipv6,
                "2001:db8::1/128",
                "2001:db8:1::/48",
            ),
        ] {
            for destination in [destination, ""] {
                let rule = FlowSpecRule::new(
                    FlowSpecNlri {
                        scope: Some(VpnFlowSpecIdentity::new(family, "64500:40").unwrap()),
                        dst_prefix: destination.into(),
                        src_prefix: Some(source.into()),
                        ..Default::default()
                    },
                    FlowSpecAction::discard(),
                )
                .with_route_targets(vec!["64500:777".into(), "0.64500:777".into()]);
                let encoded = encode(&rule).unwrap();
                assert_eq!(encoded.afi_safi, family.afi_safi());
                assert_eq!(encoded.rd, "64500:40");
                assert!(encoded.extended_communities.is_empty());
                assert_eq!(encoded.route_targets, rule.route_targets);
                assert_eq!(
                    encoded.components[0].r#type,
                    if destination.is_empty() { 2 } else { 1 }
                );
                let mut components = encoded.components.clone();
                read_back(&mut components);
                let mut raw = vec![0x8006_u64 << 48];
                raw.extend(
                    encoded
                        .route_targets
                        .iter()
                        .map(|target| route_target_bytes(target).unwrap()),
                );
                let row = pb::FlowSpecRouteEntry {
                    afi_safi: encoded.afi_safi,
                    rd: encoded.rd,
                    route_targets: encoded.route_targets,
                    components,
                    actions: encoded.actions,
                    extended_communities: raw,
                    peer_address: "0.0.0.0".into(),
                    ..Default::default()
                };
                let decoded = decode(row.clone(), family.afi_safi()).unwrap();
                assert_eq!(decoded.nlri.scope, rule.nlri.scope);
                assert_eq!(decoded.nlri_hash(), rule.nlri_hash());
                assert_eq!(decoded.route_targets, rule.route_targets);
                let mut invalid = row.clone();
                invalid.rd.clear();
                assert!(decode(invalid, family.afi_safi()).is_err());
                let mut invalid = row.clone();
                invalid.extended_communities.pop();
                assert!(decode(invalid, family.afi_safi()).is_err());
                let mut invalid = row;
                invalid.afi_safi = if family == VpnFlowSpecFamily::Ipv4 {
                    3
                } else {
                    4
                };
                assert!(decode(invalid.clone(), invalid.afi_safi).is_err());
            }
        }
    }

    #[test]
    fn raw_duplicate_scope_targets_replay_without_typed_twins() {
        let scope = VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:40").unwrap();
        let mut rule = FlowSpecRule::new(
            FlowSpecNlri {
                scope: Some(scope),
                dst_prefix: "192.0.2.1/32".into(),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        )
        .with_route_targets(vec!["64500:777".into(); 2]);
        let encoded = encode(&rule).unwrap();
        assert!(encoded.route_targets.is_empty());
        assert_eq!(
            encoded.extended_communities,
            vec![route_target_bytes("64500:777").unwrap(); 2]
        );
        rule.nlri.scope = None;
        assert!(encode(&rule).is_err());
    }

    #[test]
    fn readback_rejects_unrepresented_attributes_and_guarded_admissions() {
        for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
            let rule = FlowSpecRule::new(
                FlowSpecNlri {
                    dst_prefix: prefix.into(),
                    ..Default::default()
                },
                FlowSpecAction::discard(),
            );
            let original = route(&rule);
            assert!(decode(original.clone(), original.afi_safi).is_ok());
            for case in 0..7 {
                let mut bad = original.clone();
                match case {
                    0 => bad.ipv6_extended_communities = vec![vec![0; 20]],
                    1 => bad.admission_revision = Some(0),
                    2 => bad.admission_revision = Some(7),
                    3 => {
                        bad.injection_owner = "guarded:profile".into();
                        bad.lease_generation = Some(pb::LeaseGeneration {
                            incarnation: 1,
                            sequence: 1,
                        });
                        bad.lease_remaining_ms = Some(5_000);
                    }
                    4 => {
                        bad.actions[0].action = Some(pb::flow_spec_action::Action::RedirectIp(
                            pb::FlowSpecRedirectIp {
                                address: "2001:db8::99".into(),
                                copy: false,
                            },
                        ));
                    }
                    5 => bad.rd = "64500:40".into(),
                    6 => bad.route_targets = vec!["64500:777".into()],
                    _ => unreachable!(),
                }
                assert!(decode(bad, original.afi_safi).is_err(), "case {case}");
            }
        }
    }

    #[tokio::test]
    async fn source_prefix_encodes_and_readback_fails_closed() {
        let writer = RustBgpdAnnouncer::new(
            Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            None,
        );
        for (destination, source, canonical) in [
            ("192.0.2.1/32", "198.51.100.129/24", "198.51.100.0/24"),
            ("2001:db8::1/128", "2001:DB8:1::1/48", "2001:db8:1::/48"),
            ("192.0.2.1/32", "0.0.0.0/0", "0.0.0.0/0"),
            ("2001:db8::1/128", "::/0", "::/0"),
        ] {
            let nlri = FlowSpecNlri {
                dst_prefix: destination.into(),
                src_prefix: Some(source.into()),
                protocol: Some(6),
                ..Default::default()
            };
            let rule = FlowSpecRule::new(nlri.clone(), FlowSpecAction::discard());
            let encoded = encode(&rule).unwrap();
            assert_eq!(
                encoded
                    .components
                    .iter()
                    .map(|c| c.r#type)
                    .collect::<Vec<_>>(),
                [1, 2, 3]
            );
            assert_eq!(encoded.components[1].prefix, canonical);
            assert_eq!(encoded.components[1].offset, 0);
            let decoded = decode(route(&rule), encoded.afi_safi).unwrap();
            assert_eq!(decoded.nlri.src_prefix.as_deref(), Some(canonical));
            assert_eq!(decoded.nlri_hash(), rule.nlri_hash());
            assert!(writer.matches_nlri(&nlri, &decoded.nlri).unwrap());
            for case in 0..8 {
                let mut bad = route(&rule);
                match case {
                    0 => bad.components[1].offset = 1,
                    1 => bad.components[1].prefix = "198.51.100.0/33".into(),
                    2 => bad.components[1].prefix = "invalid".into(),
                    3 => {
                        bad.components[1].prefix = if destination.contains(':') {
                            "198.51.100.0/24"
                        } else {
                            "2001:db8::/64"
                        }
                        .into()
                    }
                    4 => bad.components[1].r#type = 4,
                    5 => bad.components[1].value = "=1".into(),
                    6 => {
                        let duplicate = bad.components[1].clone();
                        bad.components.insert(2, duplicate);
                    }
                    7 => {
                        bad.components.remove(0);
                    }
                    _ => unreachable!(),
                }
                assert!(
                    decode(bad, encoded.afi_safi).is_err(),
                    "source mutation {case}"
                );
            }
            let absent = FlowSpecNlri {
                src_prefix: None,
                ..nlri.clone()
            };
            assert!(!writer.matches_nlri(&nlri, &absent).unwrap());
            for source in [
                "invalid",
                "192.0.2.0/33",
                if destination.contains(':') {
                    "198.51.100.0/24"
                } else {
                    "2001:db8::/64"
                },
            ] {
                let bad = FlowSpecNlri {
                    src_prefix: Some(source.into()),
                    ..nlri.clone()
                };
                assert!(encode_match(&bad).is_err());
                assert!(writer.matches_nlri(&bad, &absent).is_err());
            }
        }
    }

    #[tokio::test]
    async fn amplification_components_encode_per_adr_and_read_back_strictly() {
        use crate::domain::{FragmentMatch, PacketLengthRange};
        let writer = RustBgpdAnnouncer::new(
            Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            None,
        );
        for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
            let udp = FlowSpecNlri {
                dst_prefix: prefix.into(),
                protocol: Some(17),
                ..Default::default()
            };
            let ports = FlowSpecNlri {
                src_ports: vec![123, 53, 53],
                ..udp.clone()
            };
            let length = FlowSpecNlri {
                packet_length: Some(PacketLengthRange {
                    min: 468,
                    max: 65535,
                }),
                ..ports.clone()
            };
            let fragment = FlowSpecNlri {
                fragment: Some(FragmentMatch::NonFirst),
                ..udp.clone()
            };
            // Not a valid rule (ADR 028 invariants), but it pins the full component order.
            let every = FlowSpecNlri {
                dst_ports: vec![443, 80],
                fragment: Some(FragmentMatch::NonFirst),
                ..length.clone()
            };
            let pinned: [(&FlowSpecNlri, &[(u32, &str)]); 4] = [
                (&ports, &[(6, "=53, =123")]),
                (&length, &[(6, "=53, =123"), (10, ">=468 & <=65535")]),
                // 0x02 in both families: the IPv6-reserved bit 0x01 is never emitted.
                (&fragment, &[(12, "0x02")]),
                (
                    &every,
                    &[
                        (5, "=80, =443"),
                        (6, "=53, =123"),
                        (10, ">=468 & <=65535"),
                        (12, "0x02"),
                    ],
                ),
            ];
            for (nlri, expected) in pinned {
                let (_, components) = encode_match(nlri).unwrap();
                let tail: Vec<_> = components[2..]
                    .iter()
                    .map(|c| (c.r#type, c.value.as_str()))
                    .collect();
                assert_eq!(tail, expected);
                assert_eq!(
                    components
                        .iter()
                        .map(|c| c.r#type)
                        .take(2)
                        .collect::<Vec<_>>(),
                    [1, 3]
                );
                // Read back as the same canonical rule, and the same backend route.
                let rule = FlowSpecRule::new(nlri.clone(), FlowSpecAction::discard());
                let decoded = decode(route(&rule), route(&rule).afi_safi).unwrap();
                assert_eq!(decoded.nlri_hash(), rule.nlri_hash());
                assert_eq!(
                    decoded.nlri.src_ports,
                    [53, 123][..nlri.src_ports.len().min(2)]
                );
                assert_eq!(decoded.nlri.packet_length, nlri.packet_length);
                assert_eq!(decoded.nlri.fragment, nlri.fragment);
                assert!(writer.matches_nlri(nlri, &decoded.nlri).unwrap());
            }
            // One differing component is a different route.
            for (left, right) in [
                (&ports, &udp),
                (
                    &ports,
                    &FlowSpecNlri {
                        src_ports: vec![53],
                        ..ports.clone()
                    },
                ),
                (&length, &ports),
                (
                    &length,
                    &FlowSpecNlri {
                        packet_length: Some(PacketLengthRange {
                            min: 468,
                            max: 1500,
                        }),
                        ..length.clone()
                    },
                ),
                (&fragment, &udp),
            ] {
                assert!(!writer.matches_nlri(left, right).unwrap());
                assert!(!writer.matches_nlri(right, left).unwrap());
            }
            let mut nine = ports.clone();
            nine.src_ports = (1..=9).collect();
            assert!(encode_match(&nine).is_err());
            // Only the exact rendered forms decode; anything else fails the whole read.
            let rule = FlowSpecRule::new(every.clone(), FlowSpecAction::discard());
            for (index, value) in [
                (3, "=53, =123"),
                (3, "==123, ==53"),
                (3, "==53, ==53, ==123"),
                (3, "==53,==123"),
                (3, "==53 & ==123"),
                (3, ">=53"),
                (3, "==1, ==2, ==3, ==4, ==5, ==6, ==7, ==8, ==9"),
                (4, ">468 & <=65535"),
                (4, ">=468, <=65535"),
                (4, ">=468 & <=65535 & <=1500"),
                (4, ">=0468 & <=65535"),
                (4, ">=468 & <=65536"),
                (5, "0x02"),
                (5, "0x0002"),
                (5, "0x0002/any"),
                (5, "0x0001/match"),
                (5, "0x0003/match"),
                (5, "!0x0002/match"),
                (5, "0x0002/match, 0x0004/match"),
            ] {
                let mut bad = route(&rule);
                bad.components[index].value = value.into();
                assert!(decode(bad, route(&rule).afi_safi).is_err(), "{value}");
            }
            for mutate in [
                // Unknown component types, descending order and a prefix-shaped value.
                |c: &mut Vec<pb::FlowSpecComponent>| c[5].r#type = 13,
                |c: &mut Vec<pb::FlowSpecComponent>| c[3].r#type = 4,
                |c: &mut Vec<pb::FlowSpecComponent>| c.swap(4, 5),
                |c: &mut Vec<pb::FlowSpecComponent>| c[5].prefix = "192.0.2.1/32".into(),
            ] {
                let mut bad = route(&rule);
                mutate(&mut bad.components);
                assert!(decode(bad, route(&rule).afi_safi).is_err());
            }
        }
    }
    #[tokio::test]
    async fn tcp_flags_encode_and_read_back_exactly() {
        use crate::domain::{TcpFlag, TcpFlagsMatch};
        let writer = RustBgpdAnnouncer::new(
            Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            None,
        );
        let syn_ack = TcpFlagsMatch {
            set: [TcpFlag::Syn, TcpFlag::Ack].into(),
            not_set: Default::default(),
        };
        let syn_not_ack = TcpFlagsMatch {
            set: [TcpFlag::Syn].into(),
            not_set: [TcpFlag::Ack].into(),
        };
        let not_ack = TcpFlagsMatch {
            set: Default::default(),
            not_set: [TcpFlag::Ack].into(),
        };
        let not_fin_rst = TcpFlagsMatch {
            set: Default::default(),
            not_set: [TcpFlag::Fin, TcpFlag::Rst].into(),
        };
        for (prefix, source) in [
            ("192.0.2.1/32", "203.0.113.1/32"),
            ("2001:db8::1/128", "2001:db8:1::/48"),
        ] {
            let tcp = FlowSpecNlri {
                dst_prefix: prefix.into(),
                protocol: Some(6),
                ..Default::default()
            };
            for (flags, value) in [
                (&syn_ack, "0x12"),
                (&syn_not_ack, "0x02 & !0x10"),
                (&not_ack, "!0x10"),
                (&not_fin_rst, "!0x01 & !0x04"),
            ] {
                for src_prefix in [None, Some(source.to_owned())] {
                    let nlri = FlowSpecNlri {
                        src_prefix,
                        tcp_flags: Some(flags.clone()),
                        ..tcp.clone()
                    };
                    let (_, components) = encode_match(&nlri).unwrap();
                    let last = components.last().unwrap();
                    assert_eq!((last.r#type, last.value.as_str()), (9, value));
                    let rule = FlowSpecRule::new(nlri.clone(), FlowSpecAction::discard());
                    let decoded = decode(route(&rule), route(&rule).afi_safi).unwrap();
                    assert_eq!(decoded.nlri.tcp_flags.as_ref(), Some(flags));
                    assert_eq!(decoded.nlri_hash(), rule.nlri_hash());
                    assert!(writer.matches_nlri(&nlri, &decoded.nlri).unwrap());
                    assert!(!writer.matches_nlri(&tcp, &decoded.nlri).unwrap());
                }
            }
            let syn_rule = FlowSpecRule::new(
                FlowSpecNlri {
                    tcp_flags: Some(syn_not_ack.clone()),
                    ..tcp.clone()
                },
                FlowSpecAction::discard(),
            );
            assert_eq!(
                route(&syn_rule).components[2].value,
                "0x0002/match & !0x0010/match"
            );
            // A foreign rule carrying type 9 never decodes as the same rule without it.
            let plain = FlowSpecRule::new(tcp.clone(), FlowSpecAction::discard());
            let mut foreign = route(&plain);
            foreign.components.push(pb::FlowSpecComponent {
                r#type: 9,
                value: "0x0012/match".into(),
                ..Default::default()
            });
            let decoded = decode(foreign.clone(), foreign.afi_safi).unwrap();
            assert_ne!(decoded.nlri_hash(), plain.nlri_hash());
            assert!(!writer.matches_nlri(&plain.nlri, &decoded.nlri).unwrap());
            // Any other bitmask form is not prefixd's and fails the read.
            for value in [
                "0x0012",
                "0x0012/any",
                "0x12/match",
                "0x0012/match, 0x0004/match",
                "0x0002/match & 0x0010/match",
                "!0x0010/match & 0x0002/match",
                "!0x0014/match",
                "0x0000/match",
                "0x0100/match",
                "0x0012/match & !0x0002/match",
                "0x+012/match",
                "0x0012/match & ",
                "",
            ] {
                let mut bad = foreign.clone();
                bad.components.last_mut().unwrap().value = value.into();
                assert!(decode(bad, foreign.afi_safi).is_err(), "{value:?}");
            }
            for protocol in ["==17", "==1"] {
                let mut bad = foreign.clone();
                bad.components[1].value = protocol.into();
                assert!(decode(bad, foreign.afi_safi).is_err(), "{protocol}");
            }
            let mut no_protocol = foreign.clone();
            no_protocol.components.remove(1);
            assert!(decode(no_protocol, foreign.afi_safi).is_err());
        }
    }

    #[tokio::test]
    async fn icmp_type_and_code_encode_and_read_back_exactly() {
        let writer = RustBgpdAnnouncer::new(
            Endpoint::from_static("http://127.0.0.1:1").connect_lazy(),
            None,
        );
        for (prefix, protocol, icmp_type, icmp_code) in [
            ("192.0.2.1/32", 1, 8, Some(0)),
            ("192.0.2.1/32", 1, 0, None),
            ("192.0.2.1/32", 1, 13, Some(1)),
            ("192.0.2.1/32", 1, 13, Some(2)),
            ("2001:db8::1/128", 58, 128, Some(0)),
            ("2001:db8::1/128", 58, 0, None),
        ] {
            let nlri = FlowSpecNlri {
                dst_prefix: prefix.into(),
                protocol: Some(protocol),
                icmp_type: Some(icmp_type),
                icmp_code,
                ..Default::default()
            };
            nlri.validate().unwrap();
            let (_, components) = encode_match(&nlri).unwrap();
            let mut expected = vec![
                (1, String::new()),
                (3, format!("={protocol}")),
                (7, format!("={icmp_type}")),
            ];
            if let Some(code) = icmp_code {
                expected.push((8, format!("={code}")));
            }
            assert_eq!(
                components
                    .iter()
                    .map(|c| (c.r#type, c.value.clone()))
                    .collect::<Vec<_>>(),
                expected
            );
            assert!(components.iter().all(|c| c.offset == 0));
            assert!(
                components
                    .iter()
                    .filter(|c| c.r#type != 1)
                    .all(|c| c.prefix.is_empty())
            );
            let rule = FlowSpecRule::new(nlri.clone(), FlowSpecAction::discard());
            let decoded = decode(route(&rule), route(&rule).afi_safi).unwrap();
            assert_eq!(decoded.nlri.icmp_type, Some(icmp_type));
            assert_eq!(decoded.nlri.icmp_code, icmp_code);
            assert_eq!(decoded.nlri_hash(), rule.nlri_hash());
            assert!(writer.matches_nlri(&nlri, &decoded.nlri).unwrap());
        }
        let base = FlowSpecNlri {
            dst_prefix: "192.0.2.1/32".into(),
            protocol: Some(1),
            icmp_type: Some(13),
            icmp_code: Some(1),
            ..Default::default()
        };
        let rule = FlowSpecRule::new(base.clone(), FlowSpecAction::discard());
        let route = route(&rule);
        let icmp_types: Vec<_> = route.components.iter().map(|c| c.r#type).collect();
        assert_eq!(icmp_types, [1, 3, 7, 8]);
        for value in [
            "=13",
            "13",
            "==013",
            "==+13",
            "== 13",
            ">=13",
            "<=13",
            "==13, ==14",
            "==13 & ==1",
            "==13,",
            "==",
            "",
            "==256",
            "==-1",
            "==13/match",
        ] {
            let mut bad = route.clone();
            bad.components[2].value = value.into();
            assert!(decode(bad, 3).is_err(), "type value {value:?}");
            let mut bad = route.clone();
            bad.components[3].value = value.into();
            assert!(decode(bad, 3).is_err(), "code value {value:?}");
        }
        for mutate in [
            |c: &mut Vec<pb::FlowSpecComponent>| c[2].prefix = "192.0.2.1/32".into(),
            |c: &mut Vec<pb::FlowSpecComponent>| c[2].offset = 1,
            |c: &mut Vec<pb::FlowSpecComponent>| c[3].prefix = "192.0.2.1/32".into(),
            |c: &mut Vec<pb::FlowSpecComponent>| {
                let duplicate = c[2].clone();
                c.insert(3, duplicate);
            },
            |c: &mut Vec<pb::FlowSpecComponent>| c.swap(2, 3),
            |c: &mut Vec<pb::FlowSpecComponent>| {
                c.remove(2);
            },
            |c: &mut Vec<pb::FlowSpecComponent>| c[1].value = "==17".into(),
        ] {
            let mut bad = route.clone();
            mutate(&mut bad.components);
            assert!(decode(bad, 3).is_err());
        }
        let type_only = FlowSpecNlri {
            icmp_code: None,
            ..base.clone()
        };
        let other_code = FlowSpecNlri {
            icmp_code: Some(2),
            ..base.clone()
        };
        let plain = FlowSpecNlri {
            icmp_type: None,
            icmp_code: None,
            ..base
        };
        for (left, right) in [
            (&type_only, &rule.nlri),
            (&other_code, &rule.nlri),
            (&plain, &rule.nlri),
        ] {
            assert!(!writer.matches_nlri(left, right).unwrap());
            assert!(!writer.matches_nlri(right, left).unwrap());
        }
        // Code without type and a wrong protocol fail the whole read.
        for mutate in [
            |c: &mut Vec<pb::FlowSpecComponent>| {
                c.remove(2);
            },
            |c: &mut Vec<pb::FlowSpecComponent>| c[1].value = "==17".into(),
        ] {
            let mut bad = route.clone();
            mutate(&mut bad.components);
            assert!(decode(bad, 3).is_err());
        }
    }

    #[test]
    fn scoped_marking_codec_preserves_exact_dscp_and_rejects_lossy_readback() {
        for (family, prefix, source) in [
            (VpnFlowSpecFamily::Ipv4, "192.0.2.1/32", "198.51.100.0/24"),
            (VpnFlowSpecFamily::Ipv6, "2001:db8::1/128", "2001:db9::/64"),
        ] {
            for dscp in [0, 63] {
                let rule = FlowSpecRule::new(
                    FlowSpecNlri {
                        scope: Some(VpnFlowSpecIdentity::new(family, "64500:40").unwrap()),
                        dst_prefix: prefix.into(),
                        ..Default::default()
                    },
                    FlowSpecAction::mark(dscp),
                )
                .with_route_targets(vec!["64500:777".into()]);
                let encoded = encode(&rule).unwrap();
                assert!(
                    matches!(encoded.actions[0].action,Some(pb::flow_spec_action::Action::TrafficMarking(ref mark)) if mark.dscp==u32::from(dscp))
                );
                assert!(
                    encoded.extended_communities.is_empty(),
                    "typed actions/RTs must not include raw twins"
                );
                let mut components = encoded.components.clone();
                read_back(&mut components);
                let raw = pb::FlowSpecRouteEntry {
                    afi_safi: encoded.afi_safi,
                    components,
                    actions: encoded.actions.clone(),
                    rd: encoded.rd.clone(),
                    route_targets: encoded.route_targets.clone(),
                    peer_address: "0.0.0.0".into(),
                    extended_communities: vec![
                        (0x8009_u64 << 48) | u64::from(dscp),
                        crate::domain::route_target_bytes("64500:777").unwrap(),
                    ],
                    ..Default::default()
                };
                let restored = decode(raw.clone(), family.afi_safi()).unwrap();
                assert_eq!(restored.actions[0].dscp, Some(dscp));
                assert_eq!(
                    restored.actions[0].action_type,
                    crate::domain::ActionType::Mark
                );
                let replay = encode(&restored).unwrap();
                assert_eq!(replay, encoded);
                let mut bad = raw.clone();
                bad.extended_communities[0] |= 0x100;
                assert!(decode(bad, family.afi_safi()).is_err());
                let mut bad = raw;
                bad.actions[0].action = Some(pb::flow_spec_action::Action::TrafficMarking(
                    pb::FlowSpecTrafficMarking { dscp: 64 },
                ));
                assert!(decode(bad, family.afi_safi()).is_err());
                let mut global = rule.clone();
                global.nlri.scope = None;
                global.route_targets.clear();
                assert!(encode(&global).is_err());
                let mut source_only = rule;
                source_only.nlri.dst_prefix.clear();
                source_only.nlri.src_prefix = Some(source.into());
                assert!(encode(&source_only).is_err());
            }
        }
    }

    fn doctor_neighbor(
        address: &str,
        state: pb::SessionState,
        families: &[&str],
    ) -> pb::NeighborState {
        pb::NeighborState {
            config: Some(pb::NeighborConfig {
                address: address.into(),
                description: "edge-a".into(),
                families: families.iter().map(|family| (*family).to_owned()).collect(),
                ..Default::default()
            }),
            state: state as i32,
            admin_state: pb::NeighborAdminState::Enabled as i32,
            ..Default::default()
        }
    }

    #[test]
    fn doctor_peers_decode_only_canonical_flow_spec_families() {
        let mut established = doctor_neighbor(
            "192.0.2.1",
            pb::SessionState::Established,
            &[
                "ipv4_unicast",
                "l3vpn_ipv6_flowspec",
                "ipv6_flowspec",
                "ipv6_flowspec",
                "l3vpn_ipv4_flowspec",
                "ipv4_flowspec",
                "secret-configured-canary",
            ],
        );
        established.negotiation_available = Some(true);
        established.negotiated_session = Some(pb::NegotiatedSessionState {
            families: vec![
                "ipv4_unicast".into(),
                "l3vpn_ipv4_flowspec".into(),
                "ipv6_flowspec".into(),
                "ipv4_flowspec".into(),
                "secret-negotiated-canary".into(),
                "ipv6_flowspec".into(),
            ],
            ..Default::default()
        });
        established.last_error = "secret-error-canary".into();
        established.config.as_mut().unwrap().peer_group = "seeded_peer_password".into();
        let mut default_peer = doctor_neighbor("192.0.2.2", pb::SessionState::Idle, &[]);
        default_peer.negotiation_available = Some(false);
        let mut retention =
            doctor_neighbor("192.0.2.3", pb::SessionState::Idle, &["ipv4_flowspec"]);
        retention.retention_only = Some(true);

        let report = decode_doctor_peers(vec![established, default_peer, retention]).unwrap();
        assert_eq!(report.sessions.len(), 2);
        assert_eq!(
            report
                .sessions
                .iter()
                .map(|peer| peer.address.as_str())
                .collect::<Vec<_>>(),
            vec!["192.0.2.1", "192.0.2.2"]
        );
        let main = &report.families["192.0.2.1"];
        assert_eq!(
            main.configured,
            Some(vec![
                "ipv4_flowspec".into(),
                "ipv6_flowspec".into(),
                "l3vpn_ipv4_flowspec".into(),
                "l3vpn_ipv6_flowspec".into(),
            ])
        );
        assert_eq!(
            main.negotiated,
            Some(vec![
                "ipv4_flowspec".into(),
                "ipv6_flowspec".into(),
                "l3vpn_ipv4_flowspec".into(),
            ])
        );
        // An empty effective family list is the ipv4_unicast default: read,
        // with no FlowSpec scope, not unobserved.
        let default = &report.families["192.0.2.2"];
        assert_eq!(default.configured, Some(vec![]));
        assert_eq!(default.negotiated, None);
        assert!(!report.families.contains_key("192.0.2.3"));
        let debug = format!("{report:?}");
        for canary in [
            "secret-configured-canary",
            "secret-negotiated-canary",
            "secret-error-canary",
            "seeded_peer_password",
        ] {
            assert!(!debug.contains(canary), "{canary} leaked into {debug}");
        }
    }

    #[test]
    fn doctor_peers_require_fresh_explicit_negotiation_and_decode_safely() {
        let established = pb::SessionState::Established;
        let idle = pb::SessionState::Idle;
        let payload = || {
            Some(pb::NegotiatedSessionState {
                families: vec!["ipv4_flowspec".into()],
                ..Default::default()
            })
        };
        let negotiated = |peer: pb::NeighborState| {
            let address = peer.config.as_ref().unwrap().address.clone();
            decode_doctor_peers(vec![peer]).unwrap().families[&address]
                .negotiated
                .clone()
        };

        let mut fresh = doctor_neighbor("192.0.2.1", established, &["ipv4_flowspec"]);
        fresh.negotiation_available = Some(true);
        fresh.negotiated_session = payload();
        assert_eq!(negotiated(fresh), Some(vec!["ipv4_flowspec".into()]));

        let mut missing_availability =
            doctor_neighbor("192.0.2.2", established, &["ipv4_flowspec"]);
        missing_availability.negotiated_session = payload();
        assert_eq!(negotiated(missing_availability), None);

        let mut unavailable = doctor_neighbor("192.0.2.3", established, &["ipv4_flowspec"]);
        unavailable.negotiation_available = Some(false);
        unavailable.negotiated_session = payload();
        assert_eq!(negotiated(unavailable), None);

        let mut missing_payload = doctor_neighbor("192.0.2.4", established, &["ipv4_flowspec"]);
        missing_payload.negotiation_available = Some(true);
        assert_eq!(negotiated(missing_payload), None);

        let mut down = doctor_neighbor("192.0.2.5", idle, &["ipv4_flowspec"]);
        down.negotiation_available = Some(true);
        down.negotiated_session = payload();
        assert_eq!(negotiated(down), None);

        let mut fresh_empty = doctor_neighbor("192.0.2.6", established, &["ipv4_flowspec"]);
        fresh_empty.negotiation_available = Some(true);
        fresh_empty.negotiated_session = Some(pb::NegotiatedSessionState::default());
        assert_eq!(negotiated(fresh_empty), Some(vec![]));

        let empty = decode_doctor_peers(vec![]).unwrap();
        assert!(empty.sessions.is_empty() && empty.families.is_empty());

        let mut stale = doctor_neighbor("192.0.2.7", established, &["ipv4_flowspec"]);
        stale.stale = true;
        assert!(decode_doctor_peers(vec![stale]).is_err());

        let mut no_config = doctor_neighbor("192.0.2.8", established, &[]);
        no_config.config = None;
        assert!(decode_doctor_peers(vec![no_config]).is_err());

        let duplicate = vec![
            doctor_neighbor("192.0.2.9", idle, &[]),
            doctor_neighbor("192.0.2.9", idle, &[]),
        ];
        assert!(decode_doctor_peers(duplicate).is_err());
    }
}

#[cfg(all(test, feature = "test-utils"))]
fn abort_counts(read: &str) -> [f64; 2] {
    ["failed", "recovered"].map(|outcome| {
        crate::observability::RUSTBGPD_READ_ABORTS
            .with_label_values(&[read, outcome])
            .get()
    })
}

#[cfg(all(test, feature = "test-utils"))]
#[path = "rustbgpd_tests.rs"]
mod rpc_tests;
#[cfg(all(test, feature = "test-utils"))]
pub(crate) use rpc_tests::leased_repair_speaker;

#[cfg(all(test, feature = "test-utils"))]
#[path = "rustbgpd_turn_tests.rs"]
mod turn_tests;

#[cfg(test)]
#[path = "rustbgpd_peer_identity_tests.rs"]
mod peer_identity_tests;
