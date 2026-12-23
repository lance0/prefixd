//! A real HTTPS issuer, a cookie-keeping browser and the child process that
//! trusts the issuer's private CA.
//!
//! The controller's issuer client has no test hook. Each test runs itself again
//! in a child process whose `SSL_CERT_FILE` names the fixture CA, which is also
//! how an operator adds a private CA.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openidconnect::PrivateSigningKey;
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
use prefixd::AppState;
use prefixd::bgp::MockAnnouncer;
use prefixd::config::{AuthMode, OidcConfig};
use prefixd::domain::OperatorRole;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use tower::ServiceExt;

use crate::common::{self, TestContext};

const CHILD: &str = "PREFIXD_OIDC_TEST_CHILD";
const DIRECTORY: &str = "PREFIXD_OIDC_TEST_DIR";
const DATABASE: &str = "PREFIXD_OIDC_TEST_DATABASE";
pub const SECRET_ENV: &str = "PREFIXD_OIDC_TEST_SECRET";
pub const SECRET: &str = "seed-client-secret-7b1f";
pub const CLIENT: &str = "prefixd-test";
pub const CALLBACK: &str = "/v1/auth/oidc/callback";
pub const LOGIN: &str = "/v1/auth/oidc/login";

/// Declare a test that runs in a child process. `trust: false` leaves the
/// issuer's CA out of the child's trust store.
macro_rules! issuer_test {
    ($(#[$meta:meta])* $name:ident, trust: $trust:expr, |$env:ident| $body:block) => {
        $(#[$meta])*
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            let path = concat!(module_path!(), "::", stringify!($name));
            let Some($env) = $crate::fixture::enter(path, $trust).await else {
                return;
            };
            $body
        }
    };
    ($(#[$meta:meta])* $name:ident, |$env:ident| $body:block) => {
        issuer_test!($(#[$meta])* $name, trust: true, |$env| $body);
    };
}
pub(crate) use issuer_test;

/// Everything the child logged, at trace level and from every dependency.
#[derive(Clone, Default)]
pub struct Logs(common::log_capture::CapturedLogs);

impl Logs {
    pub fn text(&self) -> String {
        self.0.text()
    }

    pub fn clear(&self) {
        self.0.clear();
    }

    /// The fields of each "SSO sign-in failed" line since the last `clear`.
    pub fn failures(&self) -> Vec<Value> {
        self.text()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .map(|line| line["fields"].clone())
            .filter(|fields| fields["message"] == "SSO sign-in failed")
            .collect()
    }
}

/// What a child process starts with.
pub struct Env {
    pub directory: PathBuf,
    /// The parent owns this database's container.
    pub database: String,
    pub logs: Logs,
}

/// This process's environment, if it is the child for `test`.
pub fn child(test: &str) -> Option<Env> {
    if !std::env::var(CHILD).is_ok_and(|child| child == test) {
        return None;
    }
    let logs = Logs::default();
    let writer = logs.0.clone();
    tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    Some(Env {
        directory: std::env::var_os(DIRECTORY).unwrap().into(),
        database: std::env::var(DATABASE).unwrap(),
        logs,
    })
}

/// In the child, return its environment. In the parent, run the child, check
/// that exactly this test ran and passed, and return `None`.
pub async fn enter(path: &str, trust: bool) -> Option<Env> {
    let test = path.split_once("::").unwrap().1;
    if let Some(env) = child(test) {
        return Some(env);
    }
    let limit = tokio::time::sleep(Duration::from_secs(240));
    let output = run_child(test, trust, None, limit).await;
    // Prefixed, so the child's own summary is never read as this run's.
    let text = [&output.stdout, &output.stderr]
        .into_iter()
        .flat_map(|stream| {
            String::from_utf8_lossy(stream)
                .lines()
                .map(|line| format!("child| {line}\n"))
                .collect::<Vec<_>>()
        })
        .collect::<String>();
    assert!(
        output.status.success() && text.contains("1 passed"),
        "child {test}: {}\n{text}",
        output.status
    );
    None
}

/// Run `test` in a child process, and kill it if `limit` ends first. `started`
/// receives the database container's ID and URL.
///
/// This process owns that container. A killed child runs no cleanup, so a
/// container it owned would be left running.
pub async fn run_child(
    test: &str,
    trust: bool,
    started: Option<tokio::sync::oneshot::Sender<(String, String)>>,
    limit: impl Future<Output = ()>,
) -> std::process::Output {
    let (container_id, database, _own, _shared) = if started.is_some() {
        // The killed-child test observes its child-owned container disappear.
        let (container, url) = common::start_postgres_own().await;
        let id = container.id().to_owned();
        (id, url, Some(container), None)
    } else {
        let (database, url) = common::start_postgres().await;
        (String::new(), url, None, Some(database))
    };
    if let Some(started) = started {
        started.send((container_id, database.clone())).unwrap();
    }
    let directory = tempfile::tempdir().unwrap();
    let (ca, certificate, key) = crate::tls::loopback_certificates();
    let (other_ca, ..) = crate::tls::loopback_certificates();
    let trusted = if trust { ca } else { other_ca };
    for (name, value) in [("ca", trusted), ("cert", certificate), ("key", key)] {
        std::fs::write(directory.path().join(format!("{name}.pem")), value).unwrap();
    }
    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, test)
        .env(DIRECTORY, directory.path())
        .env(DATABASE, &database)
        .env(SECRET_ENV, SECRET)
        .env("SSL_CERT_FILE", directory.path().join("ca.pem"))
        .env_remove("SSL_CERT_DIR")
        .kill_on_drop(true);
    for proxy in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        command.env_remove(proxy);
    }
    tokio::select! {
        output = command.output() => output.unwrap(),
        () = limit => panic!("the child test timed out"),
    }
}

/// How the fixture signs an ID token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signing {
    Rs256,
    /// RS256 with the 1024-bit test key.
    SmallRsa,
    Es256,
    /// HMAC with the client secret, which a verifier that trusts the issuer's
    /// advertised algorithms would accept.
    Hs256,
    None,
}

impl Signing {
    fn name(self) -> &'static str {
        match self {
            Self::Rs256 | Self::SmallRsa => "RS256",
            Self::Es256 => "ES256",
            Self::Hs256 => "HS256",
            Self::None => "none",
        }
    }
}

/// What one issuer endpoint does instead of answering.
#[derive(Clone, Debug)]
pub enum Fault {
    Status(u16, String),
    /// Answer 200 with this `Content-Type` and a JSON body.
    ContentType(&'static str),
    Redirect,
    /// Accept the request and never answer.
    Stall,
    /// Send headers and part of the body, then nothing.
    StallBody,
    /// More than the limit, with or without `Content-Length`.
    Oversized {
        length: bool,
    },
    /// Answer normally after a delay.
    Slow(Duration),
    /// Answer normally once the test adds a permit.
    Gate(Arc<tokio::sync::Semaphore>),
}

struct Code {
    challenge: String,
    nonce: String,
    redirect: String,
}

pub struct Behavior {
    /// Merged over the discovery document; null removes a field.
    pub metadata: Value,
    /// Merged over the ID token's claims; null removes a claim, and
    /// `{"$json": v}` sets any value, including null.
    pub claims: Value,
    pub signing: Signing,
    /// The ID token header's `kid`.
    pub kid: Option<&'static str>,
    /// Replaces the keys in the key set when set.
    pub keys: Option<Vec<Value>>,
    pub corrupt_signature: bool,
    /// Replaces the token response body when set.
    pub token_body: Option<String>,
    /// Merged over the token response.
    pub token_fields: Value,
    pub faults: HashMap<&'static str, Fault>,
    pub hits: HashMap<String, usize>,
    /// The connection each request arrived on, which shows reused connections.
    pub connections: Vec<Connection>,
    pub token_requests: Vec<HashMap<String, String>>,
    codes: HashMap<String, Code>,
}

/// One accepted connection, numbered when the issuer accepts it. A client
/// address is not an identity: a closed connection's port can be used again
/// for the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Connection(u64);

impl Connected<SocketAddr> for Connection {
    fn connect_info(_: SocketAddr) -> Self {
        static ACCEPTED: AtomicU64 = AtomicU64::new(0);
        Self(ACCEPTED.fetch_add(1, Ordering::Relaxed))
    }
}

pub struct Issuer {
    pub url: String,
    behavior: Arc<Mutex<Behavior>>,
    signing_keys: Arc<Keys>,
    address: SocketAddr,
    router: Router,
    tls: RustlsConfig,
    server: Mutex<(Handle<SocketAddr>, JoinHandle<()>)>,
}

struct Keys {
    rsa: CoreRsaPrivateSigningKey,
    small_rsa: CoreRsaPrivateSigningKey,
    es256: rcgen::KeyPair,
}

impl Keys {
    fn new() -> Self {
        // `openidconnect` reads PKCS#1. This fixture is a PKCS#8 wrapper
        // around it, with a fixed 26-byte header for a 2048-bit key.
        let pem = include_str!("../../src/bgp/testdata/transport-server-key.pem");
        let der = STANDARD
            .decode(
                pem.lines()
                    .filter(|l| !l.starts_with("--"))
                    .collect::<String>(),
            )
            .unwrap();
        let pkcs1 = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
            STANDARD
                .encode(&der[26..])
                .as_bytes()
                .chunks(64)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );
        let small = include_str!("../fixtures/oidc/undersized-rsa-1024-test-only.pem");
        let small = &small[small.find("-----BEGIN").unwrap()..];
        Self {
            rsa: CoreRsaPrivateSigningKey::from_pem(&pkcs1, None).unwrap(),
            small_rsa: CoreRsaPrivateSigningKey::from_pem(small, None).unwrap(),
            es256: rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
        }
    }

    fn jwk(&self, signing: Signing) -> Value {
        match signing {
            Signing::Rs256 => json!(self.rsa.as_verification_key()),
            Signing::SmallRsa => json!(self.small_rsa.as_verification_key()),
            Signing::Es256 => {
                let point = self.es256.public_key_raw();
                json!({"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
                       "x": B64.encode(&point[1..33]), "y": B64.encode(&point[33..65])})
            }
            Signing::Hs256 | Signing::None => panic!("{signing:?} has no public key"),
        }
    }

    fn sign(&self, signing: Signing, message: &[u8]) -> Vec<u8> {
        match signing {
            Signing::SmallRsa => self
                .small_rsa
                .sign(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, message)
                .unwrap(),
            Signing::Rs256 => self
                .rsa
                .sign(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, message)
                .unwrap(),
            Signing::Es256 => {
                // JWS wants fixed-width r and s; this signer returns DER.
                let der = rcgen::SigningKey::sign(&self.es256, message).unwrap();
                let mut rest = &der[2..];
                let mut signature = Vec::new();
                for _ in 0..2 {
                    let length = usize::from(rest[1]);
                    let digits = &rest[2..2 + length];
                    let digits = &digits[digits.iter().take_while(|b| **b == 0).count()..];
                    signature.extend(std::iter::repeat_n(0, 32 - digits.len()));
                    signature.extend_from_slice(digits);
                    rest = &rest[2 + length..];
                }
                signature
            }
            Signing::Hs256 => {
                use hmac::{KeyInit, Mac};
                let mut mac = hmac::Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
                mac.update(message);
                mac.finalize().into_bytes().to_vec()
            }
            Signing::None => Vec::new(),
        }
    }
}

fn merge(base: &mut Value, patch: &Value) {
    for (key, value) in patch.as_object().unwrap() {
        match value {
            Value::Null => {
                base.as_object_mut().unwrap().remove(key);
            }
            value if value.get("$json").is_some() => base[key] = value["$json"].clone(),
            value => base[key] = value.clone(),
        }
    }
}

type Shared = (String, Arc<Mutex<Behavior>>, Arc<Keys>);

/// Count the request and apply any fault for this endpoint.
async fn fault(behavior: &Mutex<Behavior>, endpoint: &str) -> Option<Response> {
    let fault = {
        let mut behavior = behavior.lock().unwrap();
        *behavior.hits.entry(endpoint.to_owned()).or_default() += 1;
        behavior.faults.get(endpoint).cloned()
    }?;
    Some(match fault {
        Fault::Status(status, body) => (
            StatusCode::from_u16(status).unwrap(),
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        Fault::ContentType(kind) => ([(header::CONTENT_TYPE, kind)], "{}").into_response(),
        Fault::Redirect => axum::response::Redirect::temporary("/followed").into_response(),
        Fault::Slow(delay) => {
            tokio::time::sleep(delay).await;
            return None;
        }
        Fault::Gate(gate) => {
            gate.acquire().await.unwrap().forget();
            return None;
        }
        Fault::Stall => std::future::pending().await,
        Fault::StallBody => {
            let body = futures_util::StreamExt::chain(
                futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"{"))]),
                futures_util::stream::pending(),
            );
            Response::new(Body::from_stream(body))
        }
        Fault::Oversized { length } => {
            let chunk = Bytes::from(vec![b' '; 64 * 1024]);
            let total = 17 * chunk.len();
            let body = futures_util::stream::iter(
                (0..17).map(move |_| Ok::<_, std::io::Error>(chunk.clone())),
            );
            let mut response = Response::new(Body::from_stream(body));
            if length {
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, total.into());
            }
            response
        }
    })
}

async fn discovery(State((url, behavior, _)): State<Shared>) -> Response {
    if let Some(response) = fault(&behavior, "discovery").await {
        return response;
    }
    let mut metadata = json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/authorize"),
        "token_endpoint": format!("{url}/token"),
        "jwks_uri": format!("{url}/keys"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256", "HS256", "none"],
    });
    merge(&mut metadata, &behavior.lock().unwrap().metadata);
    Json(metadata).into_response()
}

async fn keys(State((_, behavior, keys)): State<Shared>) -> Response {
    match fault(&behavior, "keys").await {
        Some(response) => response,
        None => {
            let replaced = behavior.lock().unwrap().keys.clone();
            let keys = replaced
                .unwrap_or_else(|| vec![keys.jwk(Signing::Rs256), keys.jwk(Signing::Es256)]);
            Json(json!({"keys": keys})).into_response()
        }
    }
}

/// Check the client, the code and PKCE as a real issuer does, then sign.
async fn token(
    State((url, behavior, keys)): State<Shared>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<HashMap<String, String>>,
) -> Response {
    if let Some(response) = fault(&behavior, "token").await {
        return response;
    }
    let mut behavior = behavior.lock().unwrap();
    behavior.token_requests.push(form.clone());
    let refuse =
        |error: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
    let basic = format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{SECRET}")));
    let authenticated = headers
        .get(header::AUTHORIZATION)
        .is_some_and(|value| value.as_bytes() == basic.as_bytes())
        || form
            .get("client_secret")
            .is_some_and(|value| value == SECRET);
    if !authenticated {
        return refuse("invalid_client");
    }
    let Some(code) = form
        .get("code")
        .and_then(|code| behavior.codes.remove(code))
    else {
        return refuse("invalid_grant");
    };
    let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
    if B64.encode(Sha256::digest(verifier)) != code.challenge
        || form.get("redirect_uri") != Some(&code.redirect)
    {
        return refuse("invalid_grant");
    }
    if let Some(body) = &behavior.token_body {
        return ([(header::CONTENT_TYPE, "application/json")], body.clone()).into_response();
    }
    let now = jiff::Timestamp::now().as_second();
    let mut claims = json!({
        "iss": url, "sub": "user-1", "aud": CLIENT, "iat": now, "exp": now + 300,
        "nonce": code.nonce, "groups": ["viewers"],
    });
    merge(&mut claims, &behavior.claims);
    let mut header = json!({"alg": behavior.signing.name()});
    if let Some(kid) = behavior.kid {
        header["kid"] = json!(kid);
    }
    let message = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let mut signature = keys.sign(behavior.signing, message.as_bytes());
    if behavior.corrupt_signature {
        signature[0] ^= 1;
    }
    let mut response = json!({
        "access_token": "seed-access-token-91ac",
        "refresh_token": "seed-refresh-token-3d20",
        "token_type": "Bearer",
        "id_token": format!("{message}.{}", B64.encode(signature)),
    });
    merge(&mut response, &behavior.token_fields);
    Json(response).into_response()
}

impl Issuer {
    pub async fn start(env: &Env) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("https://{address}");
        let behavior = Arc::new(Mutex::new(Behavior {
            metadata: json!({}),
            claims: json!({}),
            signing: Signing::Es256,
            kid: None,
            keys: None,
            corrupt_signature: false,
            token_body: None,
            token_fields: json!({}),
            faults: HashMap::new(),
            hits: HashMap::new(),
            connections: Vec::new(),
            token_requests: Vec::new(),
            codes: HashMap::new(),
        }));
        let signing_keys = Arc::new(Keys::new());
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/keys", get(keys))
            .route("/token", post(token))
            .route(
                "/{other}",
                get(
                    async |Path(other): Path<String>, State((_, behavior, _)): State<Shared>| {
                        *behavior.lock().unwrap().hits.entry(other).or_default() += 1;
                        StatusCode::NOT_FOUND
                    },
                ),
            )
            .with_state((url.clone(), behavior.clone(), signing_keys.clone()));
        let connections = behavior.clone();
        let router = router.layer(axum::middleware::from_fn(
            move |ConnectInfo(connection): ConnectInfo<Connection>,
                  request: Request<Body>,
                  next: axum::middleware::Next| {
                connections.lock().unwrap().connections.push(connection);
                next.run(request)
            },
        ));
        let tls = RustlsConfig::from_pem_file(
            env.directory.join("cert.pem"),
            env.directory.join("key.pem"),
        )
        .await
        .unwrap();
        let server = Mutex::new(Self::serve(listener, &tls, &router));
        Self {
            url,
            behavior,
            signing_keys,
            address,
            router,
            tls,
            server,
        }
    }

    fn serve(
        listener: std::net::TcpListener,
        tls: &RustlsConfig,
        router: &Router,
    ) -> (Handle<SocketAddr>, JoinHandle<()>) {
        listener.set_nonblocking(true).unwrap();
        let handle = Handle::new();
        let server = axum_server::from_tcp_rustls(listener, tls.clone())
            .unwrap()
            .handle(handle.clone());
        let service = router
            .clone()
            .into_make_service_with_connect_info::<Connection>();
        let task = tokio::spawn(async move { server.serve(service).await.unwrap() });
        (handle, task)
    }

    /// Close every connection, then listen on the same address again.
    pub async fn restart(&self) {
        let stopped = {
            let mut server = self.server.lock().unwrap();
            server.0.shutdown();
            std::mem::replace(&mut server.1, tokio::spawn(async {}))
        };
        stopped.await.unwrap();
        let listener = std::net::TcpListener::bind(self.address).unwrap();
        *self.server.lock().unwrap() = Self::serve(listener, &self.tls, &self.router);
    }

    pub fn behavior(&self) -> MutexGuard<'_, Behavior> {
        self.behavior.lock().unwrap()
    }

    /// Wait until `endpoint` has received `count` requests since the hits were
    /// last cleared.
    pub async fn received(&self, endpoint: &str, count: usize) {
        let wait = async {
            while self.behavior().hits.get(endpoint).copied().unwrap_or(0) < count {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(9), wait)
            .await
            .unwrap_or_else(|_| panic!("{endpoint} never received {count} requests"));
    }

    /// The public key for `signing`, with a `kid` if given.
    pub fn jwk(&self, signing: Signing, kid: Option<&str>) -> Value {
        let mut key = self.signing_keys.jwk(signing);
        if let Some(kid) = kid {
            key["kid"] = json!(kid);
        }
        key
    }

    /// Approve an authorization request, as a user signing in would. Returns
    /// the callback's path and query.
    pub fn approve(&self, authorize: &str) -> String {
        let query = query(authorize);
        assert!(authorize.starts_with(&format!("{}/authorize?", self.url)));
        assert_eq!(query["code_challenge_method"], "S256");
        let code = format!("seed-code-{}", uuid::Uuid::new_v4());
        self.behavior().codes.insert(
            code.clone(),
            Code {
                challenge: query["code_challenge"].clone(),
                nonce: query["nonce"].clone(),
                redirect: query["redirect_uri"].clone(),
            },
        );
        format!("{CALLBACK}?state={}&code={code}", query["state"])
    }
}

pub fn query(url: &str) -> HashMap<String, String> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

/// A PostgreSQL database, an issuer and the controllers that use them.
pub struct World {
    pub ctx: TestContext,
    pub issuer: Issuer,
    pub logs: Logs,
}

impl World {
    pub async fn new(env: &Env) -> Self {
        Self {
            ctx: TestContext::connect(env.database.clone()).await,
            issuer: Issuer::start(env).await,
            logs: env.logs.clone(),
        }
    }

    pub fn config(&self) -> OidcConfig {
        OidcConfig {
            issuer: self.issuer.url.clone(),
            client_id: CLIENT.into(),
            client_secret_env: SECRET_ENV.into(),
            redirect_uri: format!("https://prefixd.example.org{CALLBACK}"),
            extra_scopes: vec![],
            role_claim: "groups".into(),
            role_mappings: [
                ("viewers".into(), OperatorRole::Viewer),
                ("operators".into(), OperatorRole::Operator),
                ("admins".into(), OperatorRole::Admin),
            ]
            .into(),
            max_session_seconds: 28_800,
        }
    }

    pub fn state(&self, oidc: OidcConfig) -> Arc<AppState> {
        let mut settings = self.ctx.state.settings.clone();
        settings.http.auth.mode = AuthMode::Credentials;
        settings.http.auth.oidc = Some(oidc);
        AppState::new(
            settings,
            common::test_inventory(),
            common::test_playbooks(),
            self.ctx.repo.clone(),
            Arc::new(MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap()
    }

    /// A controller on the shared database with the real session store.
    pub async fn controller(&self, oidc: OidcConfig) -> Router {
        router(&self.ctx, self.state(oidc)).await
    }

    pub async fn app(&self) -> Router {
        self.controller(self.config()).await
    }

    /// Set the next ID token's subject and groups.
    pub fn user(&self, subject: &str, groups: &[&str]) {
        self.issuer.behavior().claims = json!({"sub": subject, "groups": groups});
    }

    pub async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&self.ctx.pool)
            .await
            .unwrap()
    }

    pub async fn execute(&self, sql: &str) -> u64 {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&self.ctx.pool)
            .await
            .unwrap()
            .rows_affected()
    }

    pub async fn local(&self, username: &str, role: OperatorRole) {
        use argon2::PasswordHasher;
        let hash = argon2::Argon2::default()
            .hash_password(PASSWORD.as_bytes())
            .unwrap()
            .to_string();
        self.ctx
            .repo
            .create_operator(
                username,
                &hash,
                role,
                None,
                &prefixd::domain::AccessWriter::LocalCli,
            )
            .await
            .unwrap();
    }
}

/// The forms a secret could take in a log, including how a byte slice prints.
/// `RequestTokenError` prints a whole response body that way.
pub fn forms(value: &str) -> [String; 5] {
    [
        value.to_owned(),
        urlencoding::encode(value).into_owned(),
        STANDARD.encode(value),
        hex::encode(value),
        value
            .bytes()
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    ]
}

/// The first line of `text` that contains `secret` in any form.
pub fn leak<'a>(text: &'a str, secret: &str) -> Option<&'a str> {
    let forms = forms(secret);
    text.lines()
        .find(|line| forms.iter().any(|form| line.contains(form)))
}

pub const PASSWORD: &str = "seed-local-password";

pub async fn router(ctx: &TestContext, state: Arc<AppState>) -> Router {
    let layer = prefixd::auth::create_auth_layer(
        ctx.pool.clone(),
        ctx.repo.clone(),
        state.settings.http.auth.clone(),
        state.settings.http.secure_cookies(),
    )
    .await;
    prefixd::api::create_router(state, layer)
}

/// A response with its body read.
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {self:?}"))
    }

    pub fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    /// The fixed code this redirect carries back to the login page.
    #[track_caller]
    pub fn sso_error(&self) -> &str {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{self:?}");
        assert!(self.body.is_empty(), "{self:?}");
        self.location()
            .strip_prefix("/login?sso_error=")
            .unwrap_or_else(|| panic!("not a failure redirect: {}", self.location()))
    }
}

/// Keeps cookies like a browser. Clone it to replay an earlier state.
#[derive(Clone, Default)]
pub struct Browser {
    pub cookies: BTreeMap<String, String>,
}

impl Browser {
    pub async fn send(&mut self, app: &Router, mut request: Request<Body>) -> Reply {
        let cookies = self
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookies.is_empty() {
            request
                .headers_mut()
                .insert(header::COOKIE, cookies.parse().unwrap());
        }
        let response = app.clone().oneshot(request).await.unwrap();
        for set in response.headers().get_all(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            let (pair, attributes) = set.split_once(';').unwrap();
            for required in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
                // A removal cookie carries only its path.
                assert!(
                    attributes.contains(required) || attributes.contains("Max-Age=0"),
                    "{set}"
                );
            }
            let (name, value) = pair.split_once('=').unwrap();
            if attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.into(), value.into());
            }
        }
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, 4 * 1024 * 1024).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    pub async fn call(&mut self, app: &Router, method: &str, uri: &str, body: Value) -> Reply {
        let mut request = Request::builder().method(method).uri(uri);
        let body = if body.is_null() {
            Body::empty()
        } else {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        };
        self.send(app, request.body(body).unwrap()).await
    }

    pub async fn get(&mut self, app: &Router, uri: &str) -> Reply {
        self.call(app, "GET", uri, Value::Null).await
    }

    /// Start a sign-in and return the issuer's authorization URL.
    pub async fn start(&mut self, app: &Router) -> String {
        let reply = self.get(app, LOGIN).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{reply:?}");
        assert!(reply.location().starts_with("https://"), "{reply:?}");
        reply.location().to_owned()
    }

    /// Run a whole sign-in and return the callback's reply.
    pub async fn attempt(&mut self, app: &Router, issuer: &Issuer) -> Reply {
        let authorize = self.start(app).await;
        self.get(app, &issuer.approve(&authorize)).await
    }

    pub async fn sign_in(&mut self, app: &Router, issuer: &Issuer) -> Value {
        let reply = self.attempt(app, issuer).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{reply:?}");
        assert_eq!(reply.location(), "/", "{reply:?}");
        self.me(app).await.expect("signed in")
    }

    pub async fn password(&mut self, app: &Router, username: &str) -> Reply {
        let body = json!({"username": username, "password": PASSWORD});
        self.call(app, "POST", "/v1/auth/login", body).await
    }

    pub async fn logout(&mut self, app: &Router) -> Reply {
        self.call(app, "POST", "/v1/auth/logout", Value::Null).await
    }

    /// The current user, or `None` without a session.
    pub async fn me(&mut self, app: &Router) -> Option<Value> {
        let reply = self.get(app, "/v1/auth/me").await;
        match reply.status {
            StatusCode::OK => Some(reply.json()),
            StatusCode::UNAUTHORIZED => None,
            _ => panic!("{reply:?}"),
        }
    }

    /// The dashboard session ID.
    pub fn session(&self) -> Option<String> {
        self.cookies.get("id").cloned()
    }
}
