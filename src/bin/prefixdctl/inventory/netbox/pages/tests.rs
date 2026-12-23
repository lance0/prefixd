use super::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const TOKEN: &str = "nbt.test_secret_token";

#[derive(Clone)]
struct Fixture {
    status: Value,
    tenants: Vec<Value>,
    prefixes: Vec<Value>,
    addresses: Vec<Value>,
    ranges: Vec<Value>,
    services: Vec<Value>,
    page_size: usize,
}

fn fixture() -> Fixture {
    Fixture {
        status: json!({"netbox-version": "4.7.8", "plugins": {}}),
        tenants: vec![
            json!({"id": 1, "name": "Example", "tags": [{"slug": "prefixd-protect"}], "last_updated": "2026-12-23T00:00:00Z"}),
            json!({"id": 2, "name": "Other", "tags": [], "last_updated": "2026-12-23T00:00:00Z"}),
            json!({"id": 3, "name": "Third", "tags": [], "last_updated": "2026-12-23T00:00:00Z"}),
        ],
        prefixes: vec![
            json!({"id": 10, "prefix": "192.0.2.0/24", "tenant": {"id": 1}, "vrf": null, "status": {"value": "active"}, "tags": [{"slug": "prefixd-protect"}], "last_updated": "2026-12-23T00:00:00Z"}),
            json!({"id": 11, "prefix": "2001:db8::/48", "tenant": {"id": 1}, "vrf": null, "status": {"value": "active"}, "tags": [{"slug": "prefixd-protect"}], "last_updated": "2026-12-23T00:00:00Z"}),
            json!({"id": 12, "prefix": "198.51.100.0/24", "tenant": null, "vrf": null, "status": {"value": "active"}, "tags": [], "last_updated": "2026-12-23T00:00:00Z"}),
        ],
        addresses: vec![
            json!({"id": 20, "address": "192.0.2.53/24", "tenant": {"id": 1}, "vrf": null, "status": {"value": "active"}, "tags": [{"slug": "prefixd-protect"}]}),
            json!({"id": 21, "address": "192.0.2.54/24", "tenant": {"id": 1}, "vrf": null, "status": {"value": "active"}, "tags": []}),
        ],
        ranges: Vec::new(),
        services: vec![
            json!({"id": 40, "name": "DNS", "port_mappings": ["tcp/53", "udp/53"], "ipaddresses": [{"id": 20}], "tags": [{"slug": "prefixd-protect"}]}),
            json!({"id": 41, "name": "Web", "port_mappings": ["tcp/443"], "ipaddresses": [{"id": 21}], "tags": []}),
        ],
        page_size: 2,
    }
}

impl Fixture {
    fn respond(&self, request: &Request, base: &str) -> Response {
        let path = request.path.split('?').next().unwrap_or(&request.path);
        if path == STATUS_PATH {
            return Response::json(self.status.clone());
        }
        let rows = match path {
            TENANTS_PATH => &self.tenants,
            PREFIXES_PATH => &self.prefixes,
            ADDRESSES_PATH => &self.addresses,
            RANGES_PATH => &self.ranges,
            SERVICES_PATH => &self.services,
            _ => return Response::raw(404, "{}"),
        };
        let offset = query_number(&request.path, "offset").unwrap_or(0);
        let end = offset.saturating_add(self.page_size).min(rows.len());
        let page = if offset >= rows.len() {
            Vec::new()
        } else {
            rows[offset..end].to_vec()
        };
        let next = (end < rows.len()).then(|| {
            format!(
                "{base}{path}?ordering=id&limit={}&offset={end}",
                self.page_size
            )
        });
        Response::json(json!({
            "count": rows.len(),
            "next": next,
            "previous": null,
            "results": page,
        }))
    }
}

fn query_number(path: &str, name: &str) -> Option<usize> {
    let (_, query) = path.split_once('?')?;
    query.split('&').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        if key == name {
            value.parse().ok()
        } else {
            None
        }
    })
}

#[derive(Clone)]
struct Request {
    path: String,
    authorization: Option<String>,
}

#[derive(Clone)]
struct Response {
    status: u16,
    api_version: Option<String>,
    headers: Vec<(String, String)>,
    body: String,
    stall: bool,
}

impl Response {
    fn json(body: Value) -> Self {
        Self {
            status: 200,
            api_version: Some("4.7".into()),
            headers: Vec::new(),
            body: body.to_string(),
            stall: false,
        }
    }

    fn raw(status: u16, body: &str) -> Self {
        Self {
            status,
            api_version: Some("4.7".into()),
            headers: Vec::new(),
            body: body.to_owned(),
            stall: false,
        }
    }
}

struct Server {
    url: String,
    ca: String,
    requests: Arc<Mutex<Vec<Request>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_server<F>(handler: F) -> Server
where
    F: Fn(&Request, &str) -> Response + Send + Sync + 'static,
{
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (ca, certificate, key) = loopback_certificates();
    let certs = vec![CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let handler = Arc::new(handler);
    let base = url.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            let seen = seen.clone();
            let base = base.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    let Ok(read) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 || buffer.len() > 64 * 1024 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                let text = String::from_utf8_lossy(&buffer);
                let mut lines = text.split("\r\n");
                let Some(first) = lines.next() else {
                    return;
                };
                let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                let authorization = lines.find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("authorization")
                        .then(|| value.trim().to_owned())
                });
                let request = Request {
                    path,
                    authorization,
                };
                seen.lock().unwrap().push(request.clone());
                let response = handler(&request, &base);
                if response.stall {
                    std::future::pending::<()>().await;
                }
                let reason = match response.status {
                    200 => "OK",
                    201 => "Created",
                    302 => "Found",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let mut head = format!("HTTP/1.1 {} {reason}\r\n", response.status);
                if let Some(version) = response.api_version {
                    head.push_str(&format!("API-Version: {version}\r\n"));
                }
                for (name, value) in response.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str(&format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.body.len()
                ));
                let mut bytes = head.into_bytes();
                bytes.extend_from_slice(response.body.as_bytes());
                let _ = stream.write_all(&bytes).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Server {
        url,
        ca,
        requests,
        task,
    }
}

fn loopback_certificates() -> (String, String, String) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use std::time::SystemTime;

    let mut ca = CertificateParams::default();
    ca.distinguished_name
        .push(DnType::CommonName, "prefixd netbox test CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&ca_key).unwrap();

    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let now = SystemTime::now();
    leaf.not_before = (now - Duration::from_secs(60)).into();
    leaf.not_after = (now + Duration::from_secs(3600)).into();
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let leaf_key = KeyPair::generate().unwrap();
    let certificate = leaf.signed_by(&leaf_key, &Issuer::new(ca, ca_key)).unwrap();
    (root.pem(), certificate.pem(), leaf_key.serialize_pem())
}

async fn serve_fixture(fixture: Fixture) -> Server {
    let fixture = Arc::new(Mutex::new(fixture));
    start_server(move |request, base| fixture.lock().unwrap().respond(request, base)).await
}

async fn serve_raw_tenants(response: Response) -> Server {
    start_server(move |request, base| {
        if request.path.starts_with(TENANTS_PATH) {
            response.clone()
        } else {
            fixture().respond(request, base)
        }
    })
    .await
}

fn limit(change: impl FnOnce(&mut Limits)) -> Limits {
    let mut limits = LIMITS;
    change(&mut limits);
    limits
}

async fn trusted(server: &Server, limits: Limits) -> Result<Snapshot, String> {
    let cert = reqwest::Certificate::from_pem(server.ca.as_bytes()).unwrap();
    read_with(
        &server.url,
        TOKEN,
        move || configured_builder().add_root_certificate(cert.clone()),
        limits,
    )
    .await
}

#[tokio::test]
async fn reads_pages_twice_and_keeps_raw_rows() {
    let expected = fixture();
    let server = serve_fixture(expected.clone()).await;
    let snapshot = trusted(&server, LIMITS).await.unwrap();
    assert_eq!(snapshot.tenants, expected.tenants);
    assert_eq!(snapshot.prefixes, expected.prefixes);
    assert_eq!(snapshot.addresses, expected.addresses);
    assert_eq!(snapshot.ranges, expected.ranges);
    assert_eq!(snapshot.services, expected.services);
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 16);
    assert_eq!(requests[0].path, STATUS_PATH);
    assert_eq!(
        requests[1].path,
        format!("{TENANTS_PATH}?ordering=id&limit=1000&offset=0")
    );
    assert_eq!(
        requests[2].path,
        format!("{TENANTS_PATH}?ordering=id&limit=2&offset=2")
    );
    let authorization = format!("Bearer {TOKEN}");
    for request in requests.iter() {
        assert_eq!(
            request.authorization.as_deref(),
            Some(authorization.as_str())
        );
    }
}

#[tokio::test]
async fn accepts_next_query_parameters_in_any_order() {
    let server = start_server(move |request, base| {
        let mut response = fixture().respond(request, base);
        if request.path.starts_with(TENANTS_PATH) && request.path.contains("offset=0") {
            let mut body: Value = serde_json::from_str(&response.body).unwrap();
            let link = body["next"].as_str().unwrap();
            let (head, query) = link.split_once('?').unwrap();
            let parts: Vec<&str> = query.split('&').rev().collect();
            body["next"] = Value::String(format!("{head}?{}", parts.join("&")));
            response.body = body.to_string();
        }
        response
    })
    .await;
    let snapshot = trusted(&server, LIMITS).await.unwrap();
    assert_eq!(snapshot.tenants, fixture().tenants);
}

#[tokio::test]
async fn rejects_any_change_between_scans() {
    let state = Arc::new(Mutex::new(fixture()));
    let calls = Arc::new(AtomicUsize::new(0));
    let shared = state.clone();
    let server = start_server(move |request, base| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        let mut fixture = shared.lock().unwrap();
        if call == 8 {
            fixture.prefixes[0]["last_updated"] = json!("2026-12-23T00:00:01Z");
        }
        fixture.respond(request, base)
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("changed between reads"), "{error}");
    assert!(!error.contains(TOKEN));
}

#[tokio::test]
async fn rejects_unstable_or_wrong_versions() {
    let versions = [
        json!("4.7.7-rc1"),
        json!("4.8.0"),
        json!("4.7"),
        json!("4.7.1.2"),
        json!(40707),
        Value::Null,
    ];
    for version in versions {
        let mut current = fixture();
        current.status = json!({"netbox-version": version});
        let server = serve_fixture(current).await;
        let error = trusted(&server, LIMITS).await.unwrap_err();
        assert!(
            error.contains("4.7") && error.contains("port_mappings"),
            "{version}: {error}"
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
    for body in ["{", "[]", "{}"] {
        let server = start_server(move |request, _| {
            if request.path == STATUS_PATH {
                Response::raw(200, body)
            } else {
                Response::raw(404, "{}")
            }
        })
        .await;
        let error = trusted(&server, LIMITS).await.unwrap_err();
        assert!(
            error.contains("malformed JSON") || error.contains("netbox-version"),
            "{body}: {error}"
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn shows_older_patch_even_when_api_header_also_differs() {
    let server = start_server(|_, _| {
        let mut response = Response::json(json!({"netbox-version":"4.6.2"}));
        response.api_version = Some("4.6".into());
        response
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert_eq!(
        error,
        "NetBox 4.6.2 found; this import needs 4.7 for port_mappings"
    );
    let mut data = fixture();
    data.status = json!({"netbox-version":TOKEN});
    let error = trusted(&serve_fixture(data).await, LIMITS)
        .await
        .unwrap_err();
    assert!(!error.contains(TOKEN));
}

#[tokio::test]
async fn rejects_version_change_between_scans() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(move |request, base| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        let mut current = fixture();
        if request.path == STATUS_PATH && call > 0 {
            current.status = json!({"netbox-version": "4.7.9"});
        }
        current.respond(request, base)
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("version changed between reads"), "{error}");
}

#[tokio::test]
async fn requires_api_version_on_every_page() {
    let cases = [
        (STATUS_PATH, None),
        (STATUS_PATH, Some("4.8")),
        (TENANTS_PATH, None),
        (PREFIXES_PATH, Some("4.7.1")),
    ];
    for (target, version) in cases {
        let configured = version.map(str::to_owned);
        let label = configured.clone();
        let server = start_server(move |request, base| {
            let mut response = fixture().respond(request, base);
            if request.path.starts_with(target) {
                response.api_version = configured.clone();
            }
            response
        })
        .await;
        let error = trusted(&server, LIMITS).await.unwrap_err();
        assert!(error.contains("API-Version"), "{target} {label:?}: {error}");
    }
    let server = start_server(move |request, base| {
        let mut response = fixture().respond(request, base);
        if request.path.starts_with(TENANTS_PATH) && request.path.contains("offset=2") {
            response.api_version = None;
        }
        response
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("API-Version"), "{error}");
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn rejects_http_errors_without_leaking_token_or_body() {
    for status in [401, 403, 404, 500] {
        let body = format!("{{\"detail\":\"rejected {TOKEN}\"}}");
        let server = start_server(move |request, base| {
            if request.path == STATUS_PATH {
                fixture().respond(request, base)
            } else {
                Response::raw(status, &body)
            }
        })
        .await;
        let error = trusted(&server, LIMITS).await.unwrap_err();
        assert!(
            error.contains(&format!("HTTP {status}")),
            "{status}: {error}"
        );
        assert!(!error.contains(TOKEN));
        assert!(!error.contains("rejected"));
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }
    let body = format!("{{\"detail\":\"rejected {TOKEN}\"}}");
    let server = start_server(move |_, _| Response::raw(401, &body)).await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("HTTP 401"), "{error}");
    assert!(!error.contains(TOKEN));
    assert_eq!(server.requests.lock().unwrap().len(), 1);

    let server = start_server(move |request, base| {
        let mut response = fixture().respond(request, base);
        response.status = 201;
        response
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("HTTP 201"), "{error}");
}

#[tokio::test]
async fn does_not_follow_redirects() {
    let server = start_server(move |request, base| {
        let mut response = fixture().respond(request, base);
        response.status = 302;
        response
            .headers
            .push(("Location".into(), format!("{base}{STATUS_PATH}")));
        response.body.clear();
        response
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("HTTP 302"), "{error}");
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn rejects_bad_tls() {
    let server = serve_fixture(fixture()).await;
    let error = read(&server.url, TOKEN).await.unwrap_err();
    assert!(error.contains("request failed"), "{error}");
    assert!(!error.contains(TOKEN));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_invalid_urls_and_tokens_before_connecting() {
    let cases = [
        ("not a url", "not valid"),
        ("http://127.0.0.1:1", "bare https origin"),
        ("https://user:secret@127.0.0.1:1", "bare https origin"),
        ("https://secret@127.0.0.1:1", "bare https origin"),
        ("https://:secret@127.0.0.1:1", "bare https origin"),
        ("https://127.0.0.1:1/api", "bare https origin"),
        ("https://127.0.0.1:1/?x=1", "bare https origin"),
        ("https://127.0.0.1:1/#fragment", "bare https origin"),
    ];
    for (url, needle) in cases {
        let error = read(url, TOKEN).await.unwrap_err();
        assert!(error.contains(needle), "{url}: {error}");
        assert!(!error.contains(TOKEN));
        assert!(!error.contains("secret"));
    }
    for token in ["", "nbt.bad\nsecret", "nbt bad"] {
        let error = read("https://127.0.0.1:1", token).await.unwrap_err();
        assert!(error.contains("invalid characters"), "{token:?}: {error}");
        assert!(!error.contains("secret"));
    }
}

#[tokio::test]
async fn rejects_malformed_pages() {
    let valid = |count: usize, next: Value, results: Value| {
        json!({
            "count": count,
            "next": next,
            "previous": null,
            "results": results,
        })
        .to_string()
    };
    let cases = vec![
        ("not json".to_owned(), "malformed JSON"),
        (
            json!({"next": null, "previous": null, "results": []}).to_string(),
            "malformed page",
        ),
        (valid(1, Value::Null, json!([])), "empty page"),
        (
            json!({"count": "1", "next": null, "previous": null, "results": []}).to_string(),
            "malformed page",
        ),
        (
            json!({"count": 1.0, "next": null, "previous": null, "results": []}).to_string(),
            "malformed page",
        ),
        (
            json!({"count": -1, "next": null, "previous": null, "results": []}).to_string(),
            "malformed page",
        ),
        (
            json!({"count": 0, "previous": null, "results": []}).to_string(),
            "malformed page",
        ),
        (
            json!({"count": 0, "next": 1, "previous": null, "results": []}).to_string(),
            "bad next link",
        ),
        (
            json!({"count": 0, "next": null, "previous": null, "results": {}}).to_string(),
            "malformed page",
        ),
        (
            json!({"count": 0, "next": null, "previous": null, "results": [], "extra": true})
                .to_string(),
            "malformed page",
        ),
        (
            valid(
                1,
                json!("https://example.invalid/api/tenancy/tenants/?ordering=id&limit=2&offset=0"),
                json!([]),
            ),
            "empty page",
        ),
        (valid(0, Value::Null, json!([{"id": 1}])), "count mismatch"),
    ];
    for (body, needle) in cases {
        let server = serve_raw_tenants(Response::raw(200, &body)).await;
        let error = trusted(&server, LIMITS).await.unwrap_err();
        assert!(error.contains(needle), "{body}: {error}");
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }
    let server = serve_raw_tenants(Response::json(json!({
        "count": 0,
        "next": null,
        "previous": null,
        "results": [],
        "extra": true,
    })))
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("malformed page"), "{error}");
}

#[tokio::test]
async fn rejects_malformed_rows_counts_and_order() {
    let cases = vec![
        (
            json!({"count": 2, "next": null, "previous": null, "results": [{"id": 1}, "row"]}),
            "malformed row",
        ),
        (
            json!({"count": 1, "next": null, "previous": null, "results": [{}]}),
            "malformed row",
        ),
        (
            json!({"count": 1, "next": null, "previous": null, "results": [{"id": 0}]}),
            "malformed row",
        ),
        (
            json!({"count": 1, "next": null, "previous": null, "results": [{"id": "1"}]}),
            "malformed row",
        ),
        (
            json!({"count": 1, "next": null, "previous": null, "results": [{"id": 1.0}]}),
            "malformed row",
        ),
        (
            json!({"count": 2, "next": null, "previous": null, "results": [{"id": 2}, {"id": 1}]}),
            "bad ID order",
        ),
        (
            json!({"count": 2, "next": null, "previous": null, "results": [{"id": 1}]}),
            "count mismatch",
        ),
        (
            json!({"count": 1, "next": null, "previous": null, "results": [{"id": 1}, {"id": 2}]}),
            "count mismatch",
        ),
        (
            json!({"count": 1, "next": "/next", "previous": null, "results": [{"id": 1}]}),
            "next after end",
        ),
    ];
    for (body, needle) in cases {
        let server = serve_raw_tenants(Response::json(body)).await;
        let error = trusted(&server, LIMITS).await.unwrap_err();
        assert!(error.contains(needle), "{error}");
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }

    let mut duplicate = fixture();
    duplicate.page_size = 1;
    duplicate.tenants = vec![json!({"id": 1}), json!({"id": 1})];
    let server = serve_fixture(duplicate).await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("bad ID order"), "{error}");

    let server = start_server(move |request, base| {
        let mut response = fixture().respond(request, base);
        if request.path.starts_with(TENANTS_PATH) && request.path.contains("offset=2") {
            let mut body: Value = serde_json::from_str(&response.body).unwrap();
            body["count"] = json!(4);
            response.body = body.to_string();
        }
        response
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("count changed"), "{error}");

    let mut current = fixture();
    current.tenants.push(json!({"id": 4}));
    let server = start_server(move |request, base| {
        let mut response = current.respond(request, base);
        if request.path.starts_with(TENANTS_PATH) && request.path.contains("offset=2") {
            let mut body: Value = serde_json::from_str(&response.body).unwrap();
            body["results"] = json!([{"id": 3}]);
            body["next"] = json!(format!("{base}{TENANTS_PATH}?ordering=id&limit=2&offset=3"));
            response.body = body.to_string();
        }
        response
    })
    .await;
    let error = trusted(&server, LIMITS).await.unwrap_err();
    assert!(error.contains("short page"), "{error}");

    let server = start_server(move |request, base| {
        if !request.path.starts_with(TENANTS_PATH) {
            return fixture().respond(request, base);
        }
        let offset = query_number(&request.path, "offset").unwrap_or(0);
        let body = if offset == 0 {
            json!({
                "count": 3,
                "next": format!("{base}{TENANTS_PATH}?ordering=id&limit=1&offset=1"),
                "previous": null,
                "results": [{"id": 1}],
            })
        } else {
            json!({
                "count": 3,
                "next": null,
                "previous": null,
                "results": [{"id": 2}, {"id": 3}],
            })
        };
        Response::json(body)
    })
    .await;
    let error = trusted(&server, limit(|l| l.page_size = 3))
        .await
        .unwrap_err();
    assert!(error.contains("too many rows"), "{error}");
}

type MakeLink = fn(&str) -> String;

#[tokio::test]
async fn rejects_every_bad_next_link() {
    let cases: &[(&str, MakeLink)] = &[
        ("http", |base| {
            format!(
                "http://{}{TENANTS_PATH}?ordering=id&limit=2&offset=2",
                base.strip_prefix("https://").unwrap()
            )
        }),
        ("origin", |_| {
            "https://example.invalid/api/tenancy/tenants/?ordering=id&limit=2&offset=2".into()
        }),
        ("username", |base| {
            format!(
                "https://secret@{}{TENANTS_PATH}?ordering=id&limit=2&offset=2",
                base.strip_prefix("https://").unwrap()
            )
        }),
        ("password", |base| {
            format!(
                "https://:secret@{}{TENANTS_PATH}?ordering=id&limit=2&offset=2",
                base.strip_prefix("https://").unwrap()
            )
        }),
        ("path", |base| {
            format!("{base}{PREFIXES_PATH}?ordering=id&limit=2&offset=2")
        }),
        ("fragment", |base| {
            format!("{base}{TENANTS_PATH}?ordering=id&limit=2&offset=2#fragment")
        }),
        ("relative", |_| {
            format!("{TENANTS_PATH}?ordering=id&limit=2&offset=2")
        }),
        ("no query", |base| format!("{base}{TENANTS_PATH}")),
        ("empty query", |base| format!("{base}{TENANTS_PATH}?")),
        ("extra query", |base| {
            format!("{base}{TENANTS_PATH}?ordering=id&limit=2&offset=2&fields=id")
        }),
        ("missing ordering", |base| {
            format!("{base}{TENANTS_PATH}?limit=2&offset=2")
        }),
        ("wrong ordering", |base| {
            format!("{base}{TENANTS_PATH}?ordering=-id&limit=2&offset=2")
        }),
        ("wrong offset", |base| {
            format!("{base}{TENANTS_PATH}?ordering=id&limit=2&offset=0")
        }),
        ("wrong limit", |base| {
            format!("{base}{TENANTS_PATH}?ordering=id&limit=3&offset=2")
        }),
        ("duplicate offset", |base| {
            format!("{base}{TENANTS_PATH}?ordering=id&limit=2&offset=2&offset=2")
        }),
        ("cursor", |base| {
            format!("{base}{TENANTS_PATH}?start=3&limit=2")
        }),
        ("encoded", |base| {
            format!("{base}{TENANTS_PATH}?ordering=id&limit=%32&offset=2")
        }),
    ];
    for (name, make) in cases {
        let make = *make;
        let server = start_server(move |request, base| {
            let mut response = fixture().respond(request, base);
            if request.path.starts_with(TENANTS_PATH) && request.path.contains("offset=0") {
                let mut body: Value = serde_json::from_str(&response.body).unwrap();
                body["next"] = Value::String(make(base));
                response.body = body.to_string();
            }
            response
        })
        .await;
        let error = trusted(&server, LIMITS).await.unwrap_err();
        assert!(error.contains("next link"), "{name}: {error}");
        assert!(!error.contains("secret"), "{name}: {error}");
        assert_eq!(server.requests.lock().unwrap().len(), 2, "{name}");
    }
}

#[tokio::test]
async fn enforces_page_row_byte_and_time_bounds() {
    let server = serve_fixture(fixture()).await;
    let error = trusted(&server, limit(|l| l.max_page_bytes = 10))
        .await
        .unwrap_err();
    assert!(error.contains("byte limit"), "{error}");
    let error = trusted(&server, limit(|l| l.max_bytes = 10))
        .await
        .unwrap_err();
    assert!(error.contains("byte limit"), "{error}");
    let error = trusted(&server, limit(|l| l.max_rows = 9))
        .await
        .unwrap_err();
    assert!(error.contains("row limit"), "{error}");
    let error = trusted(&server, limit(|l| l.max_pages = 2))
        .await
        .unwrap_err();
    assert!(error.contains("page limit"), "{error}");

    let server = serve_raw_tenants(Response::json(json!({
        "count": 3,
        "next": null,
        "previous": null,
        "results": [{"id": 1}, {"id": 2}, {"id": 3}],
    })))
    .await;
    let error = trusted(&server, limit(|l| l.page_size = 2))
        .await
        .unwrap_err();
    assert!(error.contains("too many rows"), "{error}");

    let server = start_server(move |request, base| {
        let mut response = fixture().respond(request, base);
        response.stall = true;
        response
    })
    .await;
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        trusted(&server, limit(|l| l.timeout = Duration::from_millis(100))),
    )
    .await;
    let error = outcome.expect("read enforces its own timeout").unwrap_err();
    assert!(error.contains("request failed"), "{error}");
    assert!(!error.contains(TOKEN));
}
