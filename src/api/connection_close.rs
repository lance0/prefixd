//! Tell HTTP/1 clients when their connection cannot be reused (ADR 035 §13).

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context, Poll, ready};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, Version, header};
use axum::middleware::Next;
use axum::response::Response;
use http_body::{Frame, SizeHint};

/// Records when a request body has been fully read. An error does not count.
struct TrackedBody {
    inner: Body,
    failed: bool,
    read: Arc<AtomicBool>,
}

impl TrackedBody {
    fn new(inner: Body) -> Self {
        let read = Arc::new(AtomicBool::new(inner.is_end_stream()));
        Self {
            inner,
            failed: false,
            read,
        }
    }
}

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        let frame = ready!(Pin::new(&mut this.inner).poll_frame(cx));
        this.failed |= matches!(frame, Some(Err(_)));
        if !this.failed && (frame.is_none() || this.inner.is_end_stream()) {
            this.read.store(true, Relaxed);
        }
        // Keep the error as it was, not inside another `axum::Error`.
        Poll::Ready(frame.map(|frame| frame.map_err(axum::Error::into_inner)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// hyper closes an HTTP/1 connection if it cannot finish reading the request
/// body after the response. Say so, or the client's next request on that
/// connection fails. This must be the outermost layer, because the others can
/// respond without reading the body.
pub async fn connection_close(request: Request, next: Next) -> Response {
    if request.version() >= Version::HTTP_2 {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let body = TrackedBody::new(body);
    let read = body.read.clone();
    let request = Request::from_parts(parts, Body::new(body));
    let mut response = next.run(request).await;
    // A `101` needs its own `Connection: upgrade`.
    if !read.load(Relaxed) && response.status() != StatusCode::SWITCHING_PROTOCOLS {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppState;
    use crate::config::AuthMode;
    use crate::db::MockRepository;
    use crate::domain::TokenScope;
    use axum::Router;
    use axum::http::Request as HttpRequest;
    use axum_server::accept::Accept;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tower::Service;

    use crate::api::listener::tests::{hold_auto_advance, within_a_wall_clock_minute};

    /// Only stops a test that would otherwise hang.
    const HUNG: Duration = Duration::from_secs(60);

    /// The rest of a request: its body headers, and only part of its body.
    const UNFINISHED: [&str; 2] = [
        "Content-Length: 10\r\n\r\n{",
        "Transfer-Encoding: chunked\r\n\r\n1\r\n{\r\n",
    ];
    /// The same, with the whole body.
    const FINISHED: [&str; 2] = [
        "Content-Length: 2\r\n\r\n{}",
        "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    ];

    struct Fixture {
        case: &'static str,
        app: Router,
        state: Arc<AppState>,
        ingest: String,
    }

    /// Both routers, with the mock repository. Nothing here needs a session, so
    /// the production router's session store never connects.
    async fn fixtures(mode: AuthMode, burst: Option<u32>) -> Vec<Fixture> {
        let mut fixtures = Vec::new();
        for case in ["test router", "production router"] {
            let mut settings: crate::config::Settings =
                crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
            settings.bgp.mode = crate::config::BgpMode::Mock;
            settings.bgp.rustbgpd = None;
            settings.http.auth.mode = mode;
            if let Some(burst) = burst {
                settings.http.rate_limit.burst = burst;
            }
            let repo = Arc::new(MockRepository::new());
            let ingest = repo.mint_token_for_test("detector", TokenScope::Ingest, Some("edge"));
            let state = AppState::new(
                settings,
                crate::config::Inventory::new(vec![]),
                crate::config::Playbooks { playbooks: vec![] },
                repo.clone(),
                Arc::new(crate::bgp::MockAnnouncer::new()),
                ".".into(),
            )
            .unwrap();
            let app = if case == "test router" {
                crate::api::create_test_router(state.clone())
            } else {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .connect_lazy("postgres://prefixd@127.0.0.1:1/prefixd")
                    .unwrap();
                let auth = crate::auth::create_auth_layer(pool, repo, mode, false).await;
                crate::api::create_router(state.clone(), auth)
            };
            fixtures.push(Fixture {
                case,
                app,
                state,
                ingest,
            });
        }
        fixtures
    }

    /// One HTTP/1 connection to a real server.
    struct Client(TcpStream);

    impl Client {
        async fn connect(app: &Router) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let app = app.clone();
            let server = crate::api::bounded_server(listener);
            tokio::spawn(server.serve(app.into_make_service()));
            Self(TcpStream::connect(address).await.unwrap())
        }

        async fn send(&mut self, line: &str, rest: &str) {
            let request =
                format!("{line} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n{rest}");
            self.0.write_all(request.as_bytes()).await.unwrap();
        }

        /// Read one whole response: its status and its `Connection` header.
        async fn response(&mut self) -> (u16, Option<String>) {
            let read = async {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(self.0.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap().to_lowercase();
                let header = |name: &str| {
                    let mut lines = head.lines().filter_map(|line| line.split_once(": "));
                    lines
                        .find(|(key, _)| *key == name)
                        .map(|(_, v)| v.to_owned())
                };
                let length = header("content-length").map_or(0, |v| v.parse().unwrap());
                self.0.read_exact(&mut vec![0; length]).await.unwrap();
                (head[9..12].parse().unwrap(), header("connection"))
            };
            within_a_wall_clock_minute(read, "no response").await
        }

        async fn closed(&mut self) {
            let mut byte = [0];
            let read = self.0.read(&mut byte);
            let read = within_a_wall_clock_minute(read, "the connection stayed open").await;
            assert_eq!(read.unwrap(), 0);
        }
    }

    fn close() -> Option<String> {
        Some("close".into())
    }

    /// A body is fully read once it starts out empty, reaches its end after a
    /// frame, or returns `None`. An error does not count, even before a `None`.
    #[test]
    fn a_body_is_tracked_until_it_is_fully_read() {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut poll = |body: &mut TrackedBody| {
            let _ = Pin::new(&mut *body).poll_frame(&mut cx);
            body.read.load(Relaxed)
        };
        assert!(TrackedBody::new(Body::empty()).read.load(Relaxed));

        // Its length is known, so it has ended after its only frame.
        let mut sized = TrackedBody::new(Body::from("{}"));
        assert!(!sized.read.load(Relaxed));
        assert!(poll(&mut sized), "ended after a frame");

        let stream = |parts: Vec<Result<&'static str, std::io::Error>>| {
            TrackedBody::new(Body::from_stream(futures_util::stream::iter(parts)))
        };
        let mut chunked = stream(vec![Ok("{"), Ok("}")]);
        assert_eq!([(); 3].map(|()| poll(&mut chunked)), [false, false, true]);

        let mut failed = stream(vec![Ok("{"), Err(std::io::Error::other("reset"))]);
        assert_eq!([(); 3].map(|()| poll(&mut failed)), [false; 3]);
    }

    /// Every early response says so, whichever layer sends it.
    #[tokio::test]
    async fn an_unread_body_closes_the_connection() {
        let cases = [
            (AuthMode::Credentials, "POST /v1/mitigations", "", 401),
            (AuthMode::Credentials, "PUT /v1/config/alerting", "", 401),
            (AuthMode::Credentials, "POST /v1/events", "", 401),
            (AuthMode::Credentials, "POST /v1/mitigations", "ingest", 403),
            (AuthMode::Credentials, "POST /v1/unknown", "", 404),
            (AuthMode::None, "POST /v1/auth/logout", "", 200),
            (AuthMode::None, "GET /v1/health", "", 200),
            (AuthMode::None, "POST /v1/events", "standby", 503),
            (AuthMode::None, "POST /v1/events", "no tokens", 429),
        ];
        let mut wrong = Vec::new();
        for (mode, line, how, status) in cases {
            let burst = (how == "no tokens").then_some(0);
            for f in fixtures(mode, burst).await {
                f.state.fence.set(how != "standby");
                for body in UNFINISHED.into_iter().chain(FINISHED) {
                    let mut client = Client::connect(&f.app).await;
                    let credential = match how {
                        "ingest" => format!("Authorization: Bearer {}\r\n", f.ingest),
                        _ => String::new(),
                    };
                    client.send(line, &(credential + body)).await;
                    let got = client.response().await;
                    if got != (status, close()) {
                        wrong.push(format!("{}: {line} {how} {body:?}: {got:?}", f.case));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// In the production router, CORS is the next layer in. It answers a
    /// preflight itself, without reading its body.
    #[tokio::test]
    async fn a_preflight_with_an_unread_body_closes_the_connection() {
        let f = fixtures(AuthMode::None, None).await.pop().unwrap();
        assert_eq!(f.case, "production router");
        for body in UNFINISHED {
            let mut client = Client::connect(&f.app).await;
            client.send("OPTIONS /v1/events", body).await;
            assert_eq!(client.response().await, (200, close()), "{body:?}");
        }
    }

    /// The first is refused by its length, before it is read. The second is
    /// refused while it is read.
    #[tokio::test]
    async fn an_oversized_body_is_refused_and_closes_the_connection() {
        let chunk = format!("100001\r\n{}", "a".repeat(1024 * 1024 + 1));
        let bodies = [
            "Content-Length: 1048577\r\n\r\n{".to_owned(),
            format!("Transfer-Encoding: chunked\r\n\r\n{chunk}"),
        ];
        let mut wrong = Vec::new();
        for f in fixtures(AuthMode::None, None).await {
            for body in &bodies {
                let mut client = Client::connect(&f.app).await;
                client.send("POST /v1/events", body).await;
                let got = client.response().await;
                if got != (413, close()) {
                    let length = body.lines().next();
                    wrong.push(format!("{}: {length:?}: {got:?}", f.case));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The clock is held until the server has read the head, so the
    /// first-request limit cannot close the connection before the body limit
    /// runs.
    #[tokio::test(start_paused = true)]
    async fn a_body_that_times_out_closes_the_connection() {
        for f in fixtures(AuthMode::None, None).await {
            for body in UNFINISHED {
                let entered = Arc::new(tokio::sync::Notify::new());
                let notify = entered.clone();
                let app = f.app.clone().layer(axum::middleware::from_fn(
                    move |request: Request, next: Next| {
                        notify.notify_one();
                        next.run(request)
                    },
                ));
                let mut client = Client::connect(&app).await;
                within_a_wall_clock_minute(
                    hold_auto_advance(async {
                        client.send("POST /v1/events", body).await;
                        entered.notified().await;
                    }),
                    "the server never read the head",
                )
                .await;
                let got = client.response().await;
                assert_eq!(got, (408, close()), "{}: {body:?}", f.case);
                client.closed().await;
            }
        }
    }

    /// With no body, or once all of it is read, the next request works on the
    /// same connection.
    #[tokio::test]
    async fn a_connection_with_nothing_left_to_read_is_reused() {
        let cases = [
            ("GET /v1/health", "\r\n", 200),
            ("POST /v1/auth/logout", "\r\n", 200),
            ("POST /v1/auth/logout", "Content-Length: 0\r\n\r\n", 200),
            ("POST /v1/events", FINISHED[0], 422),
            ("POST /v1/events", FINISHED[1], 422),
        ];
        for f in fixtures(AuthMode::None, None).await {
            for (line, body, status) in cases {
                let mut client = Client::connect(&f.app).await;
                for attempt in ["first", "second"] {
                    client.send(line, body).await;
                    let got = client.response().await;
                    let case = format!("{}: {line} {body:?} {attempt}", f.case);
                    assert_eq!(got, (status, None), "{case}");
                }
            }
        }
    }

    /// A `101` needs its own `Connection: upgrade`, even with a body unread.
    #[tokio::test]
    async fn a_websocket_upgrade_keeps_its_own_header() {
        for f in fixtures(AuthMode::None, None).await {
            for body in ["\r\n", UNFINISHED[0]] {
                let mut client = Client::connect(&f.app).await;
                let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n\
                    Sec-WebSocket-Version: 13\r\n\
                    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
                client
                    .send("GET /v1/ws/feed", &format!("{upgrade}{body}"))
                    .await;
                let got = client.response().await;
                assert_eq!(got, (101, Some("upgrade".into())), "{}: {body:?}", f.case);
            }
        }
    }

    /// Sends one byte and never ends.
    struct NeverEnds {
        sent: bool,
    }

    impl HttpBody for NeverEnds {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            if std::mem::replace(&mut self.sent, true) {
                return Poll::Pending;
            }
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"{")))))
        }
    }

    /// One accepted connection, numbered at accept time. A client address is
    /// not a connection identity: the next connection can reuse the port.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct ConnectionId(u64);

    #[derive(Clone)]
    struct ConnectionIdAcceptor {
        next: Arc<AtomicU64>,
    }

    impl ConnectionIdAcceptor {
        fn new() -> Self {
            Self {
                next: Arc::new(AtomicU64::new(0)),
            }
        }
    }

    /// Adds the accepted connection's ID to every request on it.
    #[derive(Clone)]
    struct ConnectionIdService<S> {
        inner: S,
        id: ConnectionId,
    }

    impl<S, B> Service<HttpRequest<B>> for ConnectionIdService<S>
    where
        S: Service<HttpRequest<B>>,
    {
        type Response = S::Response;
        type Error = S::Error;
        type Future = S::Future;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, mut request: HttpRequest<B>) -> Self::Future {
            request.extensions_mut().insert(self.id);
            self.inner.call(request)
        }
    }

    impl<S> Accept<TcpStream, S> for ConnectionIdAcceptor {
        type Stream = TcpStream;
        type Service = ConnectionIdService<S>;
        type Future = std::future::Ready<std::io::Result<(TcpStream, ConnectionIdService<S>)>>;

        fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
            let id = ConnectionId(self.next.fetch_add(1, Ordering::Relaxed));
            std::future::ready(Ok((stream, ConnectionIdService { inner: service, id })))
        }
    }

    /// HTTP/2 ends only the refused request. The next one uses the same
    /// connection, identified by the ID assigned when the server accepted it.
    #[tokio::test]
    async fn http2_keeps_the_connection() {
        for f in fixtures(AuthMode::Credentials, None).await {
            let connections = Arc::new(Mutex::new(Vec::new()));
            let seen = connections.clone();
            let app = f.app.layer(axum::middleware::from_fn(
                move |request: Request, next: Next| {
                    let connection = *request
                        .extensions()
                        .get::<ConnectionId>()
                        .expect("the server did not insert a connection id");
                    seen.lock().unwrap().push(connection);
                    next.run(request)
                },
            ));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = crate::api::bounded_server(listener).acceptor(ConnectionIdAcceptor::new());
            let service = app.into_make_service_with_connect_info::<SocketAddr>();
            tokio::spawn(async move { server.serve(service).await });
            let client = reqwest::Client::builder()
                .no_proxy()
                .http2_prior_knowledge()
                .build()
                .unwrap();
            for _ in 0..2 {
                let request = client
                    .post(format!("http://{address}/v1/events"))
                    .body(reqwest::Body::wrap(NeverEnds { sent: false }));
                let response = tokio::time::timeout(HUNG, request.send())
                    .await
                    .expect("no response")
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(response.version(), axum::http::Version::HTTP_2);
                assert!(!response.headers().contains_key("connection"));
            }
            let connections = connections.lock().unwrap();
            assert_eq!(connections.len(), 2, "{}", f.case);
            assert_eq!(connections[0], connections[1], "{}", f.case);
        }
    }
}
