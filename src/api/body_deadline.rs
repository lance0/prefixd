//! One total time limit for reading a request body (ADR 035 §13).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Json;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body::{Frame, SizeHint};
use tokio::time::{Instant, Sleep};

use crate::api::handlers::ErrorResponse;
use crate::error::ApiErrorCode;

/// Measured from the first time the controller reads the body.
const LIMIT: Duration = Duration::from_secs(30);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
#[error("request body timed out")]
struct TimedOut;

/// A body that fails once [`LIMIT`] has passed since it was first polled. More
/// data does not extend the limit. Time before that first poll, such as a slow
/// session or token lookup, does not count.
struct DeadlineBody {
    inner: Body,
    sleep: Option<Pin<Box<Sleep>>>,
    timed_out: Arc<AtomicBool>,
}

impl HttpBody for DeadlineBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        // An extractor also polls a body that is already known to be empty.
        if this.sleep.is_none() && !this.inner.is_end_stream() {
            this.sleep = Some(Box::pin(tokio::time::sleep(LIMIT)));
        }
        // `Sleep` wakes a stalled body. It is not enough alone: it may never
        // fire while a body always has data ready, so also check the clock.
        if let Some(sleep) = &mut this.sleep
            && (Instant::now() >= sleep.deadline() || sleep.as_mut().poll(cx).is_ready())
        {
            this.timed_out.store(true, Relaxed);
            return Poll::Ready(Some(Err(TimedOut.into())));
        }
        // Axum finds a size-limit error only at the depth it wraps it. Returning
        // `axum::Error` here would add one more layer, so unwrap it first.
        Pin::new(&mut this.inner)
            .poll_frame(cx)
            .map_err(axum::Error::into_inner)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Limit how long a request body can take to read. Only wraps the body, so a
/// handler's own checks still come before the first read. Handlers get a body
/// only from extractors that read all of it, so a timeout changes nothing.
pub async fn body_deadline(request: Request, next: Next) -> Response {
    let timed_out = Arc::new(AtomicBool::new(false));
    let request = request.map(|inner| {
        Body::new(DeadlineBody {
            inner,
            sleep: None,
            timed_out: timed_out.clone(),
        })
    });
    let response = next.run(request).await;
    if !timed_out.load(Relaxed) {
        return response;
    }
    let error = Json(ErrorResponse::new(
        ApiErrorCode::RequestBodyTimeout,
        "request body timed out",
    ));
    (StatusCode::REQUEST_TIMEOUT, error).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppState;
    use crate::config::AuthMode;
    use crate::db::{MockRepository, RepositoryTrait};
    use crate::domain::{AccessWriter, OperatorRole, TokenScope};
    use axum::Router;
    use axum::http::Version;
    use futures_util::stream;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    const LOOKUP: Duration = Duration::from_secs(45);

    struct Fixture {
        app: Router,
        repo: Arc<MockRepository>,
        state: Arc<AppState>,
    }

    /// The production layers, with the mock repository.
    fn fixture(mode: AuthMode) -> Fixture {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = crate::config::BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = mode;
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
        Fixture { app, repo, state }
    }

    /// Send `text` one byte at a time, waiting before each byte.
    fn slowly(text: String, wait: Duration) -> Body {
        Body::from_stream(stream::unfold(
            text.into_bytes(),
            move |mut rest| async move {
                if rest.is_empty() {
                    return None;
                }
                tokio::time::sleep(wait).await;
                let byte = rest.remove(0);
                Some((Ok::<_, std::io::Error>(vec![byte]), rest))
            },
        ))
    }

    /// Send `text` in two parts, `wait` apart.
    fn in_two_parts(text: String, wait: Duration) -> Body {
        let rest = text[1..].to_owned();
        let first = stream::iter([Ok::<_, std::io::Error>(text[..1].to_owned())]);
        let second = stream::once(async move {
            tokio::time::sleep(wait).await;
            Ok(rest)
        });
        Body::from_stream(futures_util::StreamExt::chain(first, second))
    }

    /// Never `Pending`. Each read moves the paused clock on by a second, and
    /// nothing yields, so the timer driver never runs.
    struct AlwaysReady(usize);

    impl HttpBody for AlwaysReady {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            if self.0 == 0 {
                return Poll::Ready(None);
            }
            self.0 -= 1;
            // Polling this once moves the clock. Dropping it skips its yield.
            let _ = std::pin::pin!(tokio::time::advance(Duration::from_secs(1))).poll(cx);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b" ")))))
        }
    }

    /// Sends a byte every second and never ends.
    struct Trickle(Pin<Box<Sleep>>);

    impl HttpBody for Trickle {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            std::task::ready!(self.0.as_mut().poll(cx));
            self.0 = Box::pin(tokio::time::sleep(Duration::from_secs(1)));
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b" ")))))
        }
    }

    async fn send(app: &Router, request: Request) -> (StatusCode, axum::http::HeaderMap, Value) {
        // Without this, a body that is never woken would hang the test.
        let hour = Duration::from_secs(60 * 60);
        let reply = tokio::time::timeout(hour, app.clone().oneshot(request));
        let (parts, body) = reply
            .await
            .expect("the request never finished")
            .unwrap()
            .into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (parts.status, parts.headers, json)
    }

    fn event() -> String {
        json!({
            "source": "fastnetmon", "victim_ip": "203.0.113.10", "vector": "udp_flood",
            "timestamp": jiff::Timestamp::now(), "pps": 50000, "top_dst_ports": [53],
            "confidence": 0.9, "event_id": "seed-event"
        })
        .to_string()
    }

    async fn stored(f: &Fixture) -> usize {
        let all = crate::db::ListParams {
            limit: 10,
            ..Default::default()
        };
        f.repo.list_events(&all).await.unwrap().len()
    }

    fn post(path: &str, header: (&str, &str), body: Body) -> Request {
        Request::post(path)
            .header("content-type", "application/json")
            .header(header.0, header.1)
            .body(body)
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn health_detail_deadline_includes_authentication() {
        let f = fixture(AuthMode::Credentials);
        let token = f
            .repo
            .mint_token_for_test("reader", TokenScope::Operator, None);
        let (_, cookie) = login(&f).await;
        *f.repo.lookup_delay.lock().unwrap() = LOOKUP;
        for (header, value) in [
            ("cookie", cookie),
            ("authorization", format!("Bearer {token}")),
        ] {
            let start = Instant::now();
            let request = Request::get("/v1/health/detail")
                .header(header, value)
                .body(Body::empty())
                .unwrap();
            let (status, _, body) = send(&f.app, request).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{header}");
            assert_eq!(start.elapsed(), Duration::from_secs(5));
            assert!(body.get("speaker").is_none());
        }
    }

    /// A slow database must not reject a detector event that arrived on time.
    #[tokio::test(start_paused = true)]
    async fn a_slow_lookup_uses_none_of_the_limit() {
        let f = fixture(AuthMode::Credentials);
        let token = f
            .repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon"));
        let token = format!("Bearer {token}");
        *f.repo.lookup_delay.lock().unwrap() = LOOKUP;
        let wait = Duration::from_secs(20);

        let start = Instant::now();
        let body = in_two_parts(event(), wait);
        let request = post("/v1/events", ("authorization", &token), body);
        let (status, _, reply) = send(&f.app, request).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
        assert_eq!(stored(&f).await, 1);
        assert_eq!(start.elapsed().as_secs(), (LOOKUP + wait).as_secs());

        // The session lookup is slow too.
        *f.repo.lookup_delay.lock().unwrap() = Duration::ZERO;
        let (username, cookie) = login(&f).await;
        *f.repo.lookup_delay.lock().unwrap() = LOOKUP;
        let start = Instant::now();
        let body = json!({"username": "new", "password": "seed-password", "role": "viewer"});
        let body = in_two_parts(body.to_string(), wait);
        let request = post("/v1/operators", ("cookie", &cookie), body);
        let (status, _, reply) = send(&f.app, request).await;
        assert_eq!(status, StatusCode::CREATED, "{reply}");
        assert_eq!(reply["created_by"], username);
        assert!(start.elapsed() >= LOOKUP + wait);
    }

    async fn login(f: &Fixture) -> (String, String) {
        use argon2::PasswordHasher;
        let hash = argon2::Argon2::default()
            .hash_password(b"seed-password")
            .unwrap()
            .to_string();
        let root = f
            .repo
            .create_operator(
                "root",
                &hash,
                OperatorRole::Admin,
                None,
                &AccessWriter::LocalCli,
            )
            .await
            .unwrap();
        let login = json!({"username": "root", "password": "seed-password"}).to_string();
        let request = post("/v1/auth/login", ("x-test", "1"), Body::from(login));
        let (status, headers, _) = send(&f.app, request).await;
        assert_eq!(status, StatusCode::OK);
        let cookie = headers["set-cookie"].to_str().unwrap();
        (root.username, cookie.split(';').next().unwrap().to_owned())
    }

    /// However a body is slow, it is refused 30 seconds after the first read.
    #[tokio::test(start_paused = true)]
    async fn a_body_has_one_total_limit_from_its_first_read() {
        let f = fixture(AuthMode::Credentials);
        let token = f
            .repo
            .mint_token_for_test("fnm", TokenScope::Ingest, Some("fastnetmon"));
        let token = format!("Bearer {token}");
        *f.repo.lookup_delay.lock().unwrap() = LOOKUP;
        let second = Duration::from_secs(1);
        let stalled = Body::from_stream(stream::pending::<Result<String, std::io::Error>>());
        let always_ready = Body::new(AlwaysReady(1000));
        for (case, body) in [
            ("sends slowly but never stops", slowly(event(), second)),
            ("stalls", stalled),
            ("always has data ready", always_ready),
        ] {
            let start = Instant::now();
            let request = post("/v1/events", ("authorization", &token), body);
            let (status, headers, reply) = send(&f.app, request).await;
            assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{case}");
            assert_eq!(
                start.elapsed().as_secs(),
                (LOOKUP + LIMIT).as_secs(),
                "{case}"
            );
            // The whole body is fixed, so it shows nothing from the request.
            assert_eq!(
                reply,
                json!({"code": "request_body_timeout", "error": "request body timed out"}),
                "{case}"
            );
            assert_eq!(headers["connection"], "close", "{case}");
            for name in ["x-request-id", "x-content-type-options", "cache-control"] {
                assert!(headers.contains_key(name), "{case}: {name}");
            }
        }
        assert_eq!(stored(&f).await, 0, "a timed out event was stored");

        let count = crate::observability::metrics::HTTP_REQUESTS_TOTAL
            .with_label_values(&["POST", "/v1/events", "4xx"])
            .get();
        assert!(count >= 3.0, "metrics missed the timeouts: {count}");
    }

    /// Every kind of body route has the limit, including those that read the
    /// body to authenticate and those that handle a body error themselves.
    #[tokio::test(start_paused = true)]
    async fn every_kind_of_route_has_the_limit() {
        let open = fixture(AuthMode::None);
        for (method, path) in [
            ("POST", "/v1/mitigations"),
            ("POST", "/v1/signals/alertmanager"),
            ("POST", "/v1/signals/webhook/any"),
            ("PUT", "/v1/config/playbooks"),
            ("PUT", "/v1/config/alerting"),
            ("PUT", "/v1/config/correlation"),
        ] {
            let start = Instant::now();
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(slowly(" ".repeat(100), Duration::from_secs(1)))
                .unwrap();
            let (status, _, reply) = send(&open.app, request).await;
            assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{path}");
            assert_eq!(start.elapsed(), LIMIT, "{path}");
            assert_eq!(
                reply,
                json!({"code": "request_body_timeout", "error": "request body timed out"}),
                "{path}"
            );
        }
        let f = fixture(AuthMode::Credentials);
        let body = slowly(" ".repeat(100), Duration::from_secs(1));
        let request = post("/v1/auth/login", ("x-test", "1"), body);
        let (status, ..) = send(&f.app, request).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_covers_only_reading_the_body() {
        // A handler can run for longer, and an oversized body still gets 413.
        let slow_handler = |_: Bytes| async {
            tokio::time::sleep(LIMIT * 3).await;
            "done"
        };
        let app = Router::new()
            .route("/", axum::routing::post(slow_handler))
            .layer(axum::middleware::from_fn(body_deadline))
            .layer(tower_http::limit::RequestBodyLimitLayer::new(1024));
        let ok = send(&app, post("/", ("x-test", "1"), Body::from("x"))).await;
        assert_eq!(ok.0, StatusCode::OK);
        let chunks = stream::iter((0..8).map(|_| Ok::<_, std::io::Error>(vec![b'x'; 256])));
        let large = post("/", ("x-test", "1"), Body::from_stream(chunks));
        assert_eq!(send(&app, large).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test(start_paused = true)]
    async fn an_empty_or_unread_body_starts_no_timer() {
        let body = |inner| DeadlineBody {
            inner,
            sleep: None,
            timed_out: Default::default(),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut empty = body(Body::empty());
        assert!(empty.is_end_stream());
        assert_eq!(empty.size_hint().exact(), Some(0));
        let end = Pin::new(&mut empty).poll_frame(&mut cx);
        assert!(matches!(end, Poll::Ready(None)));
        assert!(empty.sleep.is_none());

        let mut unread = body(Body::from("text"));
        tokio::time::advance(LIMIT * 2).await;
        assert!(unread.sleep.is_none() && !unread.is_end_stream());
        assert_eq!(unread.size_hint().exact(), Some(4));
        let first = Pin::new(&mut unread).poll_frame(&mut cx);
        assert!(matches!(first, Poll::Ready(Some(Ok(_)))));
        assert!(unread.sleep.is_some());
    }

    /// Over real sockets, HTTP/1 closes the connection. HTTP/2 ends only that
    /// request.
    #[tokio::test(start_paused = true)]
    async fn both_http_versions_time_out() {
        use crate::api::listener::tests::{hold_auto_advance, within_a_wall_clock_minute};
        for http2 in [false, true] {
            let f = fixture(AuthMode::None);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = crate::api::bounded_server(listener);
            let head_read = Arc::new(tokio::sync::Notify::new());
            let response_produced = Arc::new(tokio::sync::Notify::new());
            let head = head_read.clone();
            let produced = response_produced.clone();
            let app = f.app.clone().layer(axum::middleware::from_fn(
                move |request: Request, next: Next| {
                    let head = head.clone();
                    let produced = produced.clone();
                    async move {
                        head.notify_one();
                        let response = next.run(request).await;
                        produced.notify_one();
                        response
                    }
                },
            ));
            tokio::spawn(async move { server.serve(app.into_make_service()).await });
            let client = reqwest::Client::builder().no_proxy();
            let client = if http2 {
                client.http2_prior_knowledge()
            } else {
                client
            }
            .build()
            .unwrap();
            let url = format!("http://{address}/v1/mitigations");
            let start = Instant::now();
            let mut response = Box::pin(
                client
                    .post(&url)
                    .header("content-type", "application/json")
                    .body(reqwest::Body::wrap(Trickle(Box::pin(tokio::time::sleep(
                        Duration::ZERO,
                    )))))
                    .send(),
            );
            within_a_wall_clock_minute(
                hold_auto_advance(async {
                    tokio::select! {
                        biased;
                        _ = head_read.notified() => {}
                        _ = &mut response => {
                            panic!("the client finished before the server read its head");
                        }
                    }
                }),
                "the server never read the request head",
            )
            .await;
            within_a_wall_clock_minute(
                async {
                    tokio::select! {
                        biased;
                        _ = response_produced.notified() => {}
                        _ = &mut response => {
                            panic!("the client finished before the server produced its response");
                        }
                    }
                },
                "the server never produced the timeout response",
            )
            .await;
            let (response, elapsed) = within_a_wall_clock_minute(
                hold_auto_advance(async {
                    let response = response.await.unwrap();
                    let elapsed = start.elapsed();
                    (response, elapsed)
                }),
                "the timeout response never reached the client",
            )
            .await;
            assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
            assert_eq!(response.version() == Version::HTTP_2, http2);
            assert_eq!(elapsed.as_secs(), LIMIT.as_secs(), "http2={http2}");
            let closed = response.headers().contains_key("connection");
            assert_eq!(closed, !http2);
            let body = response.text().await.unwrap();
            assert_eq!(
                body,
                r#"{"code":"request_body_timeout","error":"request body timed out"}"#
            );
            let mut next = Box::pin(client.get(&url).send());
            within_a_wall_clock_minute(
                hold_auto_advance(async {
                    tokio::select! {
                        biased;
                        _ = head_read.notified() => {}
                        _ = &mut next => {
                            panic!("the next request finished before the server read its head");
                        }
                    }
                }),
                "the server never read the next request head",
            )
            .await;
            within_a_wall_clock_minute(
                async {
                    tokio::select! {
                        biased;
                        _ = response_produced.notified() => {}
                        _ = &mut next => {
                            panic!("the next request finished before the server produced its response");
                        }
                    }
                },
                "the server never produced the next response",
            )
            .await;
            let next = within_a_wall_clock_minute(
                hold_auto_advance(next.as_mut()),
                "the next response never reached the client",
            )
            .await
            .unwrap();
            assert_eq!(next.status(), StatusCode::OK, "http2={http2}");
        }
    }

    /// A WebSocket has no body to read, so it outlives the limit.
    #[tokio::test(start_paused = true)]
    async fn a_websocket_outlives_the_limit() {
        use crate::api::listener::tests::{hold_auto_advance, within_a_wall_clock_minute};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let f = fixture(AuthMode::None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = crate::api::bounded_server(listener);
        tokio::spawn(server.serve(f.app.clone().into_make_service()));
        let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
        let head = within_a_wall_clock_minute(
            hold_auto_advance(async {
                socket
                    .write_all(
                        b"GET /v1/ws/feed HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n\
                          Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                head
            }),
            "no WebSocket feed upgrade response",
        )
        .await;
        assert!(head.starts_with(b"HTTP/1.1 101"));
        within_a_wall_clock_minute(
            async {
                while f.state.ws_broadcast.receiver_count() == 0 {
                    tokio::task::yield_now().await;
                }
            },
            "the WebSocket feed never subscribed",
        )
        .await;
        tokio::time::sleep(LIMIT * 3).await;
        let message = crate::ws::WsMessage::MitigationExpired {
            mitigation_id: "seed-mitigation".into(),
        };
        f.state.ws_broadcast.send(message).unwrap();
        within_a_wall_clock_minute(
            async {
                let mut frame = Vec::new();
                while !String::from_utf8_lossy(&frame).contains("seed-mitigation") {
                    frame.push(socket.read_u8().await.expect("the feed closed"));
                }
            },
            "no WebSocket feed message",
        )
        .await;
    }
}
