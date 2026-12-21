//! Limits on how long the native listener waits for a client to send a
//! request, for plain HTTP, HTTPS and mTLS alike.

use std::{net::SocketAddr, time::Duration};

use axum_server::Server;
use tokio::net::TcpListener;
use tokio::time::Instant;

use crate::AppState;

/// A new connection must send its first complete request head within this time.
/// It starts after the TLS handshake, which has its own 10 seconds, or at
/// accept over plain HTTP. Detectors, `prefixdctl` and browsers send at once.
pub const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/1: a request head must be complete within this time of the connection
/// becoming ready for it. hyper has no separate idle limit and starts this one
/// when the previous response ends, so it also closes a keep-alive connection
/// that idles this long. It is longer than common client pools keep an idle
/// connection (Go and reqwest 90 seconds, nginx upstream 60 seconds), so those
/// clients close first and never write a request onto a closing connection.
/// The first request is still held to [`FIRST_REQUEST_TIMEOUT`].
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// After the shutdown drain, how long open connections get to finish before
/// the listener closes them. See `docs/reference/configuration.md#shutdown`.
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

const COUNT_TIMEOUT: Duration = Duration::from_secs(2);

async fn shutdown_count(state: &AppState, deadline: Instant, phase: &str) -> Option<u32> {
    // A client timeout alone can leave the pool waiting on the blocked COUNT.
    let count = async {
        let repo = state.repo.clone().for_bounded_reads(deadline)?;
        repo.count_active_global().await
    };
    match tokio::time::timeout_at(deadline, count).await {
        Ok(Ok(count)) => Some(count),
        Ok(Err(_)) | Err(_) => {
            tracing::warn!(phase, "shutdown active mitigation count unavailable");
            None
        }
    }
}

/// Signal draining before any database work. Leave the fence held until exit.
/// Both diagnostic reads fit inside the drain, even if the database is down.
pub async fn drain_and_close(state: &AppState, handle: &axum_server::Handle<SocketAddr>) {
    state.trigger_shutdown();
    let seconds = state.settings.shutdown.drain_timeout_seconds;
    let drain = Duration::from_secs(u64::from(seconds));
    let start = Instant::now();
    let end = start + drain;
    let active = if drain.is_zero() {
        None
    } else {
        shutdown_count(state, start + COUNT_TIMEOUT.min(drain), "start").await
    };
    tracing::info!(
        drain_timeout_seconds = seconds,
        active_mitigations = active,
        "shutdown signal received, beginning graceful shutdown"
    );

    if seconds > 0 {
        tracing::info!(seconds, "waiting for drain period");
    }
    // Do not repeat the sample when the two windows would overlap.
    let final_active = if drain >= 2 * COUNT_TIMEOUT {
        tokio::time::sleep_until(end - COUNT_TIMEOUT).await;
        shutdown_count(state, end, "end").await
    } else {
        None
    };
    if Instant::now() < end {
        tokio::time::sleep_until(end).await;
    }
    tracing::info!(
        active_mitigations = final_active,
        open_connection_timeout_seconds = GRACEFUL_SHUTDOWN_TIMEOUT.as_secs(),
        "drain complete, closing the listener"
    );
    handle.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
}

/// The listener's server, with both limits set. Startup and the tests use it.
pub fn bounded_server(listener: TcpListener) -> Server<SocketAddr> {
    let mut server = Server::from_listener(listener).first_request_timeout(FIRST_REQUEST_TIMEOUT);
    server
        .http_builder()
        .http1()
        .header_read_timeout(HEADER_READ_TIMEOUT);
    server
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::{
        Router,
        extract::{Path, ws::WebSocketUpgrade},
        routing::get,
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::Notify,
    };

    use super::*;
    use std::sync::Arc;

    fn capture_shutdown() -> (
        crate::test_support::CapturedLogs,
        tracing::subscriber::DefaultGuard,
    ) {
        let logs = crate::test_support::CapturedLogs::default();
        let guard = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(logs.clone())
                .finish(),
        );
        (logs, guard)
    }

    fn shutdown_state(repo: Arc<dyn crate::db::RepositoryTrait>, seconds: u32) -> Arc<AppState> {
        let mut settings: crate::config::Settings =
            crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.shutdown.drain_timeout_seconds = seconds;
        AppState::new(
            settings,
            crate::config::Inventory::new(vec![]),
            crate::config::Playbooks { playbooks: vec![] },
            repo,
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_counts_leave_the_full_connection_grace_inside_the_stop_budget() {
        use std::sync::atomic::Ordering;

        let repo = Arc::new(crate::db::MockRepository::new());
        repo.stall_active_count.store(true, Ordering::SeqCst);
        let state = shutdown_state(repo, 30);
        let (logs, _capture) = capture_shutdown();
        let started = Arc::new(tokio::sync::Notify::new());
        let request_started = started.clone();
        let router = Router::new().route(
            "/",
            get(move || async move {
                request_started.notify_one();
                std::future::pending::<()>().await
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = axum_server::Handle::new();
        let server = tokio::spawn(
            bounded_server(listener)
                .handle(handle.clone())
                .serve(router.into_make_service()),
        );
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        started.notified().await;

        let start = Instant::now();
        tokio::time::timeout(Duration::from_secs(65), async {
            drain_and_close(&state, &handle).await;
            assert_eq!(start.elapsed().as_secs(), 30);
            server.await.unwrap().unwrap();
        })
        .await
        .expect("shutdown exceeded the Compose grace period");
        assert_eq!(start.elapsed().as_secs(), 60);
        let logs = logs.text();
        assert_eq!(
            logs.matches("shutdown active mitigation count unavailable")
                .count(),
            2,
            "{logs}"
        );
        assert!(!logs.contains("active_mitigations="), "{logs}");
    }

    #[tokio::test(start_paused = true)]
    async fn short_drains_never_wait_for_a_second_count() {
        let (logs, _capture) = capture_shutdown();
        for (seconds, samples) in [(0, 0), (1, 1), (3, 1), (4, 2)] {
            let state = shutdown_state(Arc::new(crate::db::MockRepository::new()), seconds);
            let start = Instant::now();
            drain_and_close(&state, &axum_server::Handle::new()).await;
            assert_eq!(start.elapsed().as_secs(), u64::from(seconds));
            assert_eq!(logs.text().matches("active_mitigations=0").count(), samples);
            logs.clear();
        }
    }

    #[cfg(feature = "test-utils")]
    #[tokio::test]
    async fn blocked_shutdown_count_releases_the_only_pool_connection() {
        use crate::db::turn_tests::{postgres, while_waiting};

        let (_container, observer) = postgres().await;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(observer.connect_options().as_ref().clone())
            .await
            .unwrap();
        let state = shutdown_state(Arc::new(crate::db::Repository::new(pool.clone())), 30);
        let mut lock = observer.begin().await.unwrap();
        sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .unwrap();
        let count = while_waiting(
            &observer,
            "SELECT COUNT(*)%FROM mitigations%",
            shutdown_count(&state, Instant::now() + COUNT_TIMEOUT, "start"),
            async {},
        )
        .await;
        assert_eq!(count, None);
        tokio::time::timeout(
            Duration::from_secs(1),
            sqlx::query("SELECT 1").execute(&pool),
        )
        .await
        .expect("blocked count still holds the connection")
        .unwrap();
        lock.rollback().await.unwrap();
        assert_eq!(
            shutdown_count(&state, Instant::now() + COUNT_TIMEOUT, "end").await,
            Some(0)
        );
    }

    struct Listener {
        address: SocketAddr,
        /// Notified when a handler starts, after the server has read the head.
        entered: Arc<Notify>,
    }

    /// Serves `/`, `/slow/{seconds}` and a WebSocket echo at `/ws` through
    /// [`bounded_server`].
    async fn listen() -> Listener {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let entered = Arc::new(Notify::new());
        let root_entered = entered.clone();
        let slow_entered = entered.clone();
        let slow = move |Path(seconds): Path<u64>| {
            let entered = slow_entered.clone();
            async move {
                entered.notify_one();
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                "ok"
            }
        };
        let router = Router::new()
            .route(
                "/",
                get(move || {
                    let entered = root_entered.clone();
                    async move {
                        entered.notify_one();
                        "ok"
                    }
                }),
            )
            .route("/slow/{seconds}", get(slow))
            .route(
                "/ws",
                get(|ws: WebSocketUpgrade| async {
                    ws.on_upgrade(|mut socket| async move {
                        while let Some(Ok(message)) = socket.recv().await {
                            if socket.send(message).await.is_err() {
                                break;
                            }
                        }
                    })
                }),
            );
        tokio::spawn(bounded_server(listener).serve(router.into_make_service()));
        Listener { address, entered }
    }

    /// Runs `future` while Tokio's paused clock cannot auto-advance. A
    /// `spawn_blocking` task inhibits auto-advance until it finishes; this one
    /// waits on a channel and is released when the future returns. Hold it
    /// around socket I/O that must reach the server before a paused timer.
    pub(crate) async fn hold_auto_advance<F: Future>(future: F) -> F::Output {
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let guard = tokio::task::spawn_blocking(move || {
            let _ = wait.blocking_recv();
        });
        let output = future.await;
        let _ = release.send(());
        guard.await.expect("the paused-clock guard task");
        output
    }

    /// Fails after a wall-clock minute. A paused-time timeout would fire as soon
    /// as the runtime idles, before the kernel delivers the event.
    pub(crate) async fn within_a_wall_clock_minute<F: Future>(future: F, what: &str) -> F::Output {
        let (expired, expiry) = tokio::sync::oneshot::channel::<()>();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            if matches!(
                stopped.recv_timeout(Duration::from_secs(60)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = expired.send(());
            }
        });
        let result = tokio::select! {
            output = future => Some(output),
            _ = expiry => None,
        };
        drop(stop);
        watchdog.join().expect("wall clock watchdog thread");
        result.unwrap_or_else(|| panic!("{what}"))
    }

    /// Reads until the listener closes the connection and returns how long
    /// that took. The listener sends nothing first. Under host load, loopback
    /// can deliver the server's FIN some time after its timer fired; the
    /// runtime's I/O poll then sees nothing, and paused-time auto-advance would
    /// fire any paused-time guard first. So the guard is a wall-clock one.
    pub(crate) async fn closed_after(stream: &mut (impl AsyncRead + Unpin)) -> Duration {
        let start = Instant::now();
        let mut buffer = [0; 64];
        let read = within_a_wall_clock_minute(
            stream.read(&mut buffer),
            "the listener kept the connection open",
        )
        .await;
        // A close without TLS close_notify is an error for a TLS client.
        assert!(!matches!(read, Ok(n) if n > 0), "{read:?}");
        start.elapsed()
    }

    async fn send_request(socket: &mut TcpStream, path: &str) {
        let head = format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n");
        socket.write_all(head.as_bytes()).await.unwrap();
    }

    async fn read_response(socket: &mut TcpStream) {
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\nok") {
            let byte = socket.read_u8().await;
            response.push(byte.expect("the listener closed the connection"));
        }
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    }

    /// Sends one keep-alive request for `path` and reads its whole response,
    /// with the paused clock held so kernel delivery cannot race its timers.
    async fn request(socket: &mut TcpStream, path: &str) {
        within_a_wall_clock_minute(
            hold_auto_advance(async {
                send_request(socket, path).await;
                read_response(socket).await;
            }),
            "the listener sent no response",
        )
        .await;
    }

    /// Sends one request whose handler sleeps for `wait`, advancing paused time
    /// only after the server has read the head and entered the handler.
    async fn request_after_handler_wait(
        socket: &mut TcpStream,
        path: &str,
        wait: Duration,
        entered: &Notify,
    ) {
        within_a_wall_clock_minute(
            hold_auto_advance(async {
                send_request(socket, path).await;
                entered.notified().await;
                tokio::time::advance(wait).await;
                read_response(socket).await;
            }),
            "the slow handler sent no response",
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_wall_clock_watchdog_exits_when_the_wait_ends() {
        let started = std::time::Instant::now();
        let value = within_a_wall_clock_minute(std::future::ready(7), "unused").await;
        assert_eq!(value, 7);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "watchdog stayed asleep after the wait ended: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_nothing_is_closed_at_the_first_request_timeout() {
        let listener = listen().await;
        let mut socket = TcpStream::connect(listener.address).await.unwrap();
        let closed = closed_after(&mut socket).await;
        assert_eq!(closed.as_secs(), FIRST_REQUEST_TIMEOUT.as_secs());
    }

    /// Before the first request, the shorter first-request limit applies.
    #[tokio::test(start_paused = true)]
    async fn a_partial_first_request_head_is_closed_at_the_first_request_timeout() {
        let listener = listen().await;
        let mut socket = TcpStream::connect(listener.address).await.unwrap();
        hold_auto_advance(socket.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n"))
            .await
            .unwrap();
        let closed = closed_after(&mut socket).await;
        assert_eq!(closed.as_secs(), FIRST_REQUEST_TIMEOUT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_keep_alive_connection_is_closed_at_the_header_read_timeout() {
        let listener = listen().await;
        let mut socket = TcpStream::connect(listener.address).await.unwrap();
        request(&mut socket, "/").await;
        let closed = closed_after(&mut socket).await;
        assert_eq!(closed.as_secs(), HEADER_READ_TIMEOUT.as_secs());
    }

    /// The limit runs from the end of the previous response, so time spent idle
    /// before the head counts.
    #[tokio::test(start_paused = true)]
    async fn a_partial_later_request_head_is_closed_at_the_header_read_timeout() {
        let listener = listen().await;
        let mut socket = TcpStream::connect(listener.address).await.unwrap();
        request(&mut socket, "/").await;
        let start = Instant::now();
        tokio::time::sleep(HEADER_READ_TIMEOUT / 2).await;
        hold_auto_advance(socket.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n"))
            .await
            .unwrap();
        closed_after(&mut socket).await;
        assert_eq!(start.elapsed().as_secs(), HEADER_READ_TIMEOUT.as_secs());
    }

    /// Neither limit cuts a request whose head has arrived: a handler slower than
    /// the first-request limit, then one slower than the head limit on the same
    /// connection, both answer.
    #[tokio::test(start_paused = true)]
    async fn slow_handlers_are_not_cut_by_either_limit() {
        let listener = listen().await;
        let mut socket = TcpStream::connect(listener.address).await.unwrap();
        for wait in [
            FIRST_REQUEST_TIMEOUT + Duration::from_secs(5),
            HEADER_READ_TIMEOUT + Duration::from_secs(30),
        ] {
            let start = Instant::now();
            request_after_handler_wait(
                &mut socket,
                &format!("/slow/{}", wait.as_secs()),
                wait,
                &listener.entered,
            )
            .await;
            assert_eq!(start.elapsed().as_secs(), wait.as_secs());
        }
    }

    /// Once upgraded, a WebSocket is outside both limits.
    #[tokio::test(start_paused = true)]
    async fn an_upgraded_websocket_outlives_both_limits() {
        let listener = listen().await;
        let mut socket = TcpStream::connect(listener.address).await.unwrap();
        let head = within_a_wall_clock_minute(
            hold_auto_advance(async {
                socket
                    .write_all(
                        b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n\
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
            "no WebSocket upgrade response",
        )
        .await;
        assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
        tokio::time::sleep(FIRST_REQUEST_TIMEOUT + HEADER_READ_TIMEOUT * 3).await;
        // A masked text frame carrying "hi".
        let mask = [1, 2, 3, 4];
        let mut frame = vec![0x81, 0x80 | 2];
        frame.extend_from_slice(&mask);
        frame.extend(b"hi".iter().zip(mask).map(|(byte, key)| byte ^ key));
        socket.write_all(&frame).await.unwrap();
        let mut echo = [0; 4];
        within_a_wall_clock_minute(socket.read_exact(&mut echo), "no echo")
            .await
            .expect("the WebSocket closed");
        assert_eq!(echo, [0x81, 2, b'h', b'i']);
    }
}
