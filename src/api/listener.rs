//! Limits on how long the native listener waits for a client to send a
//! request, for plain HTTP, HTTPS and mTLS alike.

use std::{net::SocketAddr, time::Duration};

use axum_server::Server;
use tokio::net::TcpListener;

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
        time::Instant,
    };

    use super::*;

    /// How long a test waits for a close that should already have happened.
    const NEVER: Duration = Duration::from_secs(600);

    /// Serves `/`, `/slow/{seconds}` and a WebSocket echo at `/ws` through
    /// [`bounded_server`].
    async fn listen() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let slow = |Path(seconds): Path<u64>| async move {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            "ok"
        };
        let router = Router::new()
            .route("/", get(|| async { "ok" }))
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
        address
    }

    /// Reads until the listener closes the connection and returns how long
    /// that took. The listener sends nothing first.
    pub(crate) async fn closed_after(stream: &mut (impl AsyncRead + Unpin)) -> Duration {
        let start = Instant::now();
        let mut buffer = [0; 64];
        let read = tokio::time::timeout(NEVER, stream.read(&mut buffer))
            .await
            .expect("the listener kept the connection open");
        // A close without TLS close_notify is an error for a TLS client.
        assert!(!matches!(read, Ok(n) if n > 0), "{read:?}");
        start.elapsed()
    }

    /// Sends one keep-alive request for `path` and reads its whole response.
    async fn request(socket: &mut TcpStream, path: &str) {
        let head = format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n");
        socket.write_all(head.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\nok") {
            let byte = socket.read_u8().await;
            response.push(byte.expect("the listener closed the connection"));
        }
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_nothing_is_closed_at_the_first_request_timeout() {
        let mut socket = TcpStream::connect(listen().await).await.unwrap();
        let closed = closed_after(&mut socket).await;
        assert_eq!(closed.as_secs(), FIRST_REQUEST_TIMEOUT.as_secs());
    }

    /// Before the first request, the shorter first-request limit applies.
    #[tokio::test(start_paused = true)]
    async fn a_partial_first_request_head_is_closed_at_the_first_request_timeout() {
        let mut socket = TcpStream::connect(listen().await).await.unwrap();
        socket
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n")
            .await
            .unwrap();
        let closed = closed_after(&mut socket).await;
        assert_eq!(closed.as_secs(), FIRST_REQUEST_TIMEOUT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_keep_alive_connection_is_closed_at_the_header_read_timeout() {
        let mut socket = TcpStream::connect(listen().await).await.unwrap();
        request(&mut socket, "/").await;
        let closed = closed_after(&mut socket).await;
        assert_eq!(closed.as_secs(), HEADER_READ_TIMEOUT.as_secs());
    }

    /// The limit runs from the end of the previous response, so time spent idle
    /// before the head counts.
    #[tokio::test(start_paused = true)]
    async fn a_partial_later_request_head_is_closed_at_the_header_read_timeout() {
        let mut socket = TcpStream::connect(listen().await).await.unwrap();
        request(&mut socket, "/").await;
        let start = Instant::now();
        tokio::time::sleep(HEADER_READ_TIMEOUT / 2).await;
        socket
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n")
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
        let mut socket = TcpStream::connect(listen().await).await.unwrap();
        for wait in [
            FIRST_REQUEST_TIMEOUT + Duration::from_secs(5),
            HEADER_READ_TIMEOUT + Duration::from_secs(30),
        ] {
            let start = Instant::now();
            request(&mut socket, &format!("/slow/{}", wait.as_secs())).await;
            assert_eq!(start.elapsed().as_secs(), wait.as_secs());
        }
    }

    /// Once upgraded, a WebSocket is outside both limits.
    #[tokio::test(start_paused = true)]
    async fn an_upgraded_websocket_outlives_both_limits() {
        let mut socket = TcpStream::connect(listen().await).await.unwrap();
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
        assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
        tokio::time::sleep(FIRST_REQUEST_TIMEOUT + HEADER_READ_TIMEOUT * 3).await;
        // A masked text frame carrying "hi".
        let mask = [1, 2, 3, 4];
        let mut frame = vec![0x81, 0x80 | 2];
        frame.extend_from_slice(&mask);
        frame.extend(b"hi".iter().zip(mask).map(|(byte, key)| byte ^ key));
        socket.write_all(&frame).await.unwrap();
        let mut echo = [0; 4];
        tokio::time::timeout(NEVER, socket.read_exact(&mut echo))
            .await
            .expect("no echo")
            .expect("the WebSocket closed");
        assert_eq!(echo, [0x81, 2, b'h', b'i']);
    }
}
