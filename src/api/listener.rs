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
/// becoming ready for it. hyper starts it when the previous response ends, so
/// it also closes a keep-alive connection that idles this long. It matches
/// hyper's own default and the 30-second request body limit.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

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
    use axum::{Router, extract::ws::WebSocketUpgrade, routing::get};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::Instant,
    };

    use super::*;

    /// How long a test waits for a close that should already have happened.
    const NEVER: Duration = Duration::from_secs(600);

    /// Serves `/` and a WebSocket echo at `/ws` through [`bounded_server`].
    async fn listen() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route("/", get(|| async { "ok" })).route(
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

    /// Sends one keep-alive request and reads its whole response.
    async fn request(socket: &mut TcpStream) {
        socket
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\nok") {
            response.push(socket.read_u8().await.unwrap());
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
        request(&mut socket).await;
        let closed = closed_after(&mut socket).await;
        assert_eq!(closed.as_secs(), HEADER_READ_TIMEOUT.as_secs());
    }

    /// The limit runs from the end of the previous response, so time spent idle
    /// before the head counts.
    #[tokio::test(start_paused = true)]
    async fn a_partial_later_request_head_is_closed_at_the_header_read_timeout() {
        let mut socket = TcpStream::connect(listen().await).await.unwrap();
        request(&mut socket).await;
        let start = Instant::now();
        tokio::time::sleep(HEADER_READ_TIMEOUT / 2).await;
        socket
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n")
            .await
            .unwrap();
        closed_after(&mut socket).await;
        assert_eq!(start.elapsed().as_secs(), HEADER_READ_TIMEOUT.as_secs());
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
