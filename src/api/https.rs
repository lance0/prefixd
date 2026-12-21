//! The native HTTPS listener's TLS acceptor.

use std::{io, sync::Arc};

use axum_server::{
    accept::Accept,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use futures_util::future::BoxFuture;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

use crate::config::TlsConfig;

/// Accepts TLS with the policy in [`TlsConfig::server_config`] and logs each
/// handshake's peer, protocol version and key exchange group at debug level.
#[derive(Clone)]
pub struct HttpsAcceptor(RustlsAcceptor);

impl HttpsAcceptor {
    /// Builds the listener's TLS configuration from the configured files, as
    /// `prefixd --check` does.
    pub fn new(tls: &TlsConfig, require_client_cert: bool) -> anyhow::Result<Self> {
        let config = tls.server_config(require_client_cert)?;
        Ok(Self(RustlsAcceptor::new(RustlsConfig::from_config(
            Arc::new(config),
        ))))
    }
}

impl<S> Accept<TcpStream, S> for HttpsAcceptor
where
    RustlsAcceptor: Accept<TcpStream, S, Stream = TlsStream<TcpStream>>,
    <RustlsAcceptor as Accept<TcpStream, S>>::Future: Send + 'static,
{
    type Stream = TlsStream<TcpStream>;
    type Service = <RustlsAcceptor as Accept<TcpStream, S>>::Service;
    type Future = BoxFuture<'static, io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let peer = stream.peer_addr().ok().map(tracing::field::display);
        let handshake = self.0.accept(stream, service);
        Box::pin(async move {
            let accepted = handshake.await;
            match &accepted {
                Ok((stream, _)) => {
                    let connection = stream.get_ref().1;
                    if let (Some(version), Some(group)) = (
                        connection.protocol_version(),
                        connection.negotiated_key_exchange_group(),
                    ) {
                        tracing::debug!(
                            peer,
                            tls_version = ?version,
                            tls_kx_group = ?group.name(),
                            "TLS handshake complete"
                        );
                    }
                }
                Err(error) => tracing::debug!(peer, %error, "TLS handshake failed"),
            }
            accepted
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::SocketAddr,
        sync::Arc,
        time::Duration,
    };

    use axum::{Router, routing::get};
    use rustls::{
        AlertDescription, HandshakeKind, NamedGroup, ProtocolVersion,
        crypto::{SupportedKxGroup, aws_lc_rs},
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        version::{TLS12, TLS13},
    };
    use serde_json::Value;

    use super::*;
    use crate::fixture_tls;
    use crate::test_support::{CapturedLogs, capture as capture_with};

    /// Captures this thread's debug events.
    fn capture_logs() -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
        let capture = CapturedLogs::default();
        let guard = capture_with(
            tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(capture.clone())
                .finish(),
        );
        (capture, guard)
    }

    /// The fields of each captured event with this message.
    fn events(capture: &CapturedLogs, message: &str) -> Vec<Value> {
        let output = capture.text();
        output
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].clone())
            .filter(|fields| fields["message"] == message)
            .collect()
    }

    struct Listener {
        address: SocketAddr,
        handle: axum_server::Handle<SocketAddr>,
        server: tokio::task::JoinHandle<io::Result<()>>,
        root: String,
        leaf: String,
        key: String,
        handshake_complete: tokio::sync::watch::Receiver<bool>,
    }

    /// Signals the test once the server side of a TLS connection has completed
    /// its handshake and handed the stream back to the listener.
    #[derive(Clone)]
    struct HandshakeComplete {
        inner: HttpsAcceptor,
        done: Arc<tokio::sync::watch::Sender<bool>>,
    }

    impl<S> axum_server::accept::Accept<tokio::net::TcpStream, S> for HandshakeComplete
    where
        HttpsAcceptor: axum_server::accept::Accept<
                tokio::net::TcpStream,
                S,
                Stream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
            >,
        <HttpsAcceptor as axum_server::accept::Accept<tokio::net::TcpStream, S>>::Future:
            Send + 'static,
    {
        type Stream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
        type Service =
            <HttpsAcceptor as axum_server::accept::Accept<tokio::net::TcpStream, S>>::Service;
        type Future = BoxFuture<'static, std::io::Result<(Self::Stream, Self::Service)>>;

        fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
            let future = self.inner.accept(stream, service);
            let done = self.done.clone();
            Box::pin(async move {
                let accepted = future.await;
                if accepted.is_ok() {
                    done.send_replace(true);
                }
                accepted
            })
        }
    }

    /// Serves through the acceptor startup uses, built from files as startup
    /// reads them.
    async fn listen(mtls: bool) -> Listener {
        let (root, leaf, key) = fixture_tls::loopback_certificates();
        let directory = tempfile::tempdir().unwrap();
        let write = |name: &str, value: &str| {
            let path = directory.path().join(name);
            std::fs::write(&path, value).unwrap();
            path.to_str().unwrap().to_owned()
        };
        let tls = TlsConfig {
            cert_path: write("server.pem", &leaf),
            key_path: write("key.pem", &key),
            ca_path: Some(write("ca.pem", &root)),
        };
        let handle = axum_server::Handle::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (handshake_sender, handshake_complete) = tokio::sync::watch::channel(false);
        let server = crate::api::bounded_server(listener)
            .acceptor(HandshakeComplete {
                inner: HttpsAcceptor::new(&tls, mtls).unwrap(),
                done: Arc::new(handshake_sender),
            })
            .handle(handle.clone());
        let router = Router::new().route("/", get(|| async { "ok" }));
        let server = tokio::spawn(server.serve(router.into_make_service()));
        let address = handle.listening().await.unwrap();
        Listener {
            address,
            handle,
            server,
            root,
            leaf,
            key,
            handshake_complete,
        }
    }

    /// A rustls client limited to `versions` and `groups` that presents the
    /// fixture certificate when `mtls`.
    fn client_config(
        listener: &Listener,
        mtls: bool,
        versions: &[&'static rustls::SupportedProtocolVersion],
        groups: &[&'static dyn SupportedKxGroup],
    ) -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: groups.to_vec(),
            ..aws_lc_rs::default_provider()
        });
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(listener.root.as_bytes()).unwrap())
            .unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots);
        if mtls {
            builder
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(listener.leaf.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(listener.key.as_bytes()).unwrap(),
                )
                .unwrap()
        } else {
            builder.with_no_client_auth()
        }
    }

    /// Connects with [`client_config`] and completes one request. Returns the
    /// negotiated version and group, and whether the server asked for another
    /// key share.
    async fn connect(
        listener: &Listener,
        mtls: bool,
        versions: &[&'static rustls::SupportedProtocolVersion],
        groups: &[&'static dyn SupportedKxGroup],
    ) -> Result<(ProtocolVersion, NamedGroup, HandshakeKind), io::Error> {
        let config = client_config(listener, mtls, versions, groups);
        let address = listener.address;
        tokio::task::spawn_blocking(move || {
            let mut socket = std::net::TcpStream::connect(address)?;
            // A bound on a broken server, not a wait.
            socket.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut connection =
                rustls::ClientConnection::new(Arc::new(config), "127.0.0.1".try_into().unwrap())
                    .unwrap();
            let mut tls = rustls::Stream::new(&mut connection, &mut socket);
            tls.write_all(b"GET / HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n")?;
            let mut response = Vec::new();
            let mut chunk = [0; 1024];
            while !response.ends_with(b"\r\n\r\nok") {
                match tls.read(&mut chunk)? {
                    0 => break,
                    read => response.extend_from_slice(&chunk[..read]),
                }
            }
            assert!(response.starts_with(b"HTTP/1.1 200 OK"), "{response:?}");
            Ok((
                connection.protocol_version().unwrap(),
                connection.negotiated_key_exchange_group().unwrap().name(),
                connection.handshake_kind().unwrap(),
            ))
        })
        .await
        .unwrap()
    }

    /// The rustls error inside a refused connection's I/O error.
    fn tls_error(error: &io::Error) -> Option<&rustls::Error> {
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>())
    }

    /// Connects over TLS 1.3 offering only `groups`, without and then with
    /// mTLS.
    async fn offer(
        groups: &[&'static dyn SupportedKxGroup],
    ) -> Vec<Result<(ProtocolVersion, NamedGroup, HandshakeKind), io::Error>> {
        let mut results = Vec::new();
        for mtls in [false, true] {
            let listener = listen(mtls).await;
            results.push(connect(&listener, mtls, &[&TLS13], groups).await);
        }
        results
    }

    #[tokio::test]
    async fn a_tls12_only_client_is_refused_with_and_without_mtls() {
        let (capture, _guard) = capture_logs();
        for mtls in [false, true] {
            let listener = listen(mtls).await;
            let error = connect(&listener, mtls, &[&TLS12], aws_lc_rs::ALL_KX_GROUPS)
                .await
                .expect_err(&format!("mtls={mtls}"));
            assert_eq!(
                tls_error(&error),
                Some(&rustls::Error::AlertReceived(
                    AlertDescription::ProtocolVersion
                )),
                "mtls={mtls}"
            );
        }
        assert_eq!(events(&capture, "TLS handshake failed").len(), 2);
    }

    #[tokio::test]
    async fn a_client_offering_x25519mlkem768_negotiates_it_with_and_without_mtls() {
        let (capture, _guard) = capture_logs();
        // rustls's own client order: the hybrid first, then classical.
        for (mtls, negotiated) in offer(aws_lc_rs::DEFAULT_KX_GROUPS).await.iter().enumerate() {
            assert_eq!(
                negotiated.as_ref().unwrap(),
                &(
                    ProtocolVersion::TLSv1_3,
                    NamedGroup::X25519MLKEM768,
                    HandshakeKind::Full
                ),
                "mtls={}",
                mtls == 1
            );
        }
        // The server logs what it negotiated, once per connection.
        let handshakes = events(&capture, "TLS handshake complete");
        assert_eq!(handshakes.len(), 2, "{handshakes:?}");
        for fields in handshakes {
            assert_eq!(fields["tls_version"], "TLSv1_3", "{fields}");
            assert_eq!(fields["tls_kx_group"], "X25519MLKEM768", "{fields}");
        }
    }

    #[tokio::test]
    async fn a_client_offering_only_one_post_quantum_group_negotiates_it_with_and_without_mtls() {
        let (_capture, _guard) = capture_logs();
        for group in [
            aws_lc_rs::kx_group::SECP256R1MLKEM768,
            aws_lc_rs::kx_group::MLKEM1024,
        ] {
            for (mtls, negotiated) in offer(&[group]).await.iter().enumerate() {
                assert_eq!(
                    negotiated.as_ref().unwrap(),
                    &(ProtocolVersion::TLSv1_3, group.name(), HandshakeKind::Full),
                    "mtls={}",
                    mtls == 1
                );
            }
        }
    }

    /// The client's key share is X25519, which the listener refuses, so the
    /// listener asks for P-384 and the handshake completes on the retry.
    #[tokio::test]
    async fn a_classical_only_client_negotiates_p384_with_and_without_mtls() {
        let (_capture, _guard) = capture_logs();
        let classical = [
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
        for (mtls, negotiated) in offer(&classical).await.iter().enumerate() {
            assert_eq!(
                negotiated.as_ref().unwrap(),
                &(
                    ProtocolVersion::TLSv1_3,
                    NamedGroup::secp384r1,
                    HandshakeKind::FullWithHelloRetryRequest
                ),
                "mtls={}",
                mtls == 1
            );
        }
    }

    #[tokio::test]
    async fn a_client_offering_only_x25519_and_p256_is_refused_with_and_without_mtls() {
        let (_capture, _guard) = capture_logs();
        let groups = [aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
        for (mtls, refused) in offer(&groups).await.iter().enumerate() {
            let error = refused.as_ref().expect_err(&format!("mtls={}", mtls == 1));
            assert_eq!(
                tls_error(error),
                Some(&rustls::Error::AlertReceived(
                    AlertDescription::HandshakeFailure
                )),
                "mtls={}",
                mtls == 1
            );
        }
    }

    #[tokio::test]
    async fn the_mtls_listener_still_requires_a_client_certificate() {
        let (_capture, _guard) = capture_logs();
        let listener = listen(true).await;
        let error = connect(&listener, false, &[&TLS13], aws_lc_rs::DEFAULT_KX_GROUPS)
            .await
            .unwrap_err();
        assert_eq!(
            tls_error(&error),
            Some(&rustls::Error::AlertReceived(
                AlertDescription::CertificateRequired
            ))
        );
    }

    /// A client that connects and never finishes its handshake does not hold up
    /// graceful shutdown until the 10-second handshake timeout.
    #[tokio::test(start_paused = true)]
    async fn graceful_shutdown_does_not_wait_for_an_unfinished_handshake() {
        let (_capture, _guard) = capture_logs();
        let listener = listen(false).await;
        let _stalled = tokio::net::TcpStream::connect(listener.address)
            .await
            .unwrap();
        // Yielding keeps the paused clock still until the server counts the
        // connection.
        for _ in 0..10_000 {
            if listener.handle.connection_count() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(listener.handle.connection_count(), 1);
        let start = tokio::time::Instant::now();
        listener
            .handle
            .graceful_shutdown(Some(Duration::from_secs(30)));
        listener.server.await.unwrap().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
    }

    /// After the handshake, a client that sends nothing is closed at the
    /// first-request limit, which starts only once the handshake is done: a
    /// handshake that starts 5 seconds after accept moves the close by 5 seconds.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_nothing_after_the_handshake_is_closed_with_and_without_mtls() {
        let (_capture, _guard) = capture_logs();
        let handshake_delay = Duration::from_secs(5);
        for mtls in [false, true] {
            let mut listener = listen(mtls).await;
            let config = client_config(&listener, mtls, &[&TLS13], aws_lc_rs::DEFAULT_KX_GROUPS);
            let socket = tokio::net::TcpStream::connect(listener.address)
                .await
                .unwrap();
            // Yielding keeps the paused clock still until the server has
            // accepted, so the delay below runs after accept.
            for _ in 0..10_000 {
                if listener.handle.connection_count() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(listener.handle.connection_count(), 1);
            let accepted = tokio::time::Instant::now();
            tokio::time::sleep(handshake_delay).await;
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect("127.0.0.1".try_into().unwrap(), socket)
                .await
                .unwrap();
            listener
                .handshake_complete
                .wait_for(|complete| *complete)
                .await
                .unwrap();
            let closed = crate::api::listener::tests::closed_after(&mut tls).await;
            assert_eq!(
                closed.as_secs(),
                crate::api::listener::FIRST_REQUEST_TIMEOUT.as_secs(),
                "mtls={mtls}"
            );
            assert_eq!(
                accepted.elapsed().as_secs(),
                (handshake_delay + crate::api::listener::FIRST_REQUEST_TIMEOUT).as_secs(),
                "mtls={mtls}"
            );
        }
    }
}
