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
        sync::{Arc, Mutex},
        time::Duration,
    };

    use axum::{Router, routing::get};
    use rustls::{
        AlertDescription, NamedGroup, ProtocolVersion,
        crypto::{SupportedKxGroup, aws_lc_rs},
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        version::{TLS12, TLS13},
    };
    use serde_json::Value;

    use super::*;
    use crate::fixture_tls;

    #[derive(Clone, Default)]
    struct LogCapture(Arc<Mutex<Vec<u8>>>);

    impl Write for LogCapture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Captures this thread's debug events. Every test here installs it before
    /// its first handshake: tracing caches a callsite's interest from the
    /// first thread to reach it, and a concurrent test without a debug
    /// subscriber would otherwise turn the handshake events off for all.
    fn capture_logs() -> (LogCapture, tracing::subscriber::DefaultGuard) {
        let capture = LogCapture::default();
        let writer = capture.clone();
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(move || writer.clone())
                .finish(),
        );
        (capture, guard)
    }

    /// The fields of each captured event with this message.
    fn events(capture: &LogCapture, message: &str) -> Vec<Value> {
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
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
        let server = axum_server::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .acceptor(HttpsAcceptor::new(&tls, mtls).unwrap())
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
        }
    }

    /// Connects with a rustls client limited to `versions` and `groups`,
    /// presenting the fixture certificate when `mtls`, and completes one
    /// request. Returns the negotiated version and group.
    async fn connect(
        listener: &Listener,
        mtls: bool,
        versions: &[&'static rustls::SupportedProtocolVersion],
        groups: &[&'static dyn SupportedKxGroup],
    ) -> Result<(ProtocolVersion, NamedGroup), io::Error> {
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
        let config = if mtls {
            builder
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(listener.leaf.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(listener.key.as_bytes()).unwrap(),
                )
                .unwrap()
        } else {
            builder.with_no_client_auth()
        };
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
            ))
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_tls12_only_client_is_refused_with_and_without_mtls() {
        let (capture, _guard) = capture_logs();
        for mtls in [false, true] {
            let listener = listen(mtls).await;
            let error = connect(&listener, mtls, &[&TLS12], aws_lc_rs::ALL_KX_GROUPS)
                .await
                .expect_err(&format!("mtls={mtls}"));
            let error = error
                .get_ref()
                .and_then(|error| error.downcast_ref::<rustls::Error>());
            assert_eq!(
                error,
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
        for mtls in [false, true] {
            let listener = listen(mtls).await;
            // rustls's own client order: the hybrid first, then classical.
            let negotiated = connect(&listener, mtls, &[&TLS13], aws_lc_rs::DEFAULT_KX_GROUPS)
                .await
                .unwrap();
            assert_eq!(
                negotiated,
                (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768),
                "mtls={mtls}"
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
    async fn a_classical_only_client_negotiates_x25519_with_and_without_mtls() {
        let classical = [
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
        let (_capture, _guard) = capture_logs();
        for mtls in [false, true] {
            let listener = listen(mtls).await;
            let negotiated = connect(&listener, mtls, &[&TLS13], &classical)
                .await
                .unwrap();
            assert_eq!(
                negotiated,
                (ProtocolVersion::TLSv1_3, NamedGroup::X25519),
                "mtls={mtls}"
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
        let error = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>());
        assert_eq!(
            error,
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
}
