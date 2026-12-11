//! Native TLS listener for the Hub HTTP server.
//!
//! TLS terminates in the Hub process so route dispatch can rely on transport
//! evidence derived from the authenticated handshake instead of forgeable
//! forwarding headers. Each accepted connection must present the configured
//! public hostname through SNI.

use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use axum::serve::Listener;
use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use futures_util::FutureExt as _;
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

// The kernel backlog absorbs brief bursts; these limits bound the application
// memory and CPU committed before a peer completes transport authentication.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_HANDSHAKES: usize = 128;
const DEFAULT_CERT_RELOAD_INTERVAL: Duration = Duration::from_secs(30);

type AcceptedTlsConnection = (TlsStream<tokio::net::TcpStream>, SocketAddr);
type PendingHandshake = BoxFuture<'static, Option<AcceptedTlsConnection>>;

/// A TCP listener that bounds TLS authentication, enforces one SNI name,
/// and hot-reloads renewed PEM certificate and private-key files without
/// restarting the process.
pub struct NativeTlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    certificate_file: PathBuf,
    private_key_file: PathBuf,
    last_fingerprint: [u8; 32],
    reload_interval: Duration,
    last_reload_check: tokio::time::Instant,
    #[cfg(unix)]
    sighup: Option<tokio::signal::unix::Signal>,
    expected_server_name: Arc<str>,
    pending_handshakes: FuturesUnordered<PendingHandshake>,
    handshake_timeout: Duration,
    max_pending_handshakes: usize,
}

/// Peer address authenticated as the source of a native TLS connection.
#[derive(Clone, Copy, Debug)]
pub struct NativeTlsPeer(
    /// Remote TCP address observed by the native listener.
    pub SocketAddr,
);

fn read_tls_material(certificate_file: &Path, private_key_file: &Path) -> Result<(Vec<u8>, Vec<u8>, [u8; 32])> {
    let cert_bytes = std::fs::read(certificate_file)
        .with_context(|| format!("opening TLS certificate {}", certificate_file.display()))?;
    let key_bytes = std::fs::read(private_key_file)
        .with_context(|| format!("opening TLS private key {}", private_key_file.display()))?;
    let mut hasher = Sha256::new();
    hasher.update((cert_bytes.len() as u64).to_be_bytes());
    hasher.update(&cert_bytes);
    hasher.update((key_bytes.len() as u64).to_be_bytes());
    hasher.update(&key_bytes);
    let fingerprint: [u8; 32] = hasher.finalize().into();
    Ok((cert_bytes, key_bytes, fingerprint))
}

fn build_tls_acceptor(cert_bytes: &[u8], key_bytes: &[u8]) -> Result<TlsAcceptor> {
    let certificates = rustls_pemfile::certs(&mut BufReader::new(cert_bytes))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    anyhow::ensure!(!certificates.is_empty(), "TLS certificate file is empty");

    let private_key = rustls_pemfile::private_key(&mut BufReader::new(key_bytes))?
        .context("TLS private-key file contains no supported key")?;
    let config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("selecting safe TLS protocol versions")?
    .with_no_client_auth()
    .with_single_cert(certificates, private_key)
    .context("TLS certificate and private key are incompatible")?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

impl NativeTlsListener {
    /// Validates that `certificate_file` and `private_key_file` exist, parse
    /// cleanly as PEM, and form a matching TLS certificate/key pair.
    ///
    /// # Errors
    ///
    /// Returns an error if either file cannot be read, contains no usable
    /// material, or the key does not match the certificate.
    pub fn validate_files(certificate_file: &Path, private_key_file: &Path) -> Result<()> {
        let (cert_bytes, key_bytes, _) = read_tls_material(certificate_file, private_key_file)?;
        let _ = build_tls_acceptor(&cert_bytes, &key_bytes)?;
        Ok(())
    }

    /// Configures a TLS listener from PEM certificate and private-key files.
    ///
    /// Renewed files on disk are picked up automatically on a periodic check
    /// interval (and immediately on `SIGHUP` on Unix). If a reload fails
    /// (for example during an in-progress non-atomic write), the previously
    /// valid certificate remains active.
    ///
    /// # Errors
    ///
    /// Returns an error when a PEM file cannot be read, contains no usable
    /// certificate or private key, or the key does not match the certificate.
    pub fn new(
        listener: TcpListener,
        certificate_file: &Path,
        private_key_file: &Path,
        expected_server_name: String,
    ) -> Result<Self> {
        let (cert_bytes, key_bytes, fingerprint) =
            read_tls_material(certificate_file, private_key_file)?;
        let acceptor = build_tls_acceptor(&cert_bytes, &key_bytes)?;
        #[cfg(unix)]
        let sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

        Ok(Self {
            listener,
            acceptor,
            certificate_file: certificate_file.to_path_buf(),
            private_key_file: private_key_file.to_path_buf(),
            last_fingerprint: fingerprint,
            reload_interval: DEFAULT_CERT_RELOAD_INTERVAL,
            last_reload_check: tokio::time::Instant::now(),
            #[cfg(unix)]
            sighup,
            expected_server_name: expected_server_name.into(),
            pending_handshakes: FuturesUnordered::new(),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            max_pending_handshakes: MAX_PENDING_HANDSHAKES,
        })
    }

    /// Checks whether the PEM files changed on disk and hot-swaps the active
    /// [`TlsAcceptor`] when valid new material is present.
    fn maybe_reload(&mut self, force: bool) {
        if !force && self.last_reload_check.elapsed() < self.reload_interval {
            return;
        }
        self.last_reload_check = tokio::time::Instant::now();
        let (cert_bytes, key_bytes, fingerprint) =
            match read_tls_material(&self.certificate_file, &self.private_key_file) {
                Ok(material) => material,
                Err(error) => {
                    tracing::warn!(
                        %error,
                        certificate = %self.certificate_file.display(),
                        "failed to read TLS certificate/key during reload; keeping active certificate"
                    );
                    return;
                }
            };
        if fingerprint == self.last_fingerprint {
            return;
        }
        match build_tls_acceptor(&cert_bytes, &key_bytes) {
            Ok(acceptor) => {
                self.acceptor = acceptor;
                self.last_fingerprint = fingerprint;
                tracing::info!(
                    certificate = %self.certificate_file.display(),
                    "reloaded native TLS certificate and private key"
                );
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    certificate = %self.certificate_file.display(),
                    "failed to parse renewed TLS certificate/key; keeping active certificate"
                );
            }
        }
    }

    async fn wait_sighup(#[cfg(unix)] sighup: &mut Option<tokio::signal::unix::Signal>) {
        #[cfg(unix)]
        {
            match sighup {
                Some(signal) => {
                    if signal.recv().await.is_none() {
                        std::future::pending::<()>().await;
                    }
                }
                None => std::future::pending::<()>().await,
            }
        }
        #[cfg(not(unix))]
        {
            std::future::pending::<()>().await
        }
    }

    fn start_handshake(&mut self, stream: tokio::net::TcpStream, peer: SocketAddr) {
        self.maybe_reload(false);
        // A small response must not wait for acknowledgement of TLS handshake
        // records. This matters for control callers opening a fresh connection.
        if let Err(error) = stream.set_nodelay(true) {
            tracing::warn!(%peer, %error, "native TLS failed to disable TCP coalescing");
            return;
        }

        let acceptor = self.acceptor.clone();
        let expected_server_name = Arc::clone(&self.expected_server_name);
        let handshake_timeout = self.handshake_timeout;

        self.pending_handshakes.push(
            async move {
                let tls =
                    match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(error)) => {
                            tracing::warn!(%peer, %error, "native TLS handshake failed");
                            return None;
                        }
                        Err(_) => {
                            tracing::warn!(%peer, "native TLS handshake timed out");
                            return None;
                        }
                    };
                if tls.get_ref().1.server_name() != Some(expected_server_name.as_ref()) {
                    tracing::warn!(
                        %peer,
                        expected = %expected_server_name,
                        "native TLS client used an absent or unexpected SNI name"
                    );
                    return None;
                }

                Some((tls, peer))
            }
            .boxed(),
        );
    }
}

impl Listener for NativeTlsListener {
    type Io = TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            if self.pending_handshakes.len() >= self.max_pending_handshakes {
                if let Some(connection) = self.pending_handshakes.next().await.flatten() {
                    return connection;
                }

                continue;
            }

            if self.pending_handshakes.is_empty() {
                tokio::select! {
                    () = Self::wait_sighup(#[cfg(unix)] &mut self.sighup) => {
                        self.maybe_reload(true);
                    }
                    accepted = self.listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => self.start_handshake(stream, peer),
                            Err(error) => {
                                tracing::warn!(%error, "native TLS listener failed to accept TCP connection");
                            }
                        }
                    }
                }

                continue;
            }

            tokio::select! {
                biased;
                completed = self.pending_handshakes.next() => {
                    if let Some(connection) = completed.flatten() {
                        return connection;
                    }
                }
                () = Self::wait_sighup(#[cfg(unix)] &mut self.sighup) => {
                    self.maybe_reload(true);
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => self.start_handshake(stream, peer),
                        Err(error) => {
                            tracing::warn!(%error, "native TLS listener failed to accept TCP connection");
                        }
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

impl Connected<IncomingStream<'_, NativeTlsListener>> for NativeTlsPeer {
    fn connect_info(stream: IncomingStream<'_, NativeTlsListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::extract::ConnectInfo;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::serve::Listener as _;
    use axum::Router;
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;

    use super::{NativeTlsListener, NativeTlsPeer};

    const SERVER_NAME: &str = "hub.test";

    struct TlsFixture {
        listener: NativeTlsListener,
        address: std::net::SocketAddr,
        connector: TlsConnector,
        _directory: TempDir,
    }

    async fn tls_fixture(max_pending_handshakes: usize, handshake_timeout: Duration) -> TlsFixture {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let certificate_file = directory.path().join("certificate.pem");
        let private_key_file = directory.path().join("private-key.pem");
        std::fs::write(&certificate_file, cert.pem()).unwrap();
        std::fs::write(&private_key_file, signing_key.serialize_pem()).unwrap();

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp_listener.local_addr().unwrap();
        let mut listener = NativeTlsListener::new(
            tcp_listener,
            &certificate_file,
            &private_key_file,
            SERVER_NAME.to_owned(),
        )
        .unwrap();
        listener.max_pending_handshakes = max_pending_handshakes;
        listener.handshake_timeout = handshake_timeout;

        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client_config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

        TlsFixture {
            listener,
            address,
            connector: TlsConnector::from(Arc::new(client_config)),
            _directory: directory,
        }
    }

    async fn connect_tls(
        connector: TlsConnector,
        address: std::net::SocketAddr,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let stream = TcpStream::connect(address).await.unwrap();
        let server_name = ServerName::try_from(SERVER_NAME).unwrap();

        connector.connect(server_name, stream).await.unwrap()
    }

    #[tokio::test]
    async fn idle_peer_does_not_block_health_check() {
        let fixture = tls_fixture(4, Duration::from_secs(5)).await;
        let app = Router::new().route(
            "/healthz",
            get(
                |ConnectInfo(NativeTlsPeer(_peer)): ConnectInfo<NativeTlsPeer>| async {
                    StatusCode::NO_CONTENT
                },
            ),
        );
        let server = tokio::spawn(async move {
            axum::serve(
                fixture.listener,
                app.into_make_service_with_connect_info::<NativeTlsPeer>(),
            )
            .await
            .unwrap();
        });

        let _idle_peer = TcpStream::connect(fixture.address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        let mut client = connect_tls(fixture.connector, fixture.address).await;
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: hub.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();

        assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
        server.abort();
    }

    #[tokio::test]
    async fn saturated_handshakes_resume_after_the_deadline() {
        let mut fixture = tls_fixture(1, Duration::from_millis(150)).await;
        let mut server = tokio::spawn(async move { fixture.listener.accept().await });

        let _idle_peer = TcpStream::connect(fixture.address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        let connector = fixture.connector;
        let address = fixture.address;
        let mut client = tokio::spawn(async move { connect_tls(connector, address).await });
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut client)
            .await
            .is_err());

        tokio::time::timeout(Duration::from_secs(1), &mut client)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), &mut server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn graceful_shutdown_cancels_an_incomplete_handshake() {
        let fixture = tls_fixture(4, Duration::from_secs(30)).await;
        let (shutdown_sender, shutdown_receiver) = oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(fixture.listener, Router::new())
                .with_graceful_shutdown(async {
                    let _ = shutdown_receiver.await;
                })
                .await
                .unwrap();
        });

        let mut idle_peer = TcpStream::connect(fixture.address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        shutdown_sender.send(()).unwrap();

        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        let mut byte = [0_u8; 1];
        let bytes_read = tokio::time::timeout(Duration::from_secs(1), idle_peer.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes_read, 0);
    }

    #[tokio::test]
    async fn hot_reloads_renewed_certificate_and_retains_valid_cert_on_corrupt_write() {
        let mut fixture = tls_fixture(4, Duration::from_secs(5)).await;
        fixture.listener.reload_interval = Duration::from_millis(1);
        let cert_path = fixture._directory.path().join("certificate.pem");
        let key_path = fixture._directory.path().join("private-key.pem");
        let address = fixture.address;
        let old_connector = fixture.connector;

        let app = Router::new().route("/healthz", get(|| async { StatusCode::NO_CONTENT }));
        let server = tokio::spawn(async move {
            axum::serve(
                fixture.listener,
                app.into_make_service_with_connect_info::<NativeTlsPeer>(),
            )
            .await
            .unwrap();
        });

        // Initial cert works.
        let _first = connect_tls(old_connector.clone(), address).await;

        // Corrupt mid-write must NOT break the active acceptor.
        std::fs::write(&cert_path, b"not a pem").unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let _still_valid = connect_tls(old_connector, address).await;

        // Write a freshly generated replacement cert+key and trust only the new cert.
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, signing_key.serialize_pem()).unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;

        let mut new_roots = RootCertStore::empty();
        new_roots.add(cert.der().clone()).unwrap();
        let new_client_config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(new_roots)
        .with_no_client_auth();
        let new_connector = TlsConnector::from(Arc::new(new_client_config));

        let mut rotated = connect_tls(new_connector, address).await;
        rotated
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: hub.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), rotated.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
        server.abort();
    }
}
