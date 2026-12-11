//! Mutual-TLS configuration and authenticated daemon transport identities.
//!
//! Remote Crucible clients authenticate with an X.509 certificate rooted in
//! the daemon's configured client CA. The transport exposes only a stable
//! SHA-256 certificate fingerprint to higher layers; certificate parsing and
//! policy remain transport concerns.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aos_core::Sha256Digest;
use aos_fs::{FsError, RegularReadOptions, read_regular};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;
use tokio_rustls::TlsAcceptor;

/// Maximum accepted PEM file size for mutual-TLS certificates and private keys.
const TLS_PEM_MAX_BYTES: usize = 1024 * 1024;

/// Identity proven by one authenticated daemon transport connection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugTransportIdentity {
    certificate_sha256: String,
}

impl DebugTransportIdentity {
    /// Derives an identity from the authenticated leaf certificate bytes.
    #[must_use]
    pub fn from_leaf_certificate(certificate: &[u8]) -> Self {
        Self {
            certificate_sha256: Sha256Digest::digest_hex(certificate),
        }
    }

    /// Returns the lowercase SHA-256 fingerprint of the leaf certificate.
    #[must_use]
    pub fn certificate_sha256(&self) -> &str {
        &self.certificate_sha256
    }
}

/// Errors returned while loading mutual-TLS server material.
#[derive(Debug, Error)]
pub enum MutualTlsServerConfigError {
    /// A PEM file could not be opened.
    #[error("cannot open mutual-TLS {kind} file {path}: {source}")]
    Open {
        /// Kind of TLS material being loaded.
        kind: &'static str,
        /// Path that could not be opened.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },
    /// A PEM file contained malformed material.
    #[error("cannot parse mutual-TLS {kind} file {path}: {message}")]
    Parse {
        /// Kind of TLS material being loaded.
        kind: &'static str,
        /// Path containing invalid material.
        path: PathBuf,
        /// Parser diagnostic.
        message: String,
    },
    /// A required PEM file contained no usable records.
    #[error("mutual-TLS {kind} file {path} contains no usable records")]
    Empty {
        /// Kind of TLS material being loaded.
        kind: &'static str,
        /// Empty or unsupported PEM file.
        path: PathBuf,
    },
    /// Rustls rejected the configured trust anchors or server identity.
    #[error("invalid mutual-TLS server configuration: {message}")]
    InvalidConfiguration {
        /// Stable configuration diagnostic.
        message: String,
    },
}

/// Loads a mutual-TLS server acceptor from PEM files.
///
/// Every accepted connection must present a client certificate chaining to
/// `client_ca_path`. The acceptor advertises HTTP/2 only.
///
/// # Errors
///
/// Returns [`MutualTlsServerConfigError`] when a file cannot be read or parsed,
/// no required record is present, or rustls rejects the trust roots or server
/// certificate and private key.
pub fn mutual_tls_acceptor_from_pem(
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
) -> Result<TlsAcceptor, MutualTlsServerConfigError> {
    // Both crypto backends are enabled in the workspace; select one before
    // rustls builds the verifier or server configuration.
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certificates = load_certificates(certificate_path, "server certificate")?;
    let private_key = load_private_key(private_key_path)?;
    let client_roots = load_certificates(client_ca_path, "client CA")?;
    let mut roots = RootCertStore::empty();
    let (accepted, rejected) = roots.add_parsable_certificates(client_roots);
    if accepted == 0 || rejected != 0 {
        return Err(MutualTlsServerConfigError::InvalidConfiguration {
            message: format!(
                "client CA set accepted {accepted} certificate(s) and rejected {rejected}"
            ),
        });
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|error| MutualTlsServerConfigError::InvalidConfiguration {
            message: error.to_string(),
        })?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, private_key)
        .map_err(|error| MutualTlsServerConfigError::InvalidConfiguration {
            message: error.to_string(),
        })?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn read_tls_pem_bytes(
    path: &Path,
    kind: &'static str,
) -> Result<Vec<u8>, MutualTlsServerConfigError> {
    read_regular(path, RegularReadOptions::nofollow(TLS_PEM_MAX_BYTES)).map_err(|error| {
        let source = match error {
            FsError::Io { source, .. } => source,
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other),
        };
        MutualTlsServerConfigError::Open {
            kind,
            path: path.to_path_buf(),
            source,
        }
    })
}

fn load_certificates(
    path: &Path,
    kind: &'static str,
) -> Result<Vec<CertificateDer<'static>>, MutualTlsServerConfigError> {
    let bytes = read_tls_pem_bytes(path, kind)?;
    let mut reader = Cursor::new(bytes);
    let certificates = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| MutualTlsServerConfigError::Parse {
            kind,
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
    if certificates.is_empty() {
        return Err(MutualTlsServerConfigError::Empty {
            kind,
            path: path.to_path_buf(),
        });
    }
    Ok(certificates)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, MutualTlsServerConfigError> {
    let bytes = read_tls_pem_bytes(path, "server private key")?;
    let mut reader = Cursor::new(bytes);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|error| MutualTlsServerConfigError::Parse {
            kind: "server private key",
            path: path.to_path_buf(),
            message: error.to_string(),
        })?
        .ok_or_else(|| MutualTlsServerConfigError::Empty {
            kind: "server private key",
            path: path.to_path_buf(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_identity_is_stable_and_unambiguous() {
        let identity = DebugTransportIdentity::from_leaf_certificate(b"client-certificate");
        assert_eq!(identity.certificate_sha256().len(), 64);
        assert!(
            identity
                .certificate_sha256()
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        assert_eq!(
            identity,
            DebugTransportIdentity::from_leaf_certificate(b"client-certificate")
        );
        assert_ne!(
            identity,
            DebugTransportIdentity::from_leaf_certificate(b"other-certificate")
        );
    }

    #[test]
    fn pem_loader_rejects_symlinks_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("cert.pem");
        let link = dir.path().join("link.pem");
        std::fs::write(&real, b"not-a-cert").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(matches!(
            load_certificates(&link, "server certificate"),
            Err(MutualTlsServerConfigError::Open { .. })
        ));

        let oversized = dir.path().join("oversized.pem");
        std::fs::write(&oversized, vec![b'A'; TLS_PEM_MAX_BYTES + 1]).unwrap();
        assert!(matches!(
            load_private_key(&oversized),
            Err(MutualTlsServerConfigError::Open { .. })
        ));
    }
}
