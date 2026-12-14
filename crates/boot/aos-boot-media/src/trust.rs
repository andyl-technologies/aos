//! Applies an immutable Secure Boot db certificate snapshot to boot artifacts.
//!
//! A boot environment carries the currently signing db certificate together
//! with every configured rotation-overlap certificate as one PEM bundle.
//! Verification succeeds only when one complete certificate authorizes the
//! artifact; a malformed bundle is rejected rather than partially consumed.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::process::run_bounded_output;
use crate::{MediaError, Tools};

const MAX_TRUST_BUNDLE_BYTES: u64 = 1024 * 1024;
const MAX_ACTIVE_CERTIFICATES: usize = 32;
const BEGIN_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----";
const END_CERTIFICATE: &str = "-----END CERTIFICATE-----";
const TRUST_VERIFY_TIMEOUT: Duration = Duration::from_secs(120);
const TRUST_CERT_TIMEOUT: Duration = Duration::from_secs(30);
const TRUST_MAX_OUTPUT: usize = 64 * 1024;
const MAX_STAGE_DIR_ATTEMPTS: usize = 1024;

/// Identifies a db certificate bundle and a private scratch directory.
#[derive(Clone, Debug)]
pub struct DbTrust {
    /// PEM bundle of every authorized db certificate.
    pub bundle: PathBuf,
    /// Root-owned scratch directory for staged certificates and public keys.
    pub work_dir: PathBuf,
}

impl DbTrust {
    /// Verifies one UKI's Authenticode signature against the db snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Rejected`] when no certificate authorizes the UKI,
    /// and other variants for a malformed bundle or a failed helper.
    pub fn verify_uki(&self, tools: &Tools, uki: &Path) -> Result<(), MediaError> {
        let staging = StagedWorkDir::create(&self.work_dir)?;
        for (index, certificate) in self.active_certificates()?.iter().enumerate() {
            let certificate_path =
                staging.write_private(&format!("active-db-{index}.crt"), certificate.as_bytes())?;
            validate_certificate(tools, &certificate_path)?;
            let mut command = Command::new(&tools.sbverify);
            command.arg("--cert").arg(&certificate_path).arg(uki);
            let output = run_bounded_output(
                &mut command,
                TRUST_VERIFY_TIMEOUT,
                TRUST_MAX_OUTPUT,
                TRUST_MAX_OUTPUT,
            )
            .map_err(|error| MediaError::Helper(format!("cannot execute sbverify: {error}")))?;
            if output.status.success() {
                return Ok(());
            }
        }
        Err(MediaError::Rejected(
            "artifact is not authorized by the active Secure Boot db set".into(),
        ))
    }

    /// Verifies a detached SHA-256 signature over `data` against the db snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Rejected`] when no certificate's public key
    /// verifies the signature, and other variants for a malformed bundle or a
    /// failed helper.
    pub fn verify_detached_signature(
        &self,
        tools: &Tools,
        data: &Path,
        signature: &Path,
    ) -> Result<(), MediaError> {
        let staging = StagedWorkDir::create(&self.work_dir)?;
        for (index, certificate) in self.active_certificates()?.iter().enumerate() {
            let certificate_path =
                staging.write_private(&format!("active-db-{index}.crt"), certificate.as_bytes())?;
            let mut extract = Command::new(&tools.openssl);
            extract
                .args(["x509", "-pubkey", "-noout", "-in"])
                .arg(&certificate_path);
            let extraction = run_bounded_output(
                &mut extract,
                TRUST_CERT_TIMEOUT,
                TRUST_MAX_OUTPUT,
                TRUST_MAX_OUTPUT,
            )
            .map_err(|error| MediaError::Helper(format!("cannot execute openssl: {error}")))?;
            if !extraction.status.success() {
                return Err(MediaError::Rejected(
                    "active db certificate cannot be parsed by openssl".into(),
                ));
            }
            let public_key =
                staging.write_private(&format!("active-db-{index}.pub"), &extraction.stdout)?;

            let mut verify = Command::new(&tools.openssl);
            verify
                .args(["dgst", "-sha256", "-verify"])
                .arg(&public_key)
                .arg("-signature")
                .arg(signature)
                .arg(data);
            let verification = run_bounded_output(
                &mut verify,
                TRUST_VERIFY_TIMEOUT,
                TRUST_MAX_OUTPUT,
                TRUST_MAX_OUTPUT,
            )
            .map_err(|error| MediaError::Helper(format!("cannot execute openssl: {error}")))?;
            if verification.status.success() {
                return Ok(());
            }
        }
        Err(MediaError::Rejected(
            "signature is not authorized by the active Secure Boot db set".into(),
        ))
    }

    fn active_certificates(&self) -> Result<Vec<String>, MediaError> {
        let bytes = match crate::read_bounded_file(&self.bundle, MAX_TRUST_BUNDLE_BYTES) {
            Ok(bytes) if !bytes.is_empty() => bytes,
            Ok(_) => {
                return Err(MediaError::Rejected(
                    "authorized db trust bundle is empty, oversized, or not a regular file".into(),
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::FileTooLarge
                ) =>
            {
                return Err(MediaError::Rejected(
                    "authorized db trust bundle is empty, oversized, or not a regular file".into(),
                ));
            }
            Err(error) => return Err(MediaError::Io(error)),
        };
        let bundle = String::from_utf8(bytes).map_err(|_| {
            MediaError::Rejected("authorized db trust bundle is not valid UTF-8".into())
        })?;
        parse_certificates(&bundle).map_err(MediaError::Rejected)
    }
}

/// Unique private per-call staging directory removed automatically on drop.
struct StagedWorkDir {
    dir: PathBuf,
}

impl StagedWorkDir {
    fn create(base: &Path) -> Result<Self, MediaError> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);

        fs::create_dir_all(base)?;
        let pid = std::process::id();
        for _ in 0..MAX_STAGE_DIR_ATTEMPTS {
            let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let nonce = stage_nonce(seq);
            let candidate = base.join(format!("db-stage-{pid}-{seq}-{nonce:016x}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { dir: candidate }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(MediaError::Io(error)),
            }
        }
        Err(MediaError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted unique db staging directory names",
        )))
    }

    fn write_private(&self, name: &str, contents: &[u8]) -> Result<PathBuf, MediaError> {
        let path = self.dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(contents)?;
        file.flush()?;
        Ok(path)
    }
}

impl Drop for StagedWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn stage_nonce(sequence: u64) -> u64 {
    let mut bytes = [0_u8; 8];
    if let Ok(mut urandom) = File::open("/dev/urandom")
        && urandom.read_exact(&mut bytes).is_ok()
    {
        return u64::from_ne_bytes(bytes) ^ sequence;
    }
    (u64::from(std::process::id()) << 32) ^ sequence.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Splits a PEM bundle into complete certificates, rejecting any stray data.
///
/// # Errors
///
/// Returns a reason when the bundle is empty, contains data outside a
/// certificate, has an unterminated certificate, or exceeds the certificate
/// count bound.
pub fn parse_certificates(bundle: &str) -> Result<Vec<String>, String> {
    let mut remaining = bundle;
    let mut certificates = Vec::new();
    loop {
        remaining = remaining.trim_start();
        if remaining.is_empty() {
            break;
        }
        if !remaining.starts_with(BEGIN_CERTIFICATE) {
            return Err("active db trust bundle contains data outside a PEM certificate".into());
        }
        let end_offset = remaining.find(END_CERTIFICATE).ok_or_else(|| {
            "active db trust bundle contains an unterminated certificate".to_string()
        })? + END_CERTIFICATE.len();
        certificates.push(format!("{}\n", &remaining[..end_offset]));
        if certificates.len() > MAX_ACTIVE_CERTIFICATES {
            return Err("active db trust bundle contains too many certificates".into());
        }
        remaining = &remaining[end_offset..];
    }
    if certificates.is_empty() {
        return Err("active db trust bundle contains no certificates".into());
    }
    Ok(certificates)
}

fn validate_certificate(tools: &Tools, certificate: &Path) -> Result<(), MediaError> {
    let mut command = Command::new(&tools.openssl);
    command.args(["x509", "-noout", "-in"]).arg(certificate);
    let output = run_bounded_output(
        &mut command,
        TRUST_CERT_TIMEOUT,
        TRUST_MAX_OUTPUT,
        TRUST_MAX_OUTPUT,
    )
    .map_err(|error| MediaError::Helper(format!("cannot execute openssl: {error}")))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(MediaError::Rejected(
            "active db trust bundle contains an invalid X.509 certificate".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{StagedWorkDir, parse_certificates};
    use crate::MediaError;

    const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n";

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> io::Result<Self> {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "aos-boot-media-trust-{label}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn accepts_an_ordered_certificate_set() {
        let bundle = format!("\n{CERTIFICATE}\n{CERTIFICATE}");
        assert_eq!(parse_certificates(&bundle).map(|certs| certs.len()), Ok(2));
    }

    #[test]
    fn rejects_trailing_or_unterminated_data() {
        assert!(parse_certificates(&format!("{CERTIFICATE}junk")).is_err());
        assert!(parse_certificates("-----BEGIN CERTIFICATE-----\n").is_err());
    }

    #[test]
    fn staged_work_dir_creates_private_files_and_cleans_up_on_drop() -> Result<(), MediaError> {
        let base = ScratchDir::new("stage")?;
        let staged_dir_path;
        let staged_file_path;
        {
            let stage = StagedWorkDir::create(&base.0)?;
            staged_dir_path = stage.dir.clone();
            assert_eq!(
                fs::symlink_metadata(&staged_dir_path)?.permissions().mode() & 0o777,
                0o700
            );

            staged_file_path = stage.write_private("active-db-0.crt", CERTIFICATE.as_bytes())?;
            assert_eq!(
                fs::symlink_metadata(&staged_file_path)?
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(fs::read_to_string(&staged_file_path)?, CERTIFICATE);

            let collision = stage.write_private("active-db-0.crt", b"overwrite");
            assert!(matches!(
                collision,
                Err(MediaError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists
            ));
        }
        assert!(!staged_dir_path.exists());
        assert!(!staged_file_path.exists());
        Ok(())
    }
}
