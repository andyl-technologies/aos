//! Private-key loading and the public identities reported for each key.
//!
//! Every loaded key carries the exact public bytes whose SHA-256 the
//! coordinator compares against independently pinned material: the raw
//! 32-byte Ed25519 public key, the committed OpenSSH trust line, an X.509
//! certificate PEM, or a bare SubjectPublicKeyInfo PEM.

use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use rustix::fs::{Mode, OFlags, openat};
use ssh_key::PrivateKey;
use zeroize::Zeroizing;

use crate::config::KeyMaterial;

/// Upper bound for any private-key file read into memory.
const MAX_PRIVATE_KEY_BYTES: u64 = 256 * 1024;

/// Upper bound for any public certificate or public-key file read into memory.
const MAX_PUBLIC_MATERIAL_BYTES: usize = 256 * 1024;

/// A private key resolved from configuration together with its public identity.
pub enum LoadedKey {
    /// Ed25519 key used for detached request-digest and raw payload signatures.
    Ed25519(SigningKey),
    /// OpenSSH Ed25519 key used for SSHSIG signatures.
    Openssh {
        /// Parsed unencrypted private key.
        key: PrivateKey,
        /// Exact roster trust line identifying the key.
        trust_line: String,
    },
    /// RSA key whose public identity is a file the image assembly embeds.
    Rsa {
        /// Absolute path of the PEM private key, for external tools.
        private_key_path: PathBuf,
        /// Absolute path of the certificate or public key PEM.
        public_path: PathBuf,
        /// Whether `public_path` is an X.509 certificate rather than a bare key.
        certificate: bool,
    },
}

impl LoadedKey {
    /// Loads and checks the key described by one configuration entry.
    ///
    /// # Errors
    ///
    /// Returns an error when a file cannot be read or parsed, an RSA key file
    /// is empty, an OpenSSH key is encrypted or not Ed25519, or the configured
    /// trust line does not match the key.
    pub fn load(material: &KeyMaterial) -> Result<Self> {
        match material {
            KeyMaterial::Ed25519Pkcs8Pem { private_key } => {
                let der = read_pem_body(private_key, "PRIVATE KEY")?;
                let key = SigningKey::from_pkcs8_der(&der)
                    .with_context(|| format!("parsing {}", private_key.display()))?;
                Ok(Self::Ed25519(key))
            }
            KeyMaterial::OpensshEd25519 {
                private_key,
                trust_line,
            } => {
                let pem = read_private_key_text(private_key, "OpenSSH private key")?;
                let key = PrivateKey::from_openssh(pem.trim())
                    .with_context(|| format!("parsing {}", private_key.display()))?;
                if key.is_encrypted() {
                    bail!("OpenSSH key {} is encrypted", private_key.display());
                }
                if key.algorithm() != ssh_key::Algorithm::Ed25519 {
                    bail!("OpenSSH key {} is not Ed25519", private_key.display());
                }
                require_trust_line_match(&key, trust_line)?;
                Ok(Self::Openssh {
                    key,
                    trust_line: trust_line.clone(),
                })
            }
            KeyMaterial::RsaX509 {
                private_key,
                certificate,
            } => Ok(Self::Rsa {
                private_key_path: validate_private_key_file(private_key, "RSA private key")?,
                public_path: certificate.clone(),
                certificate: true,
            }),
            KeyMaterial::RsaPublicPem {
                private_key,
                public_key,
            } => Ok(Self::Rsa {
                private_key_path: validate_private_key_file(private_key, "RSA private key")?,
                public_path: public_key.clone(),
                certificate: false,
            }),
        }
    }

    /// Returns the digest of the public material the coordinator pins.
    ///
    /// # Errors
    ///
    /// Returns an error when the public file cannot be read.
    pub fn verification_material_digest(&self) -> Result<Sha256Digest> {
        Ok(match self {
            Self::Ed25519(key) => Sha256Digest::of_bytes(key.verifying_key().to_bytes()),
            Self::Openssh { trust_line, .. } => Sha256Digest::of_bytes(trust_line.as_bytes()),
            Self::Rsa { public_path, .. } => Sha256Digest::of_bytes(crate::read_regular_file(
                public_path,
                MAX_PUBLIC_MATERIAL_BYTES,
                "public material",
            )?),
        })
    }

    /// Describes the public half for operator inspection.
    #[must_use]
    pub fn public_summary(&self) -> String {
        match self {
            Self::Ed25519(key) => format!(
                "ed25519 {}",
                base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
            ),
            Self::Openssh { trust_line, .. } => format!("openssh {trust_line}"),
            Self::Rsa {
                public_path,
                certificate,
                ..
            } => format!(
                "rsa {} {}",
                if *certificate {
                    "certificate"
                } else {
                    "public-key"
                },
                public_path.display()
            ),
        }
    }
}

fn open_private_key_file(path: &Path, label: &str) -> Result<File> {
    let descriptor = openat(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {label} {}", path.display()))?;
    let file = File::from(descriptor);
    let metadata = file
        .metadata()
        .with_context(|| format!("inspecting {label} {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 {
        bail!("{label} {} is not a nonempty regular file", path.display());
    }
    if metadata.len() > MAX_PRIVATE_KEY_BYTES {
        bail!(
            "{label} {} exceeds the {MAX_PRIVATE_KEY_BYTES}-byte private-key limit",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        bail!(
            "{label} {} must not be group- or world-accessible (mode {mode:04o})",
            path.display()
        );
    }
    Ok(file)
}

fn validate_private_key_file(path: &Path, label: &str) -> Result<PathBuf> {
    let _file = open_private_key_file(path, label)?;
    Ok(path.to_path_buf())
}

fn read_private_key_text(path: &Path, label: &str) -> Result<Zeroizing<String>> {
    let file = open_private_key_file(path, label)?;
    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_PRIVATE_KEY_BYTES + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PRIVATE_KEY_BYTES {
        bail!(
            "{label} {} exceeds the {MAX_PRIVATE_KEY_BYTES}-byte private-key limit",
            path.display()
        );
    }
    let text = String::from_utf8(std::mem::take(&mut *raw)).map_err(|error| {
        // Ensure invalid UTF-8 bytes are still wiped before returning.
        let _ = Zeroizing::new(error.into_bytes());
        anyhow::anyhow!("{label} {} is not valid UTF-8", path.display())
    })?;
    Ok(Zeroizing::new(text))
}

/// Decodes the base64 body of a single PEM block with the given label.
///
/// Rejects files with multiple PEM blocks, PEM headers, or any non-whitespace
/// content outside the single `BEGIN`/`END` envelope.
fn read_pem_body(path: &Path, label: &str) -> Result<Zeroizing<Vec<u8>>> {
    let text = read_private_key_text(path, &format!("{label} PEM"))?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");

    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() < 3
        || lines.first() != Some(&begin.as_str())
        || lines.last() != Some(&end.as_str())
    {
        bail!(
            "{} must contain exactly one {label} PEM block with no surrounding text",
            path.display()
        );
    }
    let body_lines = &lines[1..lines.len() - 1];
    let mut body = Zeroizing::new(String::new());
    for line in body_lines {
        if line.starts_with("-----") || line.contains(':') || line.chars().any(char::is_whitespace)
        {
            bail!(
                "{} contains unexpected PEM markers or headers inside its {label} block",
                path.display()
            );
        }
        body.push_str(line);
    }
    if body.is_empty() {
        bail!("{} has an empty {label} PEM body", path.display());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .with_context(|| format!("decoding {label} PEM in {}", path.display()))?;
    Ok(Zeroizing::new(decoded))
}

/// Requires the configured trust line to carry exactly this key's public blob.
fn require_trust_line_match(key: &PrivateKey, trust_line: &str) -> Result<()> {
    let openssh = key
        .public_key()
        .to_openssh()
        .context("encoding OpenSSH public key")?;
    let blob = openssh
        .split_whitespace()
        .nth(1)
        .context("OpenSSH public key has no key material")?;
    let mut parts = trust_line.splitn(3, ':');
    let (alias, algorithm, material) = (parts.next(), parts.next(), parts.next());
    match (alias, algorithm, material) {
        (Some(alias), Some("Ed25519"), Some(material)) if !alias.is_empty() && material == blob => {
            Ok(())
        }
        _ => bail!("trust line does not name this OpenSSH key as <alias>:Ed25519:<blob>"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;

    use super::*;
    use ssh_key::private::{Ed25519Keypair, KeypairData};

    /// RFC 8410 PKCS#8 prefix for a 32-byte Ed25519 seed.
    const PKCS8_ED25519_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];

    /// Writes a PKCS#8 PEM for a fixed seed with private permissions and returns its path.
    pub(crate) fn write_ed25519_pem(dir: &Path, seed: [u8; 32]) -> PathBuf {
        let mut der = PKCS8_ED25519_PREFIX.to_vec();
        der.extend(seed);
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let path = dir.join(format!("ed25519-{}.pem", seed[0]));
        fs::write(
            &path,
            format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    /// Writes an OpenSSH private key for a fixed seed with private permissions
    /// and returns its path and blob.
    pub(crate) fn write_openssh_key(dir: &Path, seed: [u8; 32]) -> (PathBuf, String) {
        let keypair = Ed25519Keypair::from_seed(&seed);
        let key = PrivateKey::new(KeypairData::Ed25519(keypair), "test").unwrap();
        let path = dir.join(format!("openssh-{}", seed[0]));
        fs::write(
            &path,
            key.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let blob = key
            .public_key()
            .to_openssh()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_owned();
        (path, blob)
    }

    #[test]
    fn loads_a_pkcs8_ed25519_key() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [3_u8; 32];
        let path = write_ed25519_pem(dir.path(), seed);
        let expected = SigningKey::from_bytes(&seed);

        let loaded = LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem { private_key: path }).unwrap();
        assert_eq!(
            loaded.verification_material_digest().unwrap(),
            Sha256Digest::of_bytes(expected.verifying_key().to_bytes())
        );
        let LoadedKey::Ed25519(loaded) = loaded else {
            panic!("expected Ed25519 key");
        };
        assert_eq!(loaded.verifying_key(), expected.verifying_key());
    }

    #[test]
    fn openssh_keys_require_a_matching_trust_line() {
        let dir = tempfile::tempdir().unwrap();
        let (path, blob) = write_openssh_key(dir.path(), [5_u8; 32]);

        let matching = KeyMaterial::OpensshEd25519 {
            private_key: path.clone(),
            trust_line: format!("alias:Ed25519:{blob}"),
        };
        let loaded = LoadedKey::load(&matching).unwrap();
        assert_eq!(
            loaded.verification_material_digest().unwrap(),
            Sha256Digest::of_bytes(format!("alias:Ed25519:{blob}").as_bytes())
        );

        let mismatched = KeyMaterial::OpensshEd25519 {
            private_key: path,
            trust_line: "alias:Ed25519:AAAA".into(),
        };
        assert!(LoadedKey::load(&mismatched).is_err());
    }

    #[test]
    fn rejects_symlink_and_permissive_mode_private_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_ed25519_pem(dir.path(), [7_u8; 32]);

        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem { private_key: link }).is_err());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem {
                private_key: path.clone(),
            })
            .is_err()
        );

        let rsa_private = dir.path().join("rsa.pem");
        let rsa_pub = dir.path().join("rsa.pub.pem");
        fs::write(&rsa_private, b"private").unwrap();
        fs::write(&rsa_pub, b"public").unwrap();
        fs::set_permissions(&rsa_private, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            LoadedKey::load(&KeyMaterial::RsaPublicPem {
                private_key: rsa_private.clone(),
                public_key: rsa_pub.clone(),
            })
            .is_err()
        );
        fs::set_permissions(&rsa_private, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            LoadedKey::load(&KeyMaterial::RsaPublicPem {
                private_key: rsa_private,
                public_key: rsa_pub,
            })
            .is_ok()
        );
    }

    #[test]
    fn pem_parser_requires_a_strict_single_block() {
        let dir = tempfile::tempdir().unwrap();
        let valid_path = write_ed25519_pem(dir.path(), [9_u8; 32]);
        let valid = fs::read_to_string(&valid_path).unwrap();

        for (name, content) in [
            ("multi-block.pem", format!("{valid}{valid}")),
            ("leading-garbage.pem", format!("comment\n{valid}")),
            ("trailing-garbage.pem", format!("{valid}trailing\n")),
            (
                "empty-body.pem",
                "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n".to_owned(),
            ),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, content).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                read_pem_body(&path, "PRIVATE KEY").is_err(),
                "{name} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_oversized_non_utf8_and_corrupt_private_key_files() {
        let dir = tempfile::tempdir().unwrap();

        let empty = dir.path().join("empty.pem");
        fs::write(&empty, b"").unwrap();
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem { private_key: empty }).is_err());

        let oversized = dir.path().join("oversized.pem");
        let oversize_len = usize::try_from(MAX_PRIVATE_KEY_BYTES).unwrap() + 1;
        fs::write(&oversized, vec![b'A'; oversize_len]).unwrap();
        fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem {
                private_key: oversized
            })
            .is_err()
        );

        let non_utf8 = dir.path().join("binary.pem");
        fs::write(&non_utf8, [0xff, 0xfe, 0x00, 0x01]).unwrap();
        fs::set_permissions(&non_utf8, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem {
                private_key: non_utf8
            })
            .is_err()
        );

        let headered_pem = dir.path().join("headered.pem");
        fs::write(
            &headered_pem,
            "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        fs::set_permissions(&headered_pem, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem {
                private_key: headered_pem,
            })
            .is_err()
        );

        let corrupt_der = dir.path().join("corrupt.pem");
        let garbage = base64::engine::general_purpose::STANDARD.encode(b"not-valid-pkcs8-der");
        fs::write(
            &corrupt_der,
            format!("-----BEGIN PRIVATE KEY-----\n{garbage}\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        fs::set_permissions(&corrupt_der, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem {
                private_key: corrupt_der,
            })
            .is_err()
        );
    }

    #[test]
    fn openssh_trust_line_validation_and_public_summaries_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let (ssh_path, blob) = write_openssh_key(dir.path(), [11_u8; 32]);

        for bad_line in [
            format!(":Ed25519:{blob}"),
            format!("alias:RSA:{blob}"),
            format!("alias:ed25519:{blob}"),
            "alias-only".to_owned(),
        ] {
            assert!(
                LoadedKey::load(&KeyMaterial::OpensshEd25519 {
                    private_key: ssh_path.clone(),
                    trust_line: bad_line.clone(),
                })
                .is_err(),
                "malformed trust line {bad_line:?} must be rejected"
            );
        }

        let ed_path = write_ed25519_pem(dir.path(), [12_u8; 32]);
        let ed_loaded = LoadedKey::load(&KeyMaterial::Ed25519Pkcs8Pem {
            private_key: ed_path,
        })
        .unwrap();
        assert!(ed_loaded.public_summary().starts_with("ed25519 "));

        let ssh_loaded = LoadedKey::load(&KeyMaterial::OpensshEd25519 {
            private_key: ssh_path,
            trust_line: format!("release:Ed25519:{blob}"),
        })
        .unwrap();
        assert_eq!(
            ssh_loaded.public_summary(),
            format!("openssh release:Ed25519:{blob}")
        );

        let rsa_priv = dir.path().join("rsa-x509.key");
        let rsa_cert = dir.path().join("rsa-x509.crt");
        fs::write(&rsa_priv, b"dummy-rsa-key").unwrap();
        fs::write(&rsa_cert, b"dummy-x509-cert").unwrap();
        fs::set_permissions(&rsa_priv, fs::Permissions::from_mode(0o600)).unwrap();
        let x509_loaded = LoadedKey::load(&KeyMaterial::RsaX509 {
            private_key: rsa_priv,
            certificate: rsa_cert.clone(),
        })
        .unwrap();
        assert_eq!(
            x509_loaded.verification_material_digest().unwrap(),
            Sha256Digest::of_bytes(b"dummy-x509-cert")
        );
        assert!(x509_loaded.public_summary().starts_with("rsa certificate "));
    }
}
