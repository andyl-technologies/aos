//! Upstream cryptographic source signature verification for `aos maintain`.
//!
//! When a source slot declares an upstream [`SourceVerificationIntent`],
//! deterministic materialization fetches the declared signature (and optional
//! checksum manifest) through the planned HTTPS host allowlist and verifies it
//! fail-closed before recording [`SourceAssuranceOutcome::VerifiedAuthentic`].
//!
//! Supported formats:
//!
//! - **Detached OpenSSH SSHSIG** (`detached-sshsig`): verifies an armored
//!   `-----BEGIN SSH SIGNATURE-----` block over exact source bytes against
//!   pinned Ed25519 public keys and the required SSHSIG namespace.
//! - **Detached Ed25519** (`detached-ed25519`): verifies a raw 64-byte,
//!   base64-encoded, or hex-encoded Ed25519 signature over exact source bytes
//!   using strict RFC 8032 verification.
//! - **Detached OpenPGP** (`detached-openpgp`): handled in [`openpgp`],
//!   invoking `gpgv` inside an isolated `GNUPGHOME` with a pinned repository
//!   keyring file and requiring both exit status zero and a
//!   `[GNUPG:] VALIDSIG` status record.
//! - **Signed `SHA256SUMS` manifest** (`signed-sha256-sums`): verifies the
//!   manifest's detached signature (`sshsig`, `ed25519`, or `openpgp`), parses
//!   the manifest via [`checksums`], and matches the target artifact's SHA-256
//!   digest against the streamed source hash.

mod checksums;
mod openpgp;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_package_maintenance::inventory::ManifestSignatureFormat;
use aos_package_maintenance::plan::{SourceIntent, SourceVerificationIntent};
use aos_package_maintenance::run::SourceAssuranceOutcome;
use ed25519_dalek::{Signature, VerifyingKey};
use url::Url;

use self::checksums::verify_sha256sums_entry;
use self::openpgp::verify_detached_openpgp;
#[cfg(test)]
pub(super) use self::tests::sign_test_sshsig;

const MAX_SIGNATURE_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_DETACHED_PAYLOAD_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Verifies a downloaded source against its planned verification contract.
///
/// Returns [`SourceAssuranceOutcome::OriginIntegrity`] only when the source
/// declares no verification contract. When a contract is present, verification
/// is strictly fail-closed: any transport, parsing, keyring, or cryptographic
/// failure returns `Err` and never downgrades to `OriginIntegrity`.
///
/// # Errors
///
/// Returns an error when the signature or manifest cannot be fetched within
/// the redirect allowlist, the pinned key or keyring is invalid, `gpgv` is
/// unavailable for an OpenPGP spec, the checksum manifest does not match the
/// source digest, or signature verification fails.
pub(super) async fn verify_source(
    repo_root: &Path,
    intent: &SourceIntent,
    requested_url: &str,
    final_url: &str,
    source_sha256_hex: &str,
    payload_file: Option<&Path>,
) -> Result<SourceAssuranceOutcome> {
    let Some(verification) = &intent.verification else {
        return Ok(SourceAssuranceOutcome::OriginIntegrity);
    };

    match verification {
        SourceVerificationIntent::DetachedSshsig {
            signature_urls,
            namespace,
            trusted_keys,
        } => {
            let payload_path = payload_file.ok_or_else(|| {
                anyhow::anyhow!("detached SSHSIG verification requires downloaded source bytes")
            })?;
            let payload = read_bounded_payload(payload_path)?;
            let signature_bytes = fetch_bounded_bytes(
                signature_urls,
                &intent.allowed_redirect_hosts,
                MAX_SIGNATURE_BYTES,
                "detached SSHSIG signature",
            )
            .await?;
            verify_detached_sshsig(&payload, &signature_bytes, namespace, trusted_keys)?;
        }
        SourceVerificationIntent::DetachedEd25519 {
            signature_urls,
            trusted_keys,
        } => {
            let payload_path = payload_file.ok_or_else(|| {
                anyhow::anyhow!("detached Ed25519 verification requires downloaded source bytes")
            })?;
            let payload = read_bounded_payload(payload_path)?;
            let signature_bytes = fetch_bounded_bytes(
                signature_urls,
                &intent.allowed_redirect_hosts,
                MAX_SIGNATURE_BYTES,
                "detached Ed25519 signature",
            )
            .await?;
            verify_detached_ed25519(&payload, &signature_bytes, trusted_keys)?;
        }
        SourceVerificationIntent::DetachedOpenpgp {
            signature_urls,
            keyring_path,
        } => {
            let payload_path = payload_file.ok_or_else(|| {
                anyhow::anyhow!("detached OpenPGP verification requires downloaded source bytes")
            })?;
            let signature_bytes = fetch_bounded_bytes(
                signature_urls,
                &intent.allowed_redirect_hosts,
                MAX_SIGNATURE_BYTES,
                "detached OpenPGP signature",
            )
            .await?;
            verify_detached_openpgp(payload_path, &signature_bytes, repo_root, keyring_path)?;
        }
        SourceVerificationIntent::SignedSha256Sums {
            manifest_urls,
            signature_urls,
            signature_format,
            namespace,
            trusted_keys,
            keyring_path,
            artifact_name,
        } => {
            let manifest_bytes = fetch_bounded_bytes(
                manifest_urls,
                &intent.allowed_redirect_hosts,
                MAX_MANIFEST_BYTES,
                "SHA256SUMS manifest",
            )
            .await?;
            let signature_bytes = fetch_bounded_bytes(
                signature_urls,
                &intent.allowed_redirect_hosts,
                MAX_SIGNATURE_BYTES,
                "SHA256SUMS signature",
            )
            .await?;

            verify_manifest_signature(
                &manifest_bytes,
                &signature_bytes,
                *signature_format,
                namespace.as_deref(),
                trusted_keys,
                repo_root,
                keyring_path.as_deref(),
            )?;

            let target_name = match artifact_name.as_deref() {
                Some(explicit) => explicit.to_string(),
                None => url_filename(requested_url)
                    .or_else(|| url_filename(final_url))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "cannot infer artifact filename from source URLs for SHA256SUMS lookup"
                        )
                    })?,
            };
            verify_sha256sums_entry(&manifest_bytes, &target_name, source_sha256_hex)?;
        }
    }

    Ok(SourceAssuranceOutcome::VerifiedAuthentic)
}

/// Reports whether `verification` requires capturing downloaded source bytes on disk.
#[must_use]
pub(super) const fn requires_source_payload(
    verification: Option<&SourceVerificationIntent>,
) -> bool {
    matches!(
        verification,
        Some(
            SourceVerificationIntent::DetachedSshsig { .. }
                | SourceVerificationIntent::DetachedEd25519 { .. }
                | SourceVerificationIntent::DetachedOpenpgp { .. }
        )
    )
}

fn verify_manifest_signature(
    manifest_bytes: &[u8],
    signature_bytes: &[u8],
    format: ManifestSignatureFormat,
    namespace: Option<&str>,
    trusted_keys: &[String],
    repo_root: &Path,
    keyring_path: Option<&str>,
) -> Result<()> {
    match format {
        ManifestSignatureFormat::Sshsig => {
            let ns = namespace.ok_or_else(|| {
                anyhow::anyhow!("signed SHA256SUMS SSHSIG verification requires a namespace")
            })?;
            verify_detached_sshsig(manifest_bytes, signature_bytes, ns, trusted_keys)
        }
        ManifestSignatureFormat::Ed25519 => {
            verify_detached_ed25519(manifest_bytes, signature_bytes, trusted_keys)
        }
        ManifestSignatureFormat::Openpgp => {
            let keyring = keyring_path.ok_or_else(|| {
                anyhow::anyhow!("signed SHA256SUMS OpenPGP verification requires keyringPath")
            })?;
            let scratch = tempfile::tempdir()
                .context("creating temporary directory for OpenPGP manifest verification")?;
            let manifest_file = scratch.path().join("SHA256SUMS");
            fs::write(&manifest_file, manifest_bytes)
                .context("staging SHA256SUMS manifest for OpenPGP verification")?;
            verify_detached_openpgp(&manifest_file, signature_bytes, repo_root, keyring)
        }
    }
}

/// Verifies an OpenSSH SSHSIG signature over `payload` against any pinned key.
pub(super) fn verify_detached_sshsig(
    payload: &[u8],
    signature_bytes: &[u8],
    namespace: &str,
    trusted_keys: &[String],
) -> Result<()> {
    if trusted_keys.is_empty() {
        bail!("refusing SSHSIG verification with an empty trusted key set");
    }
    let signature_text = std::str::from_utf8(signature_bytes)
        .context("detached SSHSIG signature is not valid UTF-8")?;

    let mut parsed_keys = Vec::with_capacity(trusted_keys.len());
    for key in trusted_keys {
        let pinned = parse_pinned_ed25519_key(key)?;
        parsed_keys.push(aos_sshsig::TrustedEd25519Key::from_verifying_key(
            "upstream",
            &pinned.verifying_key,
        ));
    }

    aos_sshsig::verify_armored_namespace(signature_text, payload, &parsed_keys, namespace)
        .context(
            "detached SSHSIG signature failed verification against all pinned upstream keys",
        )?;
    Ok(())
}

/// Verifies a detached Ed25519 signature over `payload` against any pinned key.
pub(super) fn verify_detached_ed25519(
    payload: &[u8],
    signature_bytes: &[u8],
    trusted_keys: &[String],
) -> Result<()> {
    if trusted_keys.is_empty() {
        bail!("refusing Ed25519 verification with an empty trusted key set");
    }
    let signature = parse_ed25519_signature(signature_bytes)?;

    let mut parsed_keys = Vec::with_capacity(trusted_keys.len());
    for key in trusted_keys {
        parsed_keys.push(parse_pinned_ed25519_key(key)?);
    }

    for key in &parsed_keys {
        if aos_crypto::ed25519::verify_strict(&key.verifying_key, payload, &signature).is_ok() {
            return Ok(());
        }
    }

    bail!("detached Ed25519 signature failed verification against all pinned upstream keys");
}

struct PinnedEd25519Key {
    verifying_key: VerifyingKey,
}

fn parse_pinned_ed25519_key(raw: &str) -> Result<PinnedEd25519Key> {
    let trimmed = raw.trim();
    if trimmed.starts_with("ssh-ed25519 ") {
        let verifying_key = aos_crypto::ed25519::parse_verifying_key_openssh(trimmed)
            .context("parsing ssh-ed25519 public key")?;
        return Ok(PinnedEd25519Key { verifying_key });
    }

    if let Some(encoded) = trimmed.strip_prefix("ed25519:") {
        let encoded = encoded.trim();
        let verifying_key = if encoded.len() == 64 && encoded.bytes().all(|b| b.is_ascii_hexdigit())
        {
            aos_crypto::ed25519::parse_verifying_key_hex_ascii(encoded)
                .context("decoding hex ed25519 public key")?
        } else {
            aos_crypto::ed25519::parse_verifying_key_base64(encoded)
                .context("decoding base64 ed25519 public key")?
        };
        return Ok(PinnedEd25519Key { verifying_key });
    }

    bail!("unsupported trusted key format (expected `ssh-ed25519 <base64>` or `ed25519:<key>`)");
}

fn parse_ed25519_signature(bytes: &[u8]) -> Result<Signature> {
    if bytes.len() == 64 {
        return aos_crypto::ed25519::parse_signature_bytes(bytes)
            .context("invalid 64-byte Ed25519 signature");
    }

    let text = std::str::from_utf8(bytes)
        .context("detached Ed25519 signature is neither 64 raw bytes nor UTF-8 text")?
        .trim();
    if text.len() == 128 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        aos_crypto::ed25519::parse_signature_hex_ascii(text)
            .context("decoding hex detached Ed25519 signature")
    } else {
        aos_crypto::ed25519::parse_signature_base64(text)
            .context("decoding base64 detached Ed25519 signature")
    }
}

fn read_bounded_payload(path: &Path) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("opening staged source payload {}", path.display()))?;
    let limit = usize::try_from(MAX_DETACHED_PAYLOAD_MEMORY_BYTES).unwrap_or(usize::MAX);
    aos_fs::read_bounded(&mut file, limit).map_err(|error| match error {
        aos_fs::FsError::ExceedsLimit { .. } => anyhow::anyhow!(
            "source payload exceeds {} bytes in-memory signature verification limit",
            MAX_DETACHED_PAYLOAD_MEMORY_BYTES
        ),
        other => anyhow::Error::new(other)
            .context(format!("reading staged source payload {}", path.display())),
    })
}

fn url_filename(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let segment = parsed
        .path_segments()?
        .rfind(|segment| !segment.is_empty())?;
    Some(segment.to_string())
}

async fn fetch_bounded_bytes(
    urls: &[String],
    allowed_redirect_hosts: &[String],
    max_bytes: usize,
    label: &'static str,
) -> Result<Vec<u8>> {
    let mut last_error = None;
    for candidate in urls {
        match fetch_one_bounded(candidate, allowed_redirect_hosts, max_bytes, label).await {
            Ok(bytes) => return Ok(bytes),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("{label} has no usable URL")))
}

async fn fetch_one_bounded(
    url: &str,
    redirect_hosts: &[String],
    max_bytes: usize,
    label: &'static str,
) -> Result<Vec<u8>> {
    let parsed = Url::parse(url).with_context(|| format!("parsing {label} URL"))?;
    let client = crate::http::allowlisted_https_client(
        &parsed,
        redirect_hosts,
        Some(CONNECT_TIMEOUT),
        Some(REQUEST_TIMEOUT),
        label,
    )?;

    let response = client
        .get(parsed)
        .send()
        .await
        .with_context(|| format!("fetching {label}"))?
        .error_for_status()
        .with_context(|| format!("{label} HTTP request failed"))?;

    crate::http::read_bounded_body(response, max_bytes, label).await
}
