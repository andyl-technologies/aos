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
//! - **Detached OpenPGP** (`detached-openpgp`): invokes `gpgv` inside an
//!   isolated `GNUPGHOME` with a pinned repository keyring file and requires
//!   both exit status zero and a `[GNUPG:] VALIDSIG` status record.
//! - **Signed `SHA256SUMS` manifest** (`signed-sha256-sums`): verifies the
//!   manifest's detached signature (`sshsig`, `ed25519`, or `openpgp`), parses
//!   the manifest, and matches the target artifact's SHA-256 digest against
//!   the streamed source hash.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_package_maintenance::inventory::ManifestSignatureFormat;
use aos_package_maintenance::plan::{SourceIntent, SourceVerificationIntent};
use aos_package_maintenance::run::SourceAssuranceOutcome;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::StreamExt as _;
use url::Url;

use super::confinement::wait_with_timeout;
use super::materialize::resolve_executable;

const MAX_SIGNATURE_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_KEYRING_BYTES: usize = 2 * 1024 * 1024;
const MAX_DETACHED_PAYLOAD_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const GPGV_TIMEOUT_SECONDS: u64 = 30;
const USER_AGENT_VALUE: &str =
    "aos-maintain/0.1 (+https://github.com/andyl-technologies/aos/issues)";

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
        parsed_keys.push(parse_pinned_ed25519_key(key)?);
    }

    for key in &parsed_keys {
        let trust_line = format!("upstream:Ed25519:{}", key.ssh_blob_base64);
        if aos_registry_client::security::verify_payload_signature(
            payload,
            signature_text,
            &trust_line,
            namespace,
        )? {
            return Ok(());
        }
    }

    bail!("detached SSHSIG signature failed verification against all pinned upstream keys");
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
        if key.verifying_key.verify_strict(payload, &signature).is_ok() {
            return Ok(());
        }
    }

    bail!("detached Ed25519 signature failed verification against all pinned upstream keys");
}

/// Verifies a detached OpenPGP signature using isolated `gpgv`.
pub(super) fn verify_detached_openpgp(
    payload_path: &Path,
    signature_bytes: &[u8],
    repo_root: &Path,
    keyring_rel_path: &str,
) -> Result<()> {
    let keyring_file = resolve_pinned_keyring(repo_root, keyring_rel_path)?;
    let keyring_meta = fs::metadata(&keyring_file)
        .with_context(|| format!("inspecting OpenPGP keyring {}", keyring_file.display()))?;
    if !keyring_meta.is_file() || keyring_meta.len() > u64::try_from(MAX_KEYRING_BYTES)? {
        bail!(
            "pinned OpenPGP keyring {} is missing or oversized",
            keyring_file.display()
        );
    }
    let raw_keyring = fs::read(&keyring_file)
        .with_context(|| format!("reading OpenPGP keyring {}", keyring_file.display()))?;
    let binary_keyring = normalize_openpgp_keyring(&raw_keyring)?;

    let gpgv = resolve_executable("gpgv")
        .context("OpenPGP upstream signature verification requires `gpgv` in PATH (fail-closed)")?;

    let scratch = tempfile::tempdir().context("creating isolated gpgv workspace")?;
    fs::set_permissions(scratch.path(), fs::Permissions::from_mode(0o700))
        .context("restricting isolated gpgv workspace permissions")?;

    let keyring_dest = scratch.path().join("trustedkeys.gpg");
    let sig_dest = scratch.path().join("payload.sig");
    fs::write(&keyring_dest, &binary_keyring).context("writing isolated OpenPGP keyring")?;
    fs::write(&sig_dest, signature_bytes).context("staging detached OpenPGP signature")?;

    let mut command = Command::new(&gpgv);
    command
        .arg("--keyring")
        .arg(&keyring_dest)
        .arg("--status-fd")
        .arg("1")
        .arg("--")
        .arg(&sig_dest)
        .arg(payload_path)
        .env_clear()
        .env("GNUPGHOME", scratch.path())
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }

    let mut child = command.spawn().context("spawning gpgv")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("gpgv stdout unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("gpgv stderr unavailable"))?;
    let stdout_thread = std::thread::spawn(move || read_bounded_stream(stdout, 1024 * 1024));
    let stderr_thread = std::thread::spawn(move || read_bounded_stream(stderr, 1024 * 1024));

    let (status, timed_out) = wait_with_timeout(&mut child, GPGV_TIMEOUT_SECONDS)?;
    let stdout_bytes = stdout_thread
        .join()
        .map_err(|_| anyhow::anyhow!("gpgv stdout reader panicked"))??;
    let stderr_bytes = stderr_thread
        .join()
        .map_err(|_| anyhow::anyhow!("gpgv stderr reader panicked"))??;

    if timed_out {
        bail!("gpgv exceeded {GPGV_TIMEOUT_SECONDS}s verification timeout");
    }

    let status_text = String::from_utf8_lossy(&stdout_bytes);
    let has_valid_sig = status_text
        .lines()
        .any(|line| line.starts_with("[GNUPG:] VALIDSIG "));
    if !status.success() || !has_valid_sig {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        bail!(
            "detached OpenPGP signature verification failed (exit={:?}): {}",
            status.code(),
            stderr_text.trim()
        );
    }

    Ok(())
}

/// Parses a `SHA256SUMS` manifest and verifies `expected_sha256_hex` for `artifact_name`.
pub(super) fn verify_sha256sums_entry(
    manifest_bytes: &[u8],
    artifact_name: &str,
    expected_sha256_hex: &str,
) -> Result<()> {
    let entries = parse_sha256sums_manifest(manifest_bytes)?;
    let normalized_target = artifact_name.trim_start_matches("./");

    let recorded = entries
        .get(artifact_name)
        .or_else(|| entries.get(normalized_target))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "signed SHA256SUMS manifest does not contain an entry for {artifact_name:?}"
            )
        })?;

    if !recorded.eq_ignore_ascii_case(expected_sha256_hex) {
        bail!(
            "source SHA-256 mismatch against signed SHA256SUMS for {artifact_name:?}: manifest={recorded}, downloaded={expected_sha256_hex}"
        );
    }

    Ok(())
}

/// Parses GNU coreutils (`<hex>  <file>` / `<hex> *<file>`) and BSD
/// (`SHA256 (<file>) = <hex>`) checksum manifest lines.
///
/// Rejects conflicting duplicate digests for the same normalized filename.
pub(super) fn parse_sha256sums_manifest(manifest_bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let text =
        std::str::from_utf8(manifest_bytes).context("SHA256SUMS manifest is not valid UTF-8")?;
    let mut entries = BTreeMap::<String, String>::new();

    for (line_index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((digest, filename)) = parse_sha256sums_line(line) else {
            bail!(
                "unrecognized SHA256SUMS line {}: {:?}",
                line_index + 1,
                line
            );
        };
        let normalized_digest = digest.to_ascii_lowercase();
        let normalized_name = filename.trim_start_matches("./").to_string();
        if normalized_name.is_empty() {
            bail!("SHA256SUMS line {} has an empty filename", line_index + 1);
        }
        if let Some(previous) = entries.insert(normalized_name.clone(), normalized_digest.clone())
            && previous != normalized_digest
        {
            bail!("SHA256SUMS manifest lists conflicting digests for {normalized_name:?}");
        }
    }

    if entries.is_empty() {
        bail!("SHA256SUMS manifest contains no checksum entries");
    }

    Ok(entries)
}

fn parse_sha256sums_line(line: &str) -> Option<(&str, &str)> {
    // BSD style: `SHA256 (filename) = <64-hex>`
    if let Some(rest) = line.strip_prefix("SHA256 (")
        && let Some((name, digest)) = rest.split_once(") = ")
        && is_hex_sha256(digest.trim())
    {
        return Some((digest.trim(), name));
    }

    // GNU coreutils style: `<64-hex>  <filename>`, `<64-hex> *<filename>`, or `<64-hex> <filename>`
    let (candidate_digest, rest) = line.split_once(char::is_whitespace)?;
    if !is_hex_sha256(candidate_digest) {
        return None;
    }
    let remainder = rest.trim_start();
    let filename = remainder.strip_prefix('*').unwrap_or(remainder).trim();
    if filename.is_empty() {
        return None;
    }
    Some((candidate_digest, filename))
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// Pinned Ed25519 key & signature parsing
// ---------------------------------------------------------------------------

struct PinnedEd25519Key {
    verifying_key: VerifyingKey,
    ssh_blob_base64: String,
}

fn parse_pinned_ed25519_key(raw: &str) -> Result<PinnedEd25519Key> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("ssh-ed25519 ") {
        let blob_b64 = rest
            .split_whitespace()
            .next()
            .filter(|part| !part.is_empty())
            .ok_or_else(|| anyhow::anyhow!("malformed ssh-ed25519 public key"))?;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(blob_b64)
            .context("decoding base64 ssh-ed25519 public key blob")?;
        let key_bytes = decode_ssh_ed25519_blob(&blob)?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).context("parsing Ed25519 public key point")?;
        return Ok(PinnedEd25519Key {
            verifying_key,
            ssh_blob_base64: blob_b64.to_string(),
        });
    }

    if let Some(encoded) = trimmed.strip_prefix("ed25519:") {
        let encoded = encoded.trim();
        let bytes = if encoded.len() == 64 && encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(encoded).context("decoding hex ed25519 public key")?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .context("decoding base64 ed25519 public key")?
        };
        let key_bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("ed25519 public key must decode to exactly 32 bytes"))?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).context("parsing Ed25519 public key point")?;
        let ssh_blob = encode_ssh_ed25519_blob(&key_bytes);
        let ssh_blob_base64 = base64::engine::general_purpose::STANDARD.encode(ssh_blob);
        return Ok(PinnedEd25519Key {
            verifying_key,
            ssh_blob_base64,
        });
    }

    bail!("unsupported trusted key format (expected `ssh-ed25519 <base64>` or `ed25519:<key>`)");
}

fn decode_ssh_ed25519_blob(blob: &[u8]) -> Result<[u8; 32]> {
    let (key_type, rest) = read_ssh_string(blob)?;
    if key_type != b"ssh-ed25519" {
        bail!("SSH public key blob is not ssh-ed25519");
    }
    let (key_material, trailing) = read_ssh_string(rest)?;
    if !trailing.is_empty() {
        bail!("SSH public key blob has unexpected trailing bytes");
    }
    key_material
        .try_into()
        .map_err(|_| anyhow::anyhow!("ssh-ed25519 key material must be exactly 32 bytes"))
}

fn encode_ssh_ed25519_blob(key_bytes: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
    push_ssh_string(&mut blob, b"ssh-ed25519");
    push_ssh_string(&mut blob, key_bytes);
    blob
}

fn read_ssh_string(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.len() < 4 {
        bail!("truncated SSH wire string length");
    }
    let len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if rest.len() < len {
        bail!("truncated SSH wire string payload");
    }
    Ok((&rest[..len], &rest[len..]))
}

fn push_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn parse_ed25519_signature(bytes: &[u8]) -> Result<Signature> {
    if bytes.len() == 64 {
        let raw: [u8; 64] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid 64-byte Ed25519 signature"))?;
        return Ok(Signature::from_bytes(&raw));
    }

    let text = std::str::from_utf8(bytes)
        .context("detached Ed25519 signature is neither 64 raw bytes nor UTF-8 text")?
        .trim();
    let decoded = if text.len() == 128 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex::decode(text).context("decoding hex detached Ed25519 signature")?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .context("decoding base64 detached Ed25519 signature")?
    };
    let raw: [u8; 64] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("detached Ed25519 signature must decode to 64 bytes"))?;
    Ok(Signature::from_bytes(&raw))
}

// ---------------------------------------------------------------------------
// OpenPGP ASCII-armor dearmoring (RFC 4880 Section 6) & keyring resolution
// ---------------------------------------------------------------------------

fn resolve_pinned_keyring(repo_root: &Path, relative: &str) -> Result<PathBuf> {
    if relative.trim().is_empty() {
        bail!("OpenPGP keyringPath must be non-empty");
    }
    let candidate = Path::new(relative);
    if candidate.is_absolute()
        || candidate.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::RootDir | Component::CurDir
            )
        })
    {
        bail!("OpenPGP keyringPath must be a normalized repository-relative path: {relative:?}");
    }
    if !relative.starts_with("pkgs/") && !relative.starts_with("security/") {
        bail!("OpenPGP keyringPath must reside under pkgs/ or security/: {relative:?}");
    }
    let canonical_root = repo_root
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo_root.display()))?;
    let joined = canonical_root.join(candidate);
    let resolved = joined
        .canonicalize()
        .with_context(|| format!("resolving pinned OpenPGP keyring {relative:?}"))?;
    if !resolved.starts_with(&canonical_root) {
        bail!("OpenPGP keyringPath escapes repository root: {relative:?}");
    }
    Ok(resolved)
}

fn normalize_openpgp_keyring(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.is_empty() {
        bail!("pinned OpenPGP keyring is empty");
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return Ok(raw.to_vec());
    };
    if !text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Ok(raw.to_vec());
    }
    dearmor_pgp_public_keys(text)
}

/// Dearmors one or more RFC 4880 ASCII-armored PGP public key blocks into
/// concatenated binary OpenPGP packets, verifying the optional CRC-24 footer.
pub(super) fn dearmor_pgp_public_keys(text: &str) -> Result<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

    let mut combined = Vec::new();
    let mut lines = text.lines();
    let mut blocks = 0usize;

    while let Some(line) = lines.next() {
        if line.trim() != BEGIN {
            continue;
        }
        blocks += 1;
        // Skip armor headers until the blank separator line.
        let mut saw_blank = false;
        for header_line in lines.by_ref() {
            if header_line.trim().is_empty() {
                saw_blank = true;
                break;
            }
        }
        if !saw_blank {
            bail!("malformed ASCII-armored PGP key block: missing header separator");
        }

        let mut b64_body = String::new();
        let mut crc_b64: Option<String> = None;
        let mut saw_end = false;
        for body_line in lines.by_ref() {
            let trimmed = body_line.trim();
            if trimmed == END {
                saw_end = true;
                break;
            }
            if let Some(crc) = trimmed.strip_prefix('=') {
                crc_b64 = Some(crc.to_string());
                continue;
            }
            if !trimmed.is_empty() {
                b64_body.push_str(trimmed);
            }
        }
        if !saw_end {
            bail!("malformed ASCII-armored PGP key block: missing END footer");
        }

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&b64_body)
            .context("decoding ASCII-armored PGP key block")?;
        if let Some(crc) = crc_b64 {
            let expected = base64::engine::general_purpose::STANDARD
                .decode(crc)
                .context("decoding PGP armor CRC-24")?;
            if expected.len() != 3 {
                bail!("malformed PGP armor CRC-24 length");
            }
            let expected_u32 = (u32::from(expected[0]) << 16)
                | (u32::from(expected[1]) << 8)
                | u32::from(expected[2]);
            let computed = pgp_crc24(&decoded);
            if computed != expected_u32 {
                bail!("PGP armor CRC-24 mismatch");
            }
        }
        combined.extend_from_slice(&decoded);
    }

    if blocks == 0 || combined.is_empty() {
        bail!("no valid ASCII-armored PGP public key blocks found");
    }
    Ok(combined)
}

fn pgp_crc24(data: &[u8]) -> u32 {
    const INIT: u32 = 0x00B7_04CE;
    const POLY: u32 = 0x0186_4CFB;

    let mut crc = INIT;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

// ---------------------------------------------------------------------------
// Bounded HTTP fetching & helpers
// ---------------------------------------------------------------------------

fn read_bounded_payload(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(path)
        .with_context(|| format!("inspecting staged source payload {}", path.display()))?;
    if meta.len() > MAX_DETACHED_PAYLOAD_MEMORY_BYTES {
        bail!(
            "source payload exceeds {} bytes in-memory signature verification limit",
            MAX_DETACHED_PAYLOAD_MEMORY_BYTES
        );
    }
    fs::read(path).with_context(|| format!("reading staged source payload {}", path.display()))
}

fn read_bounded_stream(mut reader: impl std::io::Read, max_bytes: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let count = reader.read(&mut buf)?;
        if count == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(output.len());
        let accepted = remaining.min(count);
        output.extend_from_slice(&buf[..accepted]);
        if accepted < count {
            break;
        }
    }
    Ok(output)
}

fn url_filename(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let segment = parsed
        .path_segments()?
        .rfind(|segment| !segment.is_empty())?;
    Some(segment.to_string())
}

fn is_allowed_transport(url: &Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    #[cfg(test)]
    if url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
    {
        return true;
    }
    false
}

async fn fetch_bounded_bytes(
    urls: &[String],
    allowed_redirect_hosts: &[String],
    max_bytes: usize,
    label: &str,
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
    label: &str,
) -> Result<Vec<u8>> {
    let parsed = Url::parse(url).with_context(|| format!("parsing {label} URL"))?;
    if !is_allowed_transport(&parsed)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        bail!("{label} URL violates HTTPS-only uncredentialed transport policy");
    }
    let initial_host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("{label} URL has no host"))?
        .to_ascii_lowercase();
    let mut hosts = redirect_hosts
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    hosts.insert(initial_host);
    let policy_hosts = Arc::new(hosts);

    let builder = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            let target = attempt.url();
            if attempt.previous().len() >= 10 {
                return attempt.error("signature redirect limit exceeded");
            }
            let safe = is_allowed_transport(target)
                && target.username().is_empty()
                && target.password().is_none()
                && target
                    .host_str()
                    .is_some_and(|host| policy_hosts.contains(&host.to_ascii_lowercase()));
            if safe {
                attempt.follow()
            } else {
                attempt.error("signature redirect escaped planned HTTPS host allowlist")
            }
        }))
        .user_agent(USER_AGENT_VALUE);
    #[cfg(test)]
    let builder = if matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) {
        builder.no_proxy()
    } else {
        builder
    };
    let client = builder
        .build()
        .context("building upstream signature HTTP client")?;

    let response = client
        .get(parsed)
        .send()
        .await
        .with_context(|| format!("fetching {label}"))?
        .error_for_status()
        .with_context(|| format!("{label} HTTP request failed"))?;

    if response
        .content_length()
        .is_some_and(|size| size > u64::try_from(max_bytes).unwrap_or(u64::MAX))
    {
        bail!("{label} exceeds maximum allowed size of {max_bytes} bytes");
    }

    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("reading {label} body"))?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            bail!("{label} exceeds maximum allowed size of {max_bytes} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Test helper constructing an OpenSSH SSHSIG PEM block using pure Rust
/// (`ed25519-dalek` + `sha2::Sha512`) so unit tests exercise real
/// `ssh-key::SshSig` verification without external processes.
#[cfg(test)]
pub(super) fn sign_test_sshsig(
    signing_key: &ed25519_dalek::SigningKey,
    namespace: &str,
    payload: &[u8],
) -> (String, String) {
    use ed25519_dalek::Signer as _;
    use sha2::{Digest as _, Sha512};

    let public_bytes = signing_key.verifying_key().to_bytes();
    let pubkey_blob = encode_ssh_ed25519_blob(&public_bytes);
    let pubkey_line = format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(&pubkey_blob)
    );

    // OpenSSH PROTOCOL.sshsig signed data format:
    // byte[6]  "SSHSIG"
    // string   namespace
    // string   reserved (empty)
    // string   hash_algorithm ("sha512")
    // string   H(message)
    let digest = Sha512::digest(payload);
    let mut to_sign = Vec::new();
    to_sign.extend_from_slice(b"SSHSIG");
    push_ssh_string(&mut to_sign, namespace.as_bytes());
    push_ssh_string(&mut to_sign, b"");
    push_ssh_string(&mut to_sign, b"sha512");
    push_ssh_string(&mut to_sign, &digest);

    let sig = signing_key.sign(&to_sign);
    let mut inner_sig = Vec::new();
    push_ssh_string(&mut inner_sig, b"ssh-ed25519");
    push_ssh_string(&mut inner_sig, &sig.to_bytes());

    // Outer SSHSIG blob:
    // byte[6]  "SSHSIG"
    // uint32   SIG_VERSION (1)
    // string   publickey
    // string   namespace
    // string   reserved (empty)
    // string   hash_algorithm ("sha512")
    // string   signature
    let mut outer = Vec::new();
    outer.extend_from_slice(b"SSHSIG");
    outer.extend_from_slice(&1_u32.to_be_bytes());
    push_ssh_string(&mut outer, &pubkey_blob);
    push_ssh_string(&mut outer, namespace.as_bytes());
    push_ssh_string(&mut outer, b"");
    push_ssh_string(&mut outer, b"sha512");
    push_ssh_string(&mut outer, &inner_sig);

    let encoded = base64::engine::general_purpose::STANDARD.encode(&outer);
    let mut pem = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for chunk in encoded.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END SSH SIGNATURE-----\n");

    (pubkey_line, pem)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use sha2::{Digest as _, Sha256};

    use super::*;

    #[test]
    fn verifies_detached_sshsig_and_rejects_tampering_or_wrong_key() -> Result<()> {
        let key = SigningKey::from_bytes(&[11_u8; 32]);
        let wrong_key = SigningKey::from_bytes(&[22_u8; 32]);
        let payload = b"authentic upstream tarball bytes\n";

        let (pubkey_line, sig_pem) = sign_test_sshsig(&key, "file", payload);
        let (wrong_pubkey_line, _) = sign_test_sshsig(&wrong_key, "file", payload);

        // Valid signature passes with OpenSSH key format.
        verify_detached_sshsig(
            payload,
            sig_pem.as_bytes(),
            "file",
            std::slice::from_ref(&pubkey_line),
        )?;

        // Valid signature also passes when pinned as `ed25519:<hex>`.
        let hex_key = format!("ed25519:{}", hex::encode(key.verifying_key().to_bytes()));
        verify_detached_sshsig(payload, sig_pem.as_bytes(), "file", &[hex_key])?;

        // Tampered payload fails closed.
        assert!(
            verify_detached_sshsig(
                b"tampered tarball bytes\n",
                sig_pem.as_bytes(),
                "file",
                std::slice::from_ref(&pubkey_line),
            )
            .is_err()
        );

        // Wrong namespace fails closed.
        assert!(
            verify_detached_sshsig(
                payload,
                sig_pem.as_bytes(),
                "release",
                std::slice::from_ref(&pubkey_line),
            )
            .is_err()
        );

        // Wrong key fails closed.
        assert!(
            verify_detached_sshsig(payload, sig_pem.as_bytes(), "file", &[wrong_pubkey_line])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn verifies_detached_ed25519_in_raw_base64_and_hex_forms() -> Result<()> {
        let key = SigningKey::from_bytes(&[33_u8; 32]);
        let payload = b"ed25519 signed payload";
        let sig = key.sign(payload);
        let pub_b64 = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
        );

        // Raw 64 bytes.
        verify_detached_ed25519(payload, &sig.to_bytes(), std::slice::from_ref(&pub_b64))?;

        // Base64 text.
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        verify_detached_ed25519(payload, sig_b64.as_bytes(), std::slice::from_ref(&pub_b64))?;

        // Hex text.
        let sig_hex = hex::encode(sig.to_bytes());
        verify_detached_ed25519(payload, sig_hex.as_bytes(), std::slice::from_ref(&pub_b64))?;

        // Tampered payload fails closed.
        assert!(verify_detached_ed25519(b"tampered", &sig.to_bytes(), &[pub_b64]).is_err());
        Ok(())
    }

    #[test]
    fn parses_gnu_and_bsd_sha256sums_and_rejects_conflicts() -> Result<()> {
        let payload = b"tarball-content-v1";
        let digest = hex::encode(Sha256::digest(payload));
        let other = "0".repeat(64);
        let manifest = format!(
            "# release checksums\n\
             {digest}  ./demo-1.0.0.tar.xz\n\
             {other} *other-1.0.0.tar.gz\n\
             SHA256 (bsd-1.0.0.tar.zst) = {digest}\n"
        );

        verify_sha256sums_entry(manifest.as_bytes(), "demo-1.0.0.tar.xz", &digest)?;
        verify_sha256sums_entry(manifest.as_bytes(), "bsd-1.0.0.tar.zst", &digest)?;
        assert!(verify_sha256sums_entry(manifest.as_bytes(), "demo-1.0.0.tar.xz", &other).is_err());
        assert!(verify_sha256sums_entry(manifest.as_bytes(), "missing.tar.xz", &digest).is_err());

        // Conflicting duplicate entry fails closed.
        let conflict = format!("{digest}  demo-1.0.0.tar.xz\n{other}  demo-1.0.0.tar.xz\n");
        assert!(parse_sha256sums_manifest(conflict.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn dearmors_pgp_block_and_verifies_crc24() -> Result<()> {
        let payload = b"synthetic-pgp-packet-bytes";
        let crc = pgp_crc24(payload);
        let crc_bytes = [(crc >> 16) as u8, (crc >> 8) as u8, crc as u8];
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(payload);
        let crc_b64 = base64::engine::general_purpose::STANDARD.encode(crc_bytes);
        let armored = format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\
             Comment: test key\n\
             \n\
             {body_b64}\n\
             ={crc_b64}\n\
             -----END PGP PUBLIC KEY BLOCK-----\n"
        );

        assert_eq!(dearmor_pgp_public_keys(&armored)?, payload);

        // Corrupted CRC-24 must fail closed.
        let bad_crc = armored.replace(&format!("={crc_b64}"), "=AAAA");
        assert!(dearmor_pgp_public_keys(&bad_crc).is_err());
        Ok(())
    }
}
