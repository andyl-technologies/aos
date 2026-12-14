//! Isolated `gpgv` detached OpenPGP verification and RFC 4880 ASCII-armor dearmoring.

use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, bail};
use aos_fs::{AtomicWriteOptions, CustodyPolicy, RegularReadOptions};
use base64::Engine as _;

use crate::confinement::wait_with_timeout;
use crate::materialize::resolve_executable;

const MAX_KEYRING_BYTES: usize = 2 * 1024 * 1024;
const GPGV_TIMEOUT_SECONDS: u64 = 30;

/// Verifies a detached OpenPGP signature using isolated `gpgv`.
pub(super) fn verify_detached_openpgp(
    payload_path: &Path,
    signature_bytes: &[u8],
    repo_root: &Path,
    keyring_rel_path: &str,
) -> Result<()> {
    let keyring_file = resolve_pinned_keyring(repo_root, keyring_rel_path)?;
    let raw_keyring = aos_fs::read_regular(
        &keyring_file,
        RegularReadOptions::nofollow(MAX_KEYRING_BYTES),
    )
    .map_err(|error| match error {
        aos_fs::FsError::NotRegularFile | aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!(
                "pinned OpenPGP keyring {} is missing or oversized",
                keyring_file.display()
            )
        }
        other => anyhow::Error::new(other).context(format!(
            "reading OpenPGP keyring {}",
            keyring_file.display()
        )),
    })?;
    let binary_keyring = normalize_openpgp_keyring(&raw_keyring)?;

    let gpgv = resolve_executable("gpgv")
        .context("OpenPGP upstream signature verification requires `gpgv` in PATH (fail-closed)")?;

    let scratch = tempfile::tempdir().context("creating isolated gpgv workspace")?;
    aos_fs::open_private_dir(
        scratch.path(),
        CustodyPolicy::system_or_user_private().enforce_leaf_mode(true),
    )
    .context("restricting isolated gpgv workspace permissions")?;

    let keyring_dest = scratch.path().join("trustedkeys.gpg");
    let sig_dest = scratch.path().join("payload.sig");
    aos_fs::write_atomic(
        &keyring_dest,
        &binary_keyring,
        AtomicWriteOptions::new().mode(0o600),
    )
    .context("writing isolated OpenPGP keyring")?;
    aos_fs::write_atomic(
        &sig_dest,
        signature_bytes,
        AtomicWriteOptions::new().mode(0o600),
    )
    .context("staging detached OpenPGP signature")?;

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

    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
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

pub(super) fn pgp_crc24(data: &[u8]) -> u32 {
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
