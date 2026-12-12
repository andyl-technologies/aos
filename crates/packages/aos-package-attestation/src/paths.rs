//! Rooted-path, temporary-directory, and digest helpers for package attestation.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

pub(super) fn unique_temp_dir(prefix: &str) -> Result<PathBuf> {
    unique_dir_in(&std::env::temp_dir(), prefix)
}

pub(super) fn unique_dir_in(parent: &Path, prefix: &str) -> Result<PathBuf> {
    let dir = tempfile::Builder::new()
        .prefix(&format!("{prefix}-"))
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .with_context(|| format!("creating unique directory under {}", parent.display()))?;
    Ok(dir.keep())
}

pub(super) fn os_arg<T: AsRef<OsStr>>(value: T) -> OsString {
    value.as_ref().to_os_string()
}

pub(super) fn display_path(path: &Path) -> String {
    path.display().to_string()
}

pub(super) fn rooted_absolute_path(root: &Path, path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        bail!("path must be absolute: {}", path.display());
    }
    Ok(root.join(path.strip_prefix("/").unwrap_or(path)))
}

pub(super) fn canonical_digest(value: &str) -> String {
    let value = value.trim();
    let digest = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("sha256-"));
    if let Some(digest) = digest {
        let normalized = digest.to_ascii_lowercase();
        if aos_core::digest::is_lower_hex_len(&normalized, 64) {
            return format!("sha256:{normalized}");
        }
    }
    value.to_string()
}

pub(super) fn parse_sha256_hex(kind: &str, value: &str) -> Result<String> {
    let value = value.trim();
    let hex = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("sha256-"))
        .unwrap_or(value);
    let normalized = hex.to_ascii_lowercase();
    if aos_core::digest::is_lower_hex_len(&normalized, 64) {
        return Ok(normalized);
    }
    bail!("{kind} must be a 64-character SHA-256 hex digest");
}

pub(super) fn parse_prefixed_sha256_hex(kind: &str, value: &str) -> Result<String> {
    let value = value.trim();
    let Some(hex) = value.strip_prefix("sha256:") else {
        bail!("{kind} must start with sha256:");
    };
    let normalized = hex.to_ascii_lowercase();
    if aos_core::digest::is_lower_hex_len(&normalized, 64) {
        return Ok(normalized);
    }
    bail!("{kind} must be a 64-character SHA-256 hex digest");
}

pub(super) fn digest_for_word(word: &str) -> String {
    digest_hex(word.as_bytes())
}

pub(super) fn digest_hex(bytes: &[u8]) -> String {
    aos_core::digest::sha256_hex(bytes)
}
