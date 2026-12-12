//! SSHSIG verification for commits, tags, and arbitrary payloads, plus git
//! downgrade detection.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_sshsig::TrustedEd25519Key;
#[cfg(test)]
use ssh_key::{HashAlg, LineEnding, PrivateKey};

use crate::registry::repo;

use super::parse_signing_key;

/// Maximum size accepted when reading a test signing key file.
#[cfg(test)]
const MAX_SIGNING_KEY_BYTES: usize = 64 * 1024;

/// Parse a `registry:Ed25519:<base64>` trust line into a validated
/// [`TrustedEd25519Key`].
///
/// # Errors
///
/// Returns an error when the trust line is malformed or the key blob is not a
/// valid OpenSSH ed25519 public key.
fn trusted_ssh_public_key(trusted_key: &str) -> Result<TrustedEd25519Key> {
    let _ = parse_signing_key(trusted_key)?;
    TrustedEd25519Key::parse(trusted_key).context("parsing trusted ssh-ed25519 public key")
}

/// Verify an armored SSHSIG over `message` in `namespace` against any key in
/// `trusted_keys`.
///
/// An empty key set is a hard error: verification against nothing must never
/// pass. A malformed or non-matching signature returns `Ok(false)`.
fn verify_sshsig_any(
    signature_pem: &[u8],
    message: &[u8],
    namespace: &str,
    trusted_keys: &[String],
) -> Result<bool> {
    if trusted_keys.is_empty() {
        bail!("empty trusted key set; refusing to verify signatures against no keys");
    }
    let parsed_keys: Vec<TrustedEd25519Key> = trusted_keys
        .iter()
        .map(|key| trusted_ssh_public_key(key))
        .collect::<Result<_>>()?;
    let Ok(armored) = std::str::from_utf8(signature_pem) else {
        return Ok(false);
    };
    Ok(aos_sshsig::verify_armored_namespace(armored, message, &parsed_keys, namespace).is_ok())
}

/// Verify a git commit's SSH signature against a set of trusted Ed25519
/// keys.
///
/// Extracts the commit's `gpgsig` SSH signature and the exact signed payload
/// (the commit object with the signature header removed) via libgit2, then
/// checks it in the `git` SSHSIG namespace against each key (in
/// `registry:Ed25519:<base64>` form). Returns `Ok(true)` when the signature
/// matches *any* trusted key, `Ok(false)` when it is invalid or missing.
///
/// # Errors
///
/// Returns an error when `trusted_keys` is empty, a key fails to parse, or the
/// commit cannot be read.
pub fn verify_commit_signature(
    repo_path: &Path,
    commit: &str,
    trusted_keys: &[String],
) -> Result<bool> {
    let Some((signature, signed)) = repo::commit_signature(repo_path, commit)? else {
        return Ok(false);
    };
    verify_sshsig_any(&signature, &signed, "git", trusted_keys)
}

/// Verify a git tag object's SSH signature against a set of trusted Ed25519
/// keys.
///
/// Mirrors [`verify_commit_signature`] for annotated tags: the signed payload
/// is the tag object up to its appended SSH signature block.
///
/// # Errors
///
/// Returns an error when `trusted_keys` is empty, a key fails to parse, or the
/// tag cannot be read.
pub fn verify_tag_signature(repo_path: &Path, tag: &str, trusted_keys: &[String]) -> Result<bool> {
    let Some((signature, signed)) = repo::tag_signature(repo_path, tag)? else {
        return Ok(false);
    };
    verify_sshsig_any(&signature, &signed, "git", trusted_keys)
}

/// Read an unencrypted OpenSSH private key, tolerating surrounding whitespace
/// the way `ssh-keygen` does.
///
/// # Errors
///
/// Returns an error when the file cannot be read or does not contain an
/// unencrypted OpenSSH private key.
#[cfg(test)]
pub(crate) fn sign_payload_signature(
    key_path: &Path,
    namespace: &str,
    payload: &[u8],
) -> Result<String> {
    let contents = aos_fs::read_regular_to_string(
        key_path,
        aos_fs::RegularReadOptions::nofollow(MAX_SIGNING_KEY_BYTES),
    )
    .with_context(|| format!("reading signing key {}", key_path.display()))?;
    let key = PrivateKey::from_openssh(contents.trim())
        .with_context(|| format!("reading signing key {}", key_path.display()))?;
    let signature = key
        .sign(namespace, HashAlg::Sha512, payload)
        .context("creating SSH signature")?;
    signature
        .to_pem(LineEnding::LF)
        .context("encoding SSH signature")
}

/// Verify an OpenSSH detached signature over an arbitrary payload.
///
/// `trusted_key` uses the `registry:Ed25519:<base64>` trust-line format.
/// Verification succeeds only when `signature` validates over `payload` in
/// `namespace` for that exact key.
///
/// # Errors
///
/// Returns an error when the trusted key is malformed.
pub fn verify_payload_signature(
    payload: &[u8],
    signature: &str,
    trusted_key: &str,
    namespace: &str,
) -> Result<bool> {
    let parsed_key = trusted_ssh_public_key(trusted_key)?;
    Ok(aos_sshsig::verify_armored_namespace(
        signature,
        payload,
        std::slice::from_ref(&parsed_key),
        namespace,
    )
    .is_ok())
}

/// Relationship between two git commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DowngradeStatus {
    /// `new` is a descendant of `current` — safe to advance.
    FastForward,
    /// Both SHAs are identical — nothing changed.
    SameCommit,
    /// `new` is an ancestor of `current` — a downgrade, reject.
    Downgrade,
    /// Neither commit is an ancestor of the other (force-push or branch switch).
    Diverged,
}

/// Check the relationship between `current_commit` and `new_commit`.
///
/// Uses `git merge-base --is-ancestor` to determine whether the
/// transition is a fast-forward, downgrade, divergence, or no-op.
///
/// # Errors
///
/// Returns an error only when git itself cannot be executed; ancestry
/// outcomes (including divergence) are encoded in [`DowngradeStatus`].
pub fn check_downgrade(
    current_commit: &str,
    new_commit: &str,
    repo_path: &Path,
) -> Result<DowngradeStatus> {
    if current_commit == new_commit {
        return Ok(DowngradeStatus::SameCommit);
    }

    // Is current an ancestor of new? (fast-forward)
    if repo::is_ancestor_blocking(repo_path, current_commit, new_commit)
        .with_context(|| format!("checking ancestry of {current_commit}..{new_commit}"))?
    {
        return Ok(DowngradeStatus::FastForward);
    }

    // Is new an ancestor of current? (downgrade)
    if repo::is_ancestor_blocking(repo_path, new_commit, current_commit)
        .with_context(|| format!("checking ancestry of {new_commit}..{current_commit}"))?
    {
        return Ok(DowngradeStatus::Downgrade);
    }

    Ok(DowngradeStatus::Diverged)
}
