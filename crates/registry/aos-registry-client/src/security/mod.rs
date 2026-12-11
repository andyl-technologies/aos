//! Security primitives: TOFU key management, commit signature verification,
//! and downgrade checking.
//!
//! This module provides reusable building blocks consumed by registry sync
//! (Phase 2) and the registry add command (Phase 6D).  It does not wire
//! any CLI commands itself.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_sshsig::TrustedEd25519Key;
use base64::Engine;
use sha2::{Digest, Sha256};
#[cfg(test)]
use ssh_key::{HashAlg, LineEnding, PrivateKey};

use crate::registry::repo;

// Key types

/// Where a trusted key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// Shipped in `/etc/apm/trusted-keys.d/` or pre-provisioned by an admin.
    PreInstalled,
    /// Accepted on first use from a registry trust prompt.
    Tofu,
}

/// A trusted signing key for a registry.
#[derive(Debug, Clone)]
pub struct TrustedKey {
    /// Registry name this key belongs to (e.g. `"aos-core"`).
    pub registry: String,
    /// Algorithm identifier — currently only `"Ed25519"`.
    pub algorithm: String,
    /// Base64-encoded public key bytes.
    pub public_key: String,
    /// Short display fingerprint (first 8 hex chars of SHA-256 of key bytes).
    pub fingerprint: String,
    /// How this key was obtained.
    pub source: KeySource,
}

impl TrustedKey {
    /// Render the key in its canonical `registry:algorithm:base64key` line
    /// form, as stored in `trusted-keys.d` files and accepted by
    /// [`parse_signing_key`].
    pub fn key_line(&self) -> String {
        format!("{}:{}:{}", self.registry, self.algorithm, self.public_key)
    }
}

/// Prefix marking a revoked-key exclusion line in a `trusted-keys.d` file.
///
/// A writable trusted-keys file may contain comment lines of the form
/// `# revoked: registry:Ed25519:<base64>`. Keys listed this way are
/// filtered out of [`KeyStore::lookup_all`] results even when the same key
/// is still present in a read-only anchor directory (e.g. baked into the
/// image under `/etc/apm/trusted-keys.d`).
const REVOKED_LINE_PREFIX: &str = "# revoked:";

/// Marks a registry whose trust was explicitly emptied by an operator.
///
/// The marker distinguishes removal from a registry that has never consumed a
/// configured bootstrap key. It lives in the writable trust file so read-only
/// image anchors and configuration cannot silently restore removed trust.
const BOOTSTRAP_DISABLED_LINE: &str = "# bootstrap disabled";

// Key store

/// Manages trusted signing keys stored on disk.
///
/// Keys are looked up from multiple directories in order.  The first
/// directory is considered writable (for TOFU persistence); the rest are
/// read-only (pre-installed keys).
pub struct KeyStore {
    trusted_dirs: Vec<PathBuf>,
}

impl KeyStore {
    /// Create a key store backed by the given directories.
    ///
    /// The first entry in `trusted_dirs` is the writable store where
    /// TOFU-accepted keys are persisted.  Subsequent entries are searched
    /// in order for pre-installed keys.
    pub fn new(trusted_dirs: Vec<PathBuf>) -> Self {
        Self { trusted_dirs }
    }

    /// Look up a trusted key for `registry`.
    ///
    /// Searches all `trusted_dirs` for a file named `{registry}.pub`.
    /// Returns `None` if no key file is found.
    pub fn lookup(&self, registry: &str) -> Option<TrustedKey> {
        self.lookup_all(registry).into_iter().next()
    }

    /// Returns whether bootstrap trust was explicitly disabled for `registry`.
    ///
    /// Only the writable trust layer owns this state. Read-only image anchors
    /// cannot disable or re-enable an operator's local bootstrap decision.
    ///
    /// # Errors
    ///
    /// Returns an error if the writable state file exists but cannot be read.
    pub fn bootstrap_disabled(&self, registry: &str) -> Result<bool> {
        let Some(dir) = self.trusted_dirs.first() else {
            return Ok(false);
        };
        let path = dir.join(format!("{registry}.pub"));

        match fs::read_to_string(&path) {
            Ok(content) => Ok(content
                .lines()
                .map(str::trim)
                .any(|line| line == BOOTSTRAP_DISABLED_LINE)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Look up every trusted key for `registry`.
    ///
    /// A registry key file may contain multiple `registry:Ed25519:<base64>`
    /// lines during rotation overlap. Older single-line files still parse.
    ///
    /// Keys named on `# revoked:` exclusion lines (in any scanned file; in
    /// practice only the writable store contains them) are filtered from
    /// the entire result, masking revoked keys that still appear in
    /// read-only anchor directories. A key found in several directories is
    /// returned once, with the earliest directory determining its
    /// [`KeySource`].
    pub fn lookup_all(&self, registry: &str) -> Vec<TrustedKey> {
        let mut keys = Vec::new();
        let mut revoked: Vec<String> = Vec::new();
        for (i, dir) in self.trusted_dirs.iter().enumerate() {
            let path = dir.join(format!("{registry}.pub"));
            if let Ok(content) = fs::read_to_string(&path) {
                for line in content
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                {
                    if let Some(excluded) = parse_revoked_line(line) {
                        revoked.push(excluded);
                        continue;
                    }
                    let Ok((reg, algo, pubkey)) = parse_signing_key(line) else {
                        continue;
                    };
                    if reg != registry {
                        continue;
                    }
                    let source = if i == 0 {
                        KeySource::Tofu
                    } else {
                        KeySource::PreInstalled
                    };
                    keys.push(TrustedKey {
                        registry: reg,
                        algorithm: algo,
                        public_key: pubkey.clone(),
                        fingerprint: key_fingerprint(&pubkey),
                        source,
                    });
                }
            }
        }
        keys.retain(|key| !revoked.contains(&key.key_line()));
        let mut seen: Vec<String> = Vec::new();
        keys.retain(|key| {
            let line = key.key_line();
            if seen.contains(&line) {
                false
            } else {
                seen.push(line);
                true
            }
        });
        keys
    }

    /// Returns the fingerprints explicitly masked as revoked for `registry`.
    pub fn revoked_fingerprints(&self, registry: &str) -> Vec<String> {
        let mut fingerprints = Vec::new();
        for dir in &self.trusted_dirs {
            let path = dir.join(format!("{registry}.pub"));
            if let Ok(content) = fs::read_to_string(path) {
                for line in content.lines().map(str::trim) {
                    let Some(key_line) = parse_revoked_line(line) else {
                        continue;
                    };
                    let Ok((key_registry, _, public_key)) = parse_signing_key(&key_line) else {
                        continue;
                    };
                    if key_registry == registry {
                        let fingerprint = key_fingerprint(&public_key);
                        if !fingerprints.contains(&fingerprint) {
                            fingerprints.push(fingerprint);
                        }
                    }
                }
            }
        }
        fingerprints
    }

    /// Persist a trusted key to the first (writable) directory.
    ///
    /// Creates the directory if it does not exist. `# revoked:` exclusion
    /// lines already present in the file are preserved — except an
    /// exclusion naming the key being pinned, which is dropped (explicitly
    /// pinning a key un-revokes it).
    ///
    /// # Errors
    ///
    /// Returns an error when no writable directory is configured, or the
    /// directory or key file cannot be created, read, or written.
    pub fn store(&self, key: &TrustedKey) -> Result<()> {
        let dir = self
            .trusted_dirs
            .first()
            .ok_or_else(|| anyhow::anyhow!("no trusted key directories configured"))?;

        fs::create_dir_all(dir)
            .with_context(|| format!("creating trusted keys directory {}", dir.display()))?;

        let path = dir.join(format!("{}.pub", key.registry));
        let new_line = key.key_line();
        let mut lines: Vec<String> = if path.exists() {
            fs::read_to_string(&path)
                .with_context(|| format!("reading trusted key file {}", path.display()))?
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .filter_map(|line| {
                    if line == BOOTSTRAP_DISABLED_LINE {
                        return None;
                    }
                    if let Some(excluded) = parse_revoked_line(line) {
                        if excluded == new_line {
                            return None;
                        }
                        return Some(format!("{REVOKED_LINE_PREFIX} {excluded}"));
                    }
                    parse_signing_key(line)
                        .ok()
                        .map(|(registry, algorithm, public_key)| {
                            format!("{registry}:{algorithm}:{public_key}")
                        })
                })
                .collect()
        } else {
            Vec::new()
        };

        if !lines.iter().any(|line| line == &new_line) {
            lines.push(new_line);
        }
        let mut content = lines.join("\n");
        content.push('\n');

        write_trust_file(&path, &content)
            .with_context(|| format!("writing trusted key to {}", path.display()))?;

        Ok(())
    }

    /// Replaces writable trust state with exactly `key`.
    ///
    /// This is the explicit recovery path used by commands that request full
    /// replacement. It clears prior pins, exclusions, and bootstrap-disabled
    /// state for the registry without modifying read-only anchors.
    ///
    /// # Errors
    ///
    /// Returns an error when no writable directory is configured or the
    /// directory or key file cannot be created or written.
    pub fn replace(&self, key: &TrustedKey) -> Result<()> {
        let dir = self
            .trusted_dirs
            .first()
            .ok_or_else(|| anyhow::anyhow!("no trusted key directories configured"))?;

        fs::create_dir_all(dir)
            .with_context(|| format!("creating trusted keys directory {}", dir.display()))?;

        let path = dir.join(format!("{}.pub", key.registry));
        write_trust_file(&path, &format!("{}\n", key.key_line()))
            .with_context(|| format!("writing trusted key to {}", path.display()))
    }

    /// Synchronize the writable store for `registry` with a roster's active
    /// key set.
    ///
    /// Performs one atomic rewrite of the writable
    /// `trusted-keys.d/<registry>.pub` file so that it contains exactly:
    ///
    /// - one key line per entry of `active`, and
    /// - one `# revoked:` exclusion line for every key visible in a
    ///   read-only directory that is *not* in `active`, masking revoked
    ///   keys baked into image anchors.
    ///
    /// Keys previously pinned in the writable file but absent from
    /// `active` are removed; exclusion lines for keys that re-entered
    /// `active` are dropped. Read-only directories are never modified.
    ///
    /// # Errors
    ///
    /// Returns an error when no writable directory is configured or the
    /// file cannot be read or written.
    pub fn sync_registry_keys(
        &self,
        registry: &str,
        active: &[TrustedKey],
    ) -> Result<KeySyncReport> {
        let dir = self
            .trusted_dirs
            .first()
            .ok_or_else(|| anyhow::anyhow!("no trusted key directories configured"))?;

        let active_lines: Vec<String> = active.iter().map(TrustedKey::key_line).collect();

        // Keys previously pinned or masked in the writable file.
        let path = dir.join(format!("{registry}.pub"));
        let mut previously_pinned: Vec<String> = Vec::new();
        let mut previously_masked: Vec<String> = Vec::new();
        if let Ok(content) = fs::read_to_string(&path) {
            for line in content
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                if let Some(excluded) = parse_revoked_line(line) {
                    if !previously_masked.contains(&excluded) {
                        previously_masked.push(excluded);
                    }
                    continue;
                }
                if let Ok((reg, algo, pubkey)) = parse_signing_key(line)
                    && reg == registry
                {
                    previously_pinned.push(format!("{reg}:{algo}:{pubkey}"));
                }
            }
        }

        // Keys visible in read-only directories that are no longer active
        // must be masked with an exclusion line.
        let mut masked: Vec<String> = Vec::new();
        for dir in self.trusted_dirs.iter().skip(1) {
            let path = dir.join(format!("{registry}.pub"));
            if let Ok(content) = fs::read_to_string(&path) {
                for line in content
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                {
                    let Ok((reg, algo, pubkey)) = parse_signing_key(line) else {
                        continue;
                    };
                    if reg != registry {
                        continue;
                    }
                    let key_line = format!("{reg}:{algo}:{pubkey}");
                    if !active_lines.contains(&key_line) && !masked.contains(&key_line) {
                        masked.push(key_line);
                    }
                }
            }
        }

        let pinned = active_lines
            .iter()
            .filter(|line| !previously_pinned.contains(line))
            .count();
        let unpinned = previously_pinned
            .iter()
            .filter(|line| !active_lines.contains(line))
            .count();
        let newly_masked = masked
            .iter()
            .filter(|line| !previously_masked.contains(line))
            .count();

        let mut lines = active_lines;
        for excluded in &masked {
            lines.push(format!("{REVOKED_LINE_PREFIX} {excluded}"));
        }
        let mut content = lines.join("\n");
        content.push('\n');

        fs::create_dir_all(dir)
            .with_context(|| format!("creating trusted keys directory {}", dir.display()))?;
        write_trust_file(&path, &content)
            .with_context(|| format!("writing trusted keys to {}", path.display()))?;

        Ok(KeySyncReport {
            pinned,
            unpinned,
            masked: newly_masked,
        })
    }

    /// Removes trusted keys for `registry` from the effective trust set.
    ///
    /// Replaces writable pins with full-identity `# revoked:` exclusions and a
    /// durable marker that prevents automatic bootstrap from configuration.
    /// Read-only anchor files are left untouched.
    ///
    /// # Errors
    ///
    /// Returns an error if the writable trust file cannot be read or rewritten,
    /// or if an existing anchor file cannot be read.
    pub fn remove(&self, registry: &str) -> Result<bool> {
        self.remove_with_bootstrap_keys(registry, &[])
    }

    /// Removes effective trust and disables automatic bootstrap for `registry`.
    ///
    /// `bootstrap_keys` supplies configuration anchors that are not otherwise
    /// visible through the trusted-key directories. Every supplied key must use
    /// the canonical `registry:Ed25519:<base64>` identity and name `registry`.
    /// An explicit later [`KeyStore::store`] call clears the disabled state.
    ///
    /// # Errors
    ///
    /// Returns an error if a supplied bootstrap key is malformed or belongs to
    /// another registry, or if the writable trust file cannot be created.
    pub fn remove_with_bootstrap_keys(
        &self,
        registry: &str,
        bootstrap_keys: &[String],
    ) -> Result<bool> {
        let Some(dir) = self.trusted_dirs.first() else {
            return Ok(false);
        };

        let effective_keys = self.lookup_all(registry);
        let had_effective_keys = !effective_keys.is_empty()
            || (!bootstrap_keys.is_empty() && !self.bootstrap_disabled(registry)?);
        let path = dir.join(format!("{registry}.pub"));
        let mut removed = effective_keys
            .iter()
            .map(TrustedKey::key_line)
            .collect::<Vec<_>>();
        for anchor_dir in self.trusted_dirs.iter().skip(1) {
            for line in
                trusted_key_lines_from_file(&anchor_dir.join(format!("{registry}.pub")), registry)?
            {
                if !removed.contains(&line) {
                    removed.push(line);
                }
            }
        }

        for key in bootstrap_keys {
            let (key_registry, algorithm, public_key) = parse_signing_key(key)
                .with_context(|| format!("validating configured bootstrap key for '{registry}'"))?;
            if key_registry != registry {
                bail!(
                    "configured bootstrap key belongs to registry '{key_registry}', expected '{registry}'"
                );
            }
            let canonical = format!("{key_registry}:{algorithm}:{public_key}");
            if !removed.contains(&canonical) {
                removed.push(canonical);
            }
        }

        fs::create_dir_all(dir)
            .with_context(|| format!("creating trusted keys directory {}", dir.display()))?;
        let mut lines = vec![BOOTSTRAP_DISABLED_LINE.to_string()];
        lines.extend(
            removed
                .iter()
                .map(|line| format!("{REVOKED_LINE_PREFIX} {line}")),
        );
        let mut content = lines.join("\n");
        content.push('\n');
        write_trust_file(&path, &content)
            .with_context(|| format!("writing trusted keys to {}", path.display()))?;

        Ok(had_effective_keys)
    }
}

/// Atomically publishes one writable trust file and syncs its directory entry.
fn write_trust_file(path: &Path, content: &str) -> Result<()> {
    aos_fs::write_atomic(
        path,
        content.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("publishing {}", path.display()))
}

/// Read canonical trusted-key lines for `registry` from `path`.
fn trusted_key_lines_from_file(path: &Path, registry: &str) -> Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }

    let mut lines = Vec::new();
    let content =
        fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    for line in content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let Ok((reg, algo, pubkey)) = parse_signing_key(line) else {
            continue;
        };
        if reg != registry {
            continue;
        }
        let key_line = format!("{reg}:{algo}:{pubkey}");
        if !lines.contains(&key_line) {
            lines.push(key_line);
        }
    }
    Ok(lines)
}

/// Summary of a [`KeyStore::sync_registry_keys`] rewrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySyncReport {
    /// Keys newly written to the writable store.
    pub pinned: usize,
    /// Previously pinned keys removed from the writable store.
    pub unpinned: usize,
    /// Read-only anchor keys newly masked with `# revoked:` exclusion lines.
    pub masked: usize,
}

impl KeySyncReport {
    /// `true` when the rewrite changed nothing observable.
    pub fn is_noop(&self) -> bool {
        self.pinned == 0 && self.unpinned == 0 && self.masked == 0
    }
}

/// Parse a `# revoked: <key>` exclusion line.
///
/// Returns the canonical key line when `line` is a well-formed exclusion
/// (the embedded key must itself parse via [`parse_signing_key`]), and
/// `None` otherwise. Other comment lines are not exclusions.
fn parse_revoked_line(line: &str) -> Option<String> {
    let rest = line.strip_prefix(REVOKED_LINE_PREFIX)?.trim();
    let (registry, algorithm, public_key) = parse_signing_key(rest).ok()?;
    Some(format!("{registry}:{algorithm}:{public_key}"))
}

// Commit signature verification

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
    let contents = fs::read_to_string(key_path)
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

// Downgrade check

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

// Key parsing / fingerprinting

/// Parse a signing key string in `registry:algorithm:base64key` format.
///
/// Returns `(registry, algorithm, public_key)`.
/// Rejects any algorithm other than `"Ed25519"`.
///
/// # Errors
///
/// Returns an error when the string does not have three colon-separated
/// fields, the registry or key field is empty, or the algorithm is not
/// `"Ed25519"`.
pub fn parse_signing_key(key_str: &str) -> Result<(String, String, String)> {
    let parts: Vec<&str> = key_str.splitn(3, ':').collect();
    if parts.len() != 3 {
        bail!("malformed signing key: expected 'registry:algorithm:base64key', got '{key_str}'");
    }

    let registry = parts[0].to_string();
    let algorithm = parts[1].to_string();
    let public_key = parts[2].to_string();

    if registry.is_empty() {
        bail!("malformed signing key: registry name is empty");
    }
    if public_key.is_empty() {
        bail!("malformed signing key: public key is empty");
    }
    if algorithm != "Ed25519" {
        bail!("unsupported signing algorithm '{algorithm}': only Ed25519 is supported");
    }

    Ok((registry, algorithm, public_key))
}

/// Compute a short fingerprint from a base64-encoded public key.
///
/// Returns the first 8 hexadecimal characters of the SHA-256 hash of
/// the decoded key bytes.  If the key cannot be decoded, the hash is
/// computed over the raw base64 string instead.
pub fn key_fingerprint(public_key: &str) -> String {
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine
        .decode(public_key)
        .unwrap_or_else(|_| public_key.as_bytes().to_vec());

    let hash = Sha256::digest(&bytes);
    let full_hex = hex::encode(hash);
    full_hex[..8].to_string()
}

#[cfg(test)]
mod tests;
