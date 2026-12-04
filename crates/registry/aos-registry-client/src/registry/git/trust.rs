//! Trust-set assembly, signature verification, roster loading, and fast-forward enforcement.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::registry::{keys, repo};
use crate::security::{self, KeyStore, TrustedKey, key_fingerprint};
use crate::sync::RegistryVerificationError;
use crate::types::RegistryConfig;

pub(super) fn remove_release_trust_receipt(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            let parent = path
                .parent()
                .with_context(|| format!("{} has no parent", path.display()))?;
            File::open(parent)
                .with_context(|| format!("opening {}", parent.display()))?
                .sync_all()
                .with_context(|| format!("syncing {}", parent.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

pub(super) fn write_release_trust_receipt(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent", path.display()))?;
    let temporary = parent.join(format!(
        ".release-trust.pending.{}.{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .with_context(|| format!("opening {}", temporary.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", temporary.display()))?;
        std::fs::rename(&temporary, path)
            .with_context(|| format!("publishing {}", path.display()))?;
        File::open(parent)
            .with_context(|| format!("opening {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("syncing {}", parent.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

// ---------------------------------------------------------------------------
// Trust helpers
// ---------------------------------------------------------------------------

/// `true` when signature verification is enforced for this registry.
///
/// Fail-closed: an absent `[registry.signing]` section enforces
/// verification; only an explicit `required = false` opts out.
pub(super) fn signing_enforced(config: &RegistryConfig) -> bool {
    config
        .signing
        .as_ref()
        .is_none_or(|signing| signing.required)
}

/// Assemble the trusted key set for a registry.
///
/// Every key visible in the trusted-key store (which applies `# revoked:`
/// exclusions) is trusted. The `[registry.signing] public_key` config
/// entry is a *bootstrap* anchor: it is consulted only when the store has
/// no keys for the registry at all, and is superseded once roster keys are
/// pinned — a revoked key lingering in a config file must not stay
/// trusted forever.
pub(super) fn assemble_trusted_set(store: &KeyStore, config: &RegistryConfig) -> Result<Vec<String>> {
    let mut keys: Vec<String> = store
        .lookup_all(&config.name)
        .iter()
        .map(TrustedKey::key_line)
        .collect();
    if keys.is_empty()
        && !store.bootstrap_disabled(&config.name)?
        && let Some(anchor) = config.signing.as_ref().and_then(|s| s.public_key.as_ref())
    {
        let (registry, algorithm, public_key) = security::parse_signing_key(anchor)
            .context("parsing configured registry bootstrap key")?;
        if registry != config.name {
            bail!(
                "configured bootstrap key belongs to registry '{registry}', expected '{}'",
                config.name
            );
        }
        keys.push(format!("{registry}:{algorithm}:{public_key}"));
    }
    Ok(keys)
}

/// Verify the new head commit's signature against the trusted set.
pub(super) fn verify_head_commit(repo_dir: &Path, commit: &str, trusted_keys: &[String]) -> Result<()> {
    let verified = security::verify_commit_signature(repo_dir, commit, trusted_keys)
        .with_context(|| format!("verifying signature of commit {commit}"))?;
    if !verified {
        let fingerprints: Vec<String> = trusted_keys
            .iter()
            .filter_map(|key| {
                security::parse_signing_key(key)
                    .ok()
                    .map(|(_, _, pubkey)| key_fingerprint(&pubkey))
            })
            .collect();
        bail!(
            "commit signature verification failed for {commit}: not signed by any trusted key \
             (trusted fingerprints: {}).\n\
             The registry requires signed commits; if a maintainer key rotated, ensure the\n\
             rotation was delivered through a signed fast-forward sync.",
            fingerprints.join(", "),
        );
    }
    Ok(())
}

pub(super) fn verify_release_tag(repo_dir: &Path, tag: &str, trusted_keys: &[String]) -> Result<()> {
    let verified = security::verify_tag_signature(repo_dir, tag, trusted_keys)
        .with_context(|| format!("verifying signature of release tag {tag}"))?;
    if !verified {
        let fingerprints: Vec<String> = trusted_keys
            .iter()
            .filter_map(|key| {
                security::parse_signing_key(key)
                    .ok()
                    .map(|(_, _, pubkey)| key_fingerprint(&pubkey))
            })
            .collect();
        bail!(
            "release tag signature verification failed for {tag}: not signed by any trusted key \
             (trusted fingerprints: {}).",
            fingerprints.join(", "),
        );
    }
    Ok(())
}

pub(super) fn verified_release_tag_signer(
    repo_dir: &Path,
    tag: &str,
    registry: &str,
    trusted_keys: &[String],
) -> Result<String> {
    let mut fingerprints = BTreeSet::new();
    for key in trusted_keys {
        let (key_registry, _algorithm, public_key) = security::parse_signing_key(key)?;
        if key_registry == registry
            && security::verify_tag_signature(repo_dir, tag, std::slice::from_ref(key))?
        {
            fingerprints.insert(key_fingerprint(&public_key));
        }
    }
    let mut fingerprints = fingerprints.into_iter();
    let signer = fingerprints.next().with_context(|| {
        format!("release tag '{tag}' verified without an attributable roster signer")
    })?;
    if fingerprints.next().is_some() {
        bail!("release tag '{tag}' validates under multiple distinct roster keys");
    }
    Ok(signer)
}

/// Load and validate the trust roster committed at the verified head.
///
/// Returns an error when the verified head has no usable roster: under
/// enforcement a missing or empty `keys.toml` is a misconfigured registry, not
/// a pass.
pub(super) fn load_verified_roster(
    config: &RegistryConfig,
    repo_dir: &Path,
    commit: &str,
) -> Result<keys::KeysToml> {
    let Some(roster) = keys::load_keys_toml_at_commit(repo_dir, commit)? else {
        return Err(RegistryVerificationError::MissingTrustRoster {
            registry: config.name.clone(),
            commit: commit.to_string(),
        }
        .into());
    };
    if roster.active.is_empty() {
        return Err(RegistryVerificationError::EmptyTrustRoster {
            registry: config.name.clone(),
            commit: commit.to_string(),
        }
        .into());
    }
    trusted_keys_from_roster(config, &roster)?;
    Ok(roster)
}

pub(super) fn trusted_keys_from_roster(
    config: &RegistryConfig,
    roster: &keys::KeysToml,
) -> Result<Vec<String>> {
    let mut trusted = Vec::with_capacity(roster.active.len());
    for entry in &roster.active {
        let (registry, _algorithm, _public_key) = security::parse_signing_key(&entry.key)
            .with_context(|| format!("invalid active key '{}'", entry.id))?;
        if registry != config.name {
            bail!(
                "active key '{}' belongs to registry '{}', expected '{}'",
                entry.id,
                registry,
                config.name,
            );
        }
        trusted.push(entry.key.clone());
    }
    Ok(trusted)
}


/// Enforce that `new_commit` is a descendant of `old_commit` (fast-forward).
pub(super) async fn enforce_fast_forward(repo_dir: &Path, old_commit: &str, new_commit: &str) -> Result<()> {
    if old_commit == new_commit {
        return Ok(());
    }

    let is_descendant = repo::is_ancestor(repo_dir, old_commit, new_commit)
        .await
        .with_context(|| format!("checking ancestry of {old_commit}..{new_commit}"))?;

    if !is_descendant {
        return Err(RegistryVerificationError::NonFastForward {
            previous_commit: old_commit.to_string(),
            selected_commit: new_commit.to_string(),
        }
        .into());
    }

    Ok(())
}
