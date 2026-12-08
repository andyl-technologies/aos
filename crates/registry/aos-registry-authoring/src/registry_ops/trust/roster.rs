//! Committed `keys.toml` roster loading, validation, mutation, and persistence.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::keys::{KeysToml, RevokedKey, RosterKey};
use aos_registry_client::security::parse_signing_key;

use crate::registry::keys;
use crate::registry_ops::git::{commit_registry, refresh_registry_object_store};
use crate::registry_ops::signing::{ResolvedSigningKey, resolve_producer_signing_key};

/// Load the committed `keys.toml` roster, defaulting to an empty roster
/// when the file does not exist yet.
pub(in crate::registry_ops) fn load_committed_roster(dir: &Path) -> Result<KeysToml> {
    if !dir.exists() {
        bail!("registry directory does not exist: {}", dir.display());
    }
    Ok(keys::load_keys_toml(dir)?.unwrap_or_default())
}

/// Derive the `registry:Ed25519:<base64>` trust line for the private key at
/// `key_path`.
///
/// The base64 field is the SSH wire-format public key the trust line carries,
/// read from the private key with the `ssh-key` crate (see
/// [`crate::security::public_ed25519_blob`]).
pub(in crate::registry_ops) fn derive_trust_key(
    registry_name: &str,
    key_path: &str,
) -> Result<String> {
    let blob = crate::security::public_ed25519_blob(Path::new(key_path))
        .context("deriving the public key from the signing key")?;
    Ok(format!("{registry_name}:Ed25519:{blob}"))
}

/// Write `keys.toml` back and, unless `no_commit`, commit it and refresh
/// the dumb-HTTP object store.
pub(super) fn persist_committed_roster(
    dir: &Path,
    roster: &KeysToml,
    no_commit: bool,
    message: &str,
    signing_key: Option<&str>,
) -> Result<()> {
    keys::write_keys_toml(dir, roster)?;
    if !no_commit {
        commit_registry(dir, message, signing_key)?;
        refresh_registry_object_store(dir)
            .context("refreshing dumb-HTTP object store after keys.toml update")?;
    }
    Ok(())
}

/// Resolve the signing key for a roster-changing commit.
///
/// Roster commits must be signed whenever the pre-change roster is
/// non-empty: clients verify head-commit signatures against the keys they
/// already trust, so an unsigned roster change would be rejected on sync.
/// Only the bootstrap case (adding the first key to an empty roster, which
/// no client can verify yet) may proceed unsigned without an explicit key.
pub(in crate::registry_ops) fn resolve_roster_commit_key(
    config: &ApmConfig,
    dir: &Path,
    registry_name: &str,
    roster_before: &KeysToml,
    key: Option<&str>,
    key_id: Option<&str>,
) -> Result<Option<ResolvedSigningKey>> {
    if key.is_some() || key_id.is_some() {
        return resolve_producer_signing_key(config, dir, registry_name, key, key_id).map(Some);
    }
    if roster_before.active.is_empty() {
        return Ok(None);
    }
    bail!(
        "registry '{registry_name}' has a non-empty trust roster, so roster changes must be \
         signed commits: pass --key <path> or --key-id <id> with an active maintainer key"
    )
}

/// Append an active key to the roster after validating that the id is
/// well-formed and unused, the key is not already present or revoked, and
/// the key's registry binding matches.
pub(super) fn add_roster_key(
    roster: &mut KeysToml,
    registry_name: &str,
    id: &str,
    key: &str,
) -> Result<()> {
    validate_roster_key_id(id)?;
    if roster.active.iter().any(|entry| entry.id == id) {
        bail!("active signing key id '{id}' already exists in keys.toml");
    }
    if roster.revoked.iter().any(|entry| entry.id == id) {
        bail!("signing key id '{id}' is already revoked in keys.toml");
    }
    if roster.active.iter().any(|entry| entry.key == key) {
        bail!("signing key already exists in keys.toml under another id");
    }

    let (key_registry, _algorithm, _public_key) = parse_signing_key(key)?;
    if key_registry != registry_name {
        bail!(
            "signing key belongs to registry '{}', expected '{}'",
            key_registry,
            registry_name,
        );
    }

    roster.active.push(RosterKey {
        id: id.to_string(),
        key: key.to_string(),
    });
    Ok(())
}

/// Move key `id` from the active to the revoked roster, returning the id
/// of the vouching survivor key.
///
/// At least one active key must remain. `--vouched-by` is required when
/// more than one survivor exists and defaults to the sole survivor
/// otherwise; the voucher must itself be a surviving active key.
pub(super) fn retire_roster_key(
    roster: &mut KeysToml,
    id: &str,
    reason: Option<&str>,
    vouched_by: &Option<String>,
    provenance_before_sequence: u64,
) -> Result<String> {
    validate_roster_key_id(id)?;
    let Some(position) = roster.active.iter().position(|entry| entry.id == id) else {
        if roster.revoked.iter().any(|entry| entry.id == id) {
            bail!("signing key id '{id}' is already revoked in keys.toml");
        }
        bail!("active signing key id '{id}' does not exist in keys.toml");
    };

    let survivors = roster
        .active
        .iter()
        .filter(|entry| entry.id != id)
        .map(|entry| entry.id.clone())
        .collect::<Vec<_>>();
    if survivors.is_empty() {
        bail!("cannot retire signing key '{id}': keys.toml must keep an active survivor key");
    }

    let vouching_id = match vouched_by.as_deref() {
        Some(vouching_id) => {
            validate_roster_key_id(vouching_id)?;
            if vouching_id == id {
                bail!("--vouched-by must name a different active key");
            }
            if !survivors.iter().any(|survivor| survivor == vouching_id) {
                bail!("--vouched-by '{vouching_id}' is not an active survivor key");
            }
            vouching_id.to_string()
        }
        None if survivors.len() == 1 => survivors[0].to_string(),
        None => bail!(
            "--vouched-by is required when more than one active survivor key remains ({})",
            survivors.join(", "),
        ),
    };

    let retired_key = roster.active.remove(position).key;
    upsert_revoked_key(roster, id, retired_key, provenance_before_sequence, reason);
    Ok(vouching_id)
}

/// Record `id` in the revoked list, updating the reason if it is already
/// there.
fn upsert_revoked_key(
    roster: &mut KeysToml,
    id: &str,
    key: String,
    provenance_before_sequence: u64,
    reason: Option<&str>,
) {
    let reason = reason.map(str::to_string);
    if let Some(entry) = roster.revoked.iter_mut().find(|entry| entry.id == id) {
        entry.key = Some(key);
        entry.provenance_before_sequence = Some(provenance_before_sequence);
        entry.reason = reason;
    } else {
        roster.revoked.push(RevokedKey {
            id: id.to_string(),
            key: Some(key),
            provenance_before_sequence: Some(provenance_before_sequence),
            reason,
        });
    }
}

pub(in crate::registry_ops) fn validate_roster_key_id(id: &str) -> Result<()> {
    if id.is_empty() {
        bail!("key id cannot be empty");
    }
    if id.trim() != id
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("key id '{id}' must contain only ASCII letters, digits, '.', '-', or '_'");
    }
    Ok(())
}
