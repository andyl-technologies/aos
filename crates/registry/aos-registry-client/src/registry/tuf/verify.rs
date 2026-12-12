//! Role-policy validation, signature-threshold checks, and commit/worktree verification.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_core::time::unix_now_secs;
use aos_registry_format::tuf::{
    Envelope, ROLE_ROOT, ROLE_SNAPSHOT, ROLE_TARGETS, ROLE_TIMESTAMP, ROOT_JSON, RootSigned,
    SCHEMA_ROOT, SCHEMA_SNAPSHOT, SCHEMA_TARGETS, SCHEMA_TIMESTAMP, SIGNATURE_NAMESPACE,
    SNAPSHOT_JSON, SPEC_VERSION, SnapshotSigned, TARGETS_JSON, TIMESTAMP_JSON, TargetsSigned,
    TimestampSigned, TufKey, TufRoleSpec, VerifiedMetadata,
};
use serde::Serialize;
use ssh_key::PublicKey;

use crate::security::verify_payload_signature;
use crate::types::RegistryState;

use super::envelope::{
    catalog_hash, ensure_not_expired, ensure_registry, ensure_replaced_metadata_version_advances,
    ensure_schema, ensure_version_not_lower, parse_envelope, signed_payload_bytes,
    verify_versioned_meta,
};
use super::history::{
    collect_commit_catalog, load_commit_metadata, published_metadata_history,
    require_history_floor, snapshot_worktree,
};

/// Inputs controlling TUF metadata verification for a single registry commit.
#[derive(Clone, Copy, Debug)]
pub struct CommitMetadataVerification<'a> {
    /// Path to the local bare or working git repository.
    pub repo_dir: &'a Path,
    /// Logical registry name expected in every signed TUF envelope.
    pub registry: &'a str,
    /// Commit hash whose committed `tuf/` metadata and catalog are verified.
    pub commit: &'a str,
    /// Previously accepted commit hash used for root rotation and version continuity.
    pub previous_commit: Option<&'a str>,
    /// Trusted public key strings accepted for bootstrapping root verification.
    pub trusted_keys: &'a [String],
    /// Persisted registry state carrying previously accepted TUF version floors.
    pub state: &'a RegistryState,
    /// Current wall-clock time in Unix seconds for expiry checks.
    pub now_secs: u64,
    /// Whether missing metadata and expired envelopes are rejected.
    pub enforce_expiry: bool,
}

struct ParsedCommitEnvelopes {
    root: Envelope<RootSigned>,
    targets: Envelope<TargetsSigned>,
    snapshot: Envelope<SnapshotSigned>,
    timestamp: Envelope<TimestampSigned>,
}

/// Verify committed TUF metadata for a selected registry commit.
///
/// Missing metadata is accepted only for immutable sync modes that do not
/// enforce expiry and only before a registry has ever accepted TUF metadata.
/// Once version floors exist in [`RegistryState`], stripping the `tuf/` tree is
/// treated as a rollback.
///
/// # Errors
///
/// Returns an error when metadata is partial, signatures fail their role
/// threshold, metadata is expired, versions go backwards, snapshot or
/// timestamp hashes do not match, or the targets catalog does not match
/// the selected commit's non-`tuf/` files.
pub fn verify_commit_metadata(
    request: &CommitMetadataVerification<'_>,
) -> Result<Option<VerifiedMetadata>> {
    let has_tuf_floors = state_has_tuf_floors(request.state);
    let Some(files) = load_commit_metadata(request.repo_dir, request.commit)? else {
        if has_tuf_floors {
            bail!(
                "registry commit {} removes previously accepted TUF metadata",
                request.commit
            );
        }
        if request.enforce_expiry {
            bail!(
                "registry commit {} is missing required TUF metadata",
                request.commit
            );
        }
        return Ok(None);
    };

    let envelopes = parse_and_validate_envelopes(
        &files,
        request.registry,
        request.now_secs,
        request.enforce_expiry,
    )?;
    verify_previous_commit_continuity(request, has_tuf_floors, &envelopes)?;
    verify_role_signatures(&envelopes)?;
    verify_state_version_floors(request.state, &envelopes)?;
    verify_cross_role_bindings(&files, &envelopes)?;
    verify_commit_catalog(request.repo_dir, request.commit, &envelopes.targets)?;

    Ok(Some(VerifiedMetadata {
        root_version: envelopes.root.signed.version,
        targets_version: envelopes.targets.signed.version,
        snapshot_version: envelopes.snapshot.signed.version,
        timestamp_version: envelopes.timestamp.signed.version,
    }))
}

fn parse_and_validate_envelopes(
    files: &super::CommitMetadataFiles,
    registry: &str,
    now_secs: u64,
    enforce_expiry: bool,
) -> Result<ParsedCommitEnvelopes> {
    let root: Envelope<RootSigned> = parse_envelope(&files.root, ROOT_JSON)?;
    let targets: Envelope<TargetsSigned> = parse_envelope(&files.targets, TARGETS_JSON)?;
    let snapshot: Envelope<SnapshotSigned> = parse_envelope(&files.snapshot, SNAPSHOT_JSON)?;
    let timestamp: Envelope<TimestampSigned> = parse_envelope(&files.timestamp, TIMESTAMP_JSON)?;

    ensure_registry(&root.signed.registry, registry, ROOT_JSON)?;
    validate_root_policy_for_registry(&root.signed.keys, &root.signed.roles, registry)?;
    ensure_registry(&targets.signed.registry, registry, TARGETS_JSON)?;
    ensure_registry(&snapshot.signed.registry, registry, SNAPSHOT_JSON)?;
    ensure_registry(&timestamp.signed.registry, registry, TIMESTAMP_JSON)?;

    ensure_schema(&root.signed.schema, SCHEMA_ROOT, ROOT_JSON)?;
    ensure_schema(&targets.signed.schema, SCHEMA_TARGETS, TARGETS_JSON)?;
    ensure_schema(&snapshot.signed.schema, SCHEMA_SNAPSHOT, SNAPSHOT_JSON)?;
    ensure_schema(&timestamp.signed.schema, SCHEMA_TIMESTAMP, TIMESTAMP_JSON)?;

    for (path, spec) in [
        (ROOT_JSON, root.signed.spec_version.as_str()),
        (TARGETS_JSON, targets.signed.spec_version.as_str()),
        (SNAPSHOT_JSON, snapshot.signed.spec_version.as_str()),
        (TIMESTAMP_JSON, timestamp.signed.spec_version.as_str()),
    ] {
        if spec != SPEC_VERSION {
            bail!("{path} uses unsupported TUF spec version '{spec}'");
        }
    }

    if enforce_expiry {
        ensure_not_expired(ROOT_JSON, &root.signed.expires, now_secs)?;
        ensure_not_expired(TARGETS_JSON, &targets.signed.expires, now_secs)?;
        ensure_not_expired(SNAPSHOT_JSON, &snapshot.signed.expires, now_secs)?;
        ensure_not_expired(TIMESTAMP_JSON, &timestamp.signed.expires, now_secs)?;
    }

    Ok(ParsedCommitEnvelopes {
        root,
        targets,
        snapshot,
        timestamp,
    })
}

fn verify_previous_commit_continuity(
    request: &CommitMetadataVerification<'_>,
    has_tuf_floors: bool,
    envelopes: &ParsedCommitEnvelopes,
) -> Result<()> {
    let previous_files = request
        .previous_commit
        .map(|previous| load_commit_metadata(request.repo_dir, previous))
        .transpose()?
        .flatten();
    let previous_root = previous_files
        .as_ref()
        .map(|previous| parse_envelope::<RootSigned>(&previous.root, ROOT_JSON))
        .transpose()?;

    if let Some(previous_root) = &previous_root {
        verify_envelope(
            &envelopes.root,
            ROLE_ROOT,
            &previous_root.signed.keys,
            &previous_root.signed.roles,
            None,
        )
        .context("verifying root metadata against previous root role")?;
        ensure_replaced_metadata_version_advances(
            ROOT_JSON,
            previous_root.signed.version,
            &signed_payload_bytes(&previous_root.signed)?,
            envelopes.root.signed.version,
            &signed_payload_bytes(&envelopes.root.signed)?,
        )?;
    } else if has_tuf_floors {
        bail!(
            "previous accepted TUF metadata is unavailable for registry commit {}",
            request.commit
        );
    } else {
        verify_envelope(
            &envelopes.root,
            ROLE_ROOT,
            &envelopes.root.signed.keys,
            &envelopes.root.signed.roles,
            Some(request.trusted_keys),
        )
        .context("verifying bootstrap root metadata against trusted keys")?;
    }

    if let Some(previous_files) = &previous_files {
        let previous_targets: Envelope<TargetsSigned> =
            parse_envelope(&previous_files.targets, TARGETS_JSON)?;
        let previous_snapshot: Envelope<SnapshotSigned> =
            parse_envelope(&previous_files.snapshot, SNAPSHOT_JSON)?;
        let previous_timestamp: Envelope<TimestampSigned> =
            parse_envelope(&previous_files.timestamp, TIMESTAMP_JSON)?;

        ensure_replaced_metadata_version_advances(
            TARGETS_JSON,
            previous_targets.signed.version,
            &signed_payload_bytes(&previous_targets.signed)?,
            envelopes.targets.signed.version,
            &signed_payload_bytes(&envelopes.targets.signed)?,
        )?;
        ensure_replaced_metadata_version_advances(
            SNAPSHOT_JSON,
            previous_snapshot.signed.version,
            &signed_payload_bytes(&previous_snapshot.signed)?,
            envelopes.snapshot.signed.version,
            &signed_payload_bytes(&envelopes.snapshot.signed)?,
        )?;
        ensure_replaced_metadata_version_advances(
            TIMESTAMP_JSON,
            previous_timestamp.signed.version,
            &signed_payload_bytes(&previous_timestamp.signed)?,
            envelopes.timestamp.signed.version,
            &signed_payload_bytes(&envelopes.timestamp.signed)?,
        )?;
    }

    Ok(())
}

fn verify_role_signatures(envelopes: &ParsedCommitEnvelopes) -> Result<()> {
    let keys = &envelopes.root.signed.keys;
    let roles = &envelopes.root.signed.roles;
    verify_envelope(&envelopes.root, ROLE_ROOT, keys, roles, None)?;
    verify_envelope(&envelopes.targets, ROLE_TARGETS, keys, roles, None)?;
    verify_envelope(&envelopes.snapshot, ROLE_SNAPSHOT, keys, roles, None)?;
    verify_envelope(&envelopes.timestamp, ROLE_TIMESTAMP, keys, roles, None)?;
    Ok(())
}

fn verify_state_version_floors(
    state: &RegistryState,
    envelopes: &ParsedCommitEnvelopes,
) -> Result<()> {
    ensure_version_not_lower(
        ROOT_JSON,
        state.tuf_root_version,
        envelopes.root.signed.version,
    )?;
    ensure_version_not_lower(
        TARGETS_JSON,
        state.tuf_targets_version,
        envelopes.targets.signed.version,
    )?;
    ensure_version_not_lower(
        SNAPSHOT_JSON,
        state.tuf_snapshot_version,
        envelopes.snapshot.signed.version,
    )?;
    ensure_version_not_lower(
        TIMESTAMP_JSON,
        state.tuf_timestamp_version,
        envelopes.timestamp.signed.version,
    )?;
    Ok(())
}

fn verify_cross_role_bindings(
    files: &super::CommitMetadataFiles,
    envelopes: &ParsedCommitEnvelopes,
) -> Result<()> {
    let root_meta = envelopes
        .snapshot
        .signed
        .meta
        .get(ROOT_JSON)
        .ok_or_else(|| anyhow::anyhow!("{SNAPSHOT_JSON} does not reference {ROOT_JSON}"))?;
    verify_versioned_meta(
        ROOT_JSON,
        envelopes.root.signed.version,
        &files.root,
        root_meta,
    )?;

    let targets_meta = envelopes
        .snapshot
        .signed
        .meta
        .get(TARGETS_JSON)
        .ok_or_else(|| anyhow::anyhow!("{SNAPSHOT_JSON} does not reference {TARGETS_JSON}"))?;
    verify_versioned_meta(
        TARGETS_JSON,
        envelopes.targets.signed.version,
        &files.targets,
        targets_meta,
    )?;

    verify_versioned_meta(
        SNAPSHOT_JSON,
        envelopes.snapshot.signed.version,
        &files.snapshot,
        &envelopes.timestamp.signed.snapshot,
    )?;
    Ok(())
}

fn verify_commit_catalog(
    repo_dir: &Path,
    commit: &str,
    targets: &Envelope<TargetsSigned>,
) -> Result<()> {
    let actual_catalog = collect_commit_catalog(repo_dir, commit)?;
    if actual_catalog != targets.signed.targets {
        bail!("{TARGETS_JSON} catalog does not match selected commit {commit}");
    }
    let actual_catalog_hash = catalog_hash(&actual_catalog)?;
    if actual_catalog_hash != targets.signed.catalog_hash {
        bail!(
            "{TARGETS_JSON} catalog hash mismatch: expected '{}', got '{}'",
            targets.signed.catalog_hash,
            actual_catalog_hash,
        );
    }
    Ok(())
}

fn state_has_tuf_floors(state: &RegistryState) -> bool {
    state.tuf_root_version.is_some()
        || state.tuf_targets_version.is_some()
        || state.tuf_snapshot_version.is_some()
        || state.tuf_timestamp_version.is_some()
}

/// Verifies the distinct-key signature threshold for a metadata role.
///
/// # Errors
///
/// Returns an error when the role policy is invalid, serialization or key
/// verification fails, or too few authorized signatures verify.
pub fn verify_envelope<T: Serialize>(
    envelope: &Envelope<T>,
    role: &str,
    keys: &BTreeMap<String, TufKey>,
    roles: &BTreeMap<String, TufRoleSpec>,
    trusted_filter: Option<&[String]>,
) -> Result<()> {
    let role_spec = roles
        .get(role)
        .ok_or_else(|| anyhow::anyhow!("TUF root metadata has no '{role}' role"))?;
    validate_role(role, role_spec, keys)?;
    let payload = signed_payload_bytes(&envelope.signed)?;
    let mut accepted = HashSet::new();
    for signature in &envelope.signatures {
        if !role_spec.key_ids.contains(&signature.key_id) || accepted.contains(&signature.key_id) {
            continue;
        }
        let Some(key) = keys.get(&signature.key_id) else {
            continue;
        };
        if let Some(trusted_keys) = trusted_filter
            && !trusted_keys.iter().any(|trusted| trusted == &key.key)
        {
            continue;
        }
        if verify_payload_signature(&payload, &signature.sig, &key.key, SIGNATURE_NAMESPACE)
            .with_context(|| format!("verifying {role} signature from '{}'", signature.key_id))?
        {
            accepted.insert(signature.key_id.clone());
        }
    }
    if accepted.len() < role_spec.threshold as usize {
        bail!(
            "TUF {role} role has {}/{} required valid signature(s)",
            accepted.len(),
            role_spec.threshold,
        );
    }
    Ok(())
}

/// Validates the signing keys and all required catalog role policies.
///
/// # Errors
///
/// Returns an error for missing roles, malformed or duplicate key material,
/// unknown role keys, or an unsatisfiable signature threshold.
pub fn validate_root_policy(
    keys: &BTreeMap<String, TufKey>,
    roles: &BTreeMap<String, TufRoleSpec>,
) -> Result<()> {
    validate_root_policy_inner(keys, roles, None)
}

/// Validates a catalog root policy and binds every trust line to `registry`.
///
/// # Errors
///
/// Returns the same errors as [`validate_root_policy`], and rejects keys whose
/// trust-line registry differs from `registry`.
pub fn validate_root_policy_for_registry(
    keys: &BTreeMap<String, TufKey>,
    roles: &BTreeMap<String, TufRoleSpec>,
    registry: &str,
) -> Result<()> {
    validate_root_policy_inner(keys, roles, Some(registry))
}

fn validate_root_policy_inner(
    keys: &BTreeMap<String, TufKey>,
    roles: &BTreeMap<String, TufRoleSpec>,
    registry: Option<&str>,
) -> Result<()> {
    if keys.is_empty() {
        bail!("TUF root metadata has no keys");
    }
    let mut seen_key_material = HashSet::new();
    for (key_id, key) in keys {
        let (key_registry, _, public_key) = crate::security::parse_signing_key(&key.key)
            .with_context(|| format!("invalid TUF key '{key_id}'"))?;
        if registry.is_some_and(|registry| key_registry != registry) {
            bail!("TUF key '{key_id}' names a different registry");
        }
        let parsed = PublicKey::from_openssh(&format!("ssh-ed25519 {public_key}"))
            .with_context(|| format!("invalid TUF key '{key_id}'"))?;
        let canonical = parsed
            .to_openssh()
            .context("encoding canonical TUF public key")?;
        let material = canonical
            .split_whitespace()
            .nth(1)
            .context("canonical TUF public key has no key material")?;
        if !seen_key_material.insert(material.to_owned()) {
            bail!("TUF root metadata contains duplicate public key material at '{key_id}'");
        }
    }
    for role in [ROLE_ROOT, ROLE_TARGETS, ROLE_SNAPSHOT, ROLE_TIMESTAMP] {
        let spec = roles
            .get(role)
            .ok_or_else(|| anyhow::anyhow!("TUF root metadata has no '{role}' role"))?;
        validate_role(role, spec, keys)?;
    }
    Ok(())
}

fn validate_role(role: &str, spec: &TufRoleSpec, keys: &BTreeMap<String, TufKey>) -> Result<()> {
    if spec.threshold == 0 {
        bail!("TUF {role} role threshold must be at least 1");
    }
    let unique: HashSet<_> = spec.key_ids.iter().collect();
    if unique.len() != spec.key_ids.len() {
        bail!("TUF {role} role contains duplicate key ids");
    }
    if spec.threshold as usize > spec.key_ids.len() {
        bail!(
            "TUF {role} role threshold {} exceeds {} configured key(s)",
            spec.threshold,
            spec.key_ids.len(),
        );
    }
    for key_id in &spec.key_ids {
        if !keys.contains_key(key_id) {
            bail!("TUF {role} role references missing key '{key_id}'");
        }
    }
    Ok(())
}

/// Verifies current candidate files through the unchanged APM metadata verifier.
///
/// The candidate is captured in an unreferenced Git commit; no branch or tag
/// moves. The latest published metadata supplies root-rotation authorization
/// and rollback floors; `HEAD` supplies the initial base when no release exists.
/// Existing metadata cannot be stripped; present metadata must be current and valid.
/// A pre-TUF base without metadata remains available to legacy library callers.
///
/// # Errors
///
/// Returns an error for missing, stale, expired, stripped, incorrectly signed,
/// or unauthorized catalog metadata, or an unreadable worktree snapshot.
pub fn verify_worktree_metadata(
    repo_dir: &Path,
    registry: &str,
    trusted_keys: &[String],
) -> Result<Option<VerifiedMetadata>> {
    let commit = snapshot_worktree(repo_dir)?;
    let repo = git2::Repository::open(repo_dir)?;
    let published = published_metadata_history(repo_dir, None)?;
    let previous = published
        .as_ref()
        .map(|(commit, _)| commit.clone())
        .unwrap_or(repo.head()?.peel_to_commit()?.id().to_string());
    let commit = commit.to_string();
    let has_previous = load_commit_metadata(repo_dir, &previous)?.is_some();
    let has_current = load_commit_metadata(repo_dir, &commit)?.is_some();
    if let (Some((_, history)), Some(current)) =
        (&published, load_commit_metadata(repo_dir, &commit)?)
    {
        require_history_floor::<RootSigned>(&history.root, &current.root, ROOT_JSON, |value| {
            value.version
        })?;
        require_history_floor::<TargetsSigned>(
            &history.targets,
            &current.targets,
            TARGETS_JSON,
            |value| value.version,
        )?;
        require_history_floor::<SnapshotSigned>(
            &history.snapshot,
            &current.snapshot,
            SNAPSHOT_JSON,
            |value| value.version,
        )?;
        require_history_floor::<TimestampSigned>(
            &history.timestamp,
            &current.timestamp,
            TIMESTAMP_JSON,
            |value| value.version,
        )?;
    }
    verify_commit_metadata(&CommitMetadataVerification {
        repo_dir,
        registry,
        commit: &commit,
        previous_commit: Some(&previous),
        trusted_keys,
        state: &RegistryState::default(),
        now_secs: unix_now_secs(),
        enforce_expiry: has_previous || has_current,
    })
}
