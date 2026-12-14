//! Per-role TUF metadata construction, version floors, policy thresholds, and envelope signing.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_registry_client::registry::tuf::*;
use aos_registry_format::tuf::*;
use serde::Serialize;

use super::signer::{MetadataSigningIdentity, MetadataSigningRequest, RegistryMetadataSigner};

pub(super) struct MetadataContext<'a> {
    pub(super) registry: &'a str,
    pub(super) release: &'a semver::Version,
}

pub(super) struct ExistingMetadataHistory {
    pub(super) existing_root: Option<Envelope<RootSigned>>,
    pub(super) existing_targets: Option<Envelope<TargetsSigned>>,
    pub(super) existing_snapshot: Option<Envelope<SnapshotSigned>>,
    pub(super) existing_timestamp: Option<Envelope<TimestampSigned>>,
    pub(super) published_root: Option<Envelope<RootSigned>>,
    pub(super) published_targets: Option<Envelope<TargetsSigned>>,
    pub(super) published_snapshot: Option<Envelope<SnapshotSigned>>,
    pub(super) published_timestamp: Option<Envelope<TimestampSigned>>,
}

impl ExistingMetadataHistory {
    pub(super) fn load(repo_dir: &Path, release: &semver::Version) -> Result<Self> {
        let tuf_dir = repo_dir.join(TUF_DIR);
        let existing_root = read_worktree_envelope::<RootSigned>(&tuf_dir.join("root.json"))?;
        let existing_targets =
            read_worktree_envelope::<TargetsSigned>(&tuf_dir.join("targets.json"))?;
        let existing_snapshot =
            read_worktree_envelope::<SnapshotSigned>(&tuf_dir.join("snapshot.json"))?;
        let existing_timestamp =
            read_worktree_envelope::<TimestampSigned>(&tuf_dir.join("timestamp.json"))?;

        // A maintainer workspace may still descend from an older release. Local
        // publication history supplies the root authority and version floors, so
        // a later candidate cannot restart metadata counters from that workspace.
        let published = published_metadata_history(repo_dir, Some(release))?;
        let published_root = published
            .as_ref()
            .map(|(_, files)| parse_envelope::<RootSigned>(&files.root, ROOT_JSON))
            .transpose()?;
        let published_targets = published
            .as_ref()
            .map(|(_, files)| parse_envelope::<TargetsSigned>(&files.targets, TARGETS_JSON))
            .transpose()?;
        let published_snapshot = published
            .as_ref()
            .map(|(_, files)| parse_envelope::<SnapshotSigned>(&files.snapshot, SNAPSHOT_JSON))
            .transpose()?;
        let published_timestamp = published
            .as_ref()
            .map(|(_, files)| parse_envelope::<TimestampSigned>(&files.timestamp, TIMESTAMP_JSON))
            .transpose()?;

        Ok(Self {
            existing_root,
            existing_targets,
            existing_snapshot,
            existing_timestamp,
            published_root,
            published_targets,
            published_snapshot,
            published_timestamp,
        })
    }

    pub(super) fn previous_root(&self) -> Option<&Envelope<RootSigned>> {
        self.published_root.as_ref().or(self.existing_root.as_ref())
    }
}

pub(super) struct RoleSigningContext<'a> {
    pub(super) history: &'a ExistingMetadataHistory,
    pub(super) signing_keys: &'a [MetadataSigningIdentity],
    pub(super) metadata: &'a MetadataContext<'a>,
    pub(super) now: u64,
}

pub(super) async fn sign_and_verify_root(
    ctx: &RoleSigningContext<'_>,
    signer: &mut dyn RegistryMetadataSigner,
) -> Result<(Envelope<RootSigned>, Vec<u8>)> {
    let previous_root = ctx.history.previous_root();
    let (keys, roles) = root_policy_for_signers(previous_root, ctx.signing_keys);
    validate_root_policy_for_registry(&keys, &roles, ctx.metadata.registry)?;

    let root_signed = RootSigned {
        schema: SCHEMA_ROOT.to_string(),
        spec_version: SPEC_VERSION.to_string(),
        registry: ctx.metadata.registry.to_string(),
        version: next_version(version_floor(
            ctx.history
                .existing_root
                .as_ref()
                .map(|root| root.signed.version),
            ctx.history
                .published_root
                .as_ref()
                .map(|root| root.signed.version),
        )),
        expires: format_iso8601_utc(ctx.now.saturating_add(ROOT_EXPIRES_SECONDS)),
        keys: keys.clone(),
        roles: roles.clone(),
    };
    let root = sign_root_envelope(
        root_signed,
        ctx.signing_keys,
        &keys,
        &roles,
        previous_root,
        ctx.metadata,
        signer,
    )
    .await?;
    if let Some(previous_root) = previous_root {
        verify_envelope(
            &root,
            ROLE_ROOT,
            &previous_root.signed.keys,
            &previous_root.signed.roles,
            None,
        )
        .context("verifying rotated root metadata against previous root role")?;
    }
    verify_envelope(
        &root,
        ROLE_ROOT,
        &root.signed.keys,
        &root.signed.roles,
        None,
    )?;

    let root_bytes = envelope_bytes(&root)?;
    Ok((root, root_bytes))
}

pub(super) async fn sign_and_verify_targets(
    repo_dir: &Path,
    current_worktree: bool,
    ctx: &RoleSigningContext<'_>,
    root: &Envelope<RootSigned>,
    signer: &mut dyn RegistryMetadataSigner,
) -> Result<(Envelope<TargetsSigned>, Vec<u8>)> {
    let catalog_commit = if current_worktree {
        snapshot_worktree(repo_dir)?.to_string()
    } else {
        "HEAD".to_string()
    };
    let targets_map = collect_commit_catalog(repo_dir, &catalog_commit)?;
    let targets_signed = TargetsSigned {
        schema: SCHEMA_TARGETS.to_string(),
        spec_version: SPEC_VERSION.to_string(),
        registry: ctx.metadata.registry.to_string(),
        version: next_version(version_floor(
            ctx.history
                .existing_targets
                .as_ref()
                .map(|targets| targets.signed.version),
            ctx.history
                .published_targets
                .as_ref()
                .map(|targets| targets.signed.version),
        )),
        expires: format_iso8601_utc(ctx.now.saturating_add(TARGETS_EXPIRES_SECONDS)),
        release: ctx.metadata.release.to_string(),
        catalog_hash: catalog_hash(&targets_map)?,
        targets: targets_map,
    };
    let targets = sign_envelope(
        targets_signed,
        ROLE_TARGETS,
        ctx.signing_keys,
        &root.signed.keys,
        &root.signed.roles,
        ctx.metadata,
        signer,
    )
    .await?;
    verify_envelope(
        &targets,
        ROLE_TARGETS,
        &root.signed.keys,
        &root.signed.roles,
        None,
    )?;

    let targets_bytes = envelope_bytes(&targets)?;
    Ok((targets, targets_bytes))
}

pub(super) async fn sign_and_verify_snapshot(
    ctx: &RoleSigningContext<'_>,
    root: &Envelope<RootSigned>,
    root_bytes: &[u8],
    targets_version: u64,
    targets_bytes: &[u8],
    signer: &mut dyn RegistryMetadataSigner,
) -> Result<(Envelope<SnapshotSigned>, Vec<u8>)> {
    let mut snapshot_meta = BTreeMap::new();
    snapshot_meta.insert(
        ROOT_JSON.to_string(),
        versioned_meta(root.signed.version, root_bytes),
    );
    snapshot_meta.insert(
        TARGETS_JSON.to_string(),
        versioned_meta(targets_version, targets_bytes),
    );
    let snapshot_signed = SnapshotSigned {
        schema: SCHEMA_SNAPSHOT.to_string(),
        spec_version: SPEC_VERSION.to_string(),
        registry: ctx.metadata.registry.to_string(),
        version: next_version(version_floor(
            ctx.history
                .existing_snapshot
                .as_ref()
                .map(|snapshot| snapshot.signed.version),
            ctx.history
                .published_snapshot
                .as_ref()
                .map(|snapshot| snapshot.signed.version),
        )),
        expires: format_iso8601_utc(ctx.now.saturating_add(SNAPSHOT_EXPIRES_SECONDS)),
        meta: snapshot_meta,
    };
    let snapshot = sign_envelope(
        snapshot_signed,
        ROLE_SNAPSHOT,
        ctx.signing_keys,
        &root.signed.keys,
        &root.signed.roles,
        ctx.metadata,
        signer,
    )
    .await?;
    verify_envelope(
        &snapshot,
        ROLE_SNAPSHOT,
        &root.signed.keys,
        &root.signed.roles,
        None,
    )?;

    let snapshot_bytes = envelope_bytes(&snapshot)?;
    Ok((snapshot, snapshot_bytes))
}

pub(super) async fn sign_and_verify_timestamp(
    ctx: &RoleSigningContext<'_>,
    root: &Envelope<RootSigned>,
    snapshot_version: u64,
    snapshot_bytes: &[u8],
    signer: &mut dyn RegistryMetadataSigner,
) -> Result<Vec<u8>> {
    let timestamp_signed = TimestampSigned {
        schema: SCHEMA_TIMESTAMP.to_string(),
        spec_version: SPEC_VERSION.to_string(),
        registry: ctx.metadata.registry.to_string(),
        version: next_version(version_floor(
            ctx.history
                .existing_timestamp
                .as_ref()
                .map(|timestamp| timestamp.signed.version),
            ctx.history
                .published_timestamp
                .as_ref()
                .map(|timestamp| timestamp.signed.version),
        )),
        expires: format_iso8601_utc(ctx.now.saturating_add(TIMESTAMP_EXPIRES_SECONDS)),
        snapshot: versioned_meta(snapshot_version, snapshot_bytes),
    };
    let timestamp = sign_envelope(
        timestamp_signed,
        ROLE_TIMESTAMP,
        ctx.signing_keys,
        &root.signed.keys,
        &root.signed.roles,
        ctx.metadata,
        signer,
    )
    .await?;
    verify_envelope(
        &timestamp,
        ROLE_TIMESTAMP,
        &root.signed.keys,
        &root.signed.roles,
        None,
    )?;

    envelope_bytes(&timestamp)
}

fn next_version(previous: Option<u64>) -> u64 {
    previous.unwrap_or(0).saturating_add(1)
}

fn version_floor(workspace: Option<u64>, published: Option<u64>) -> Option<u64> {
    workspace.into_iter().chain(published).max()
}

fn root_policy_for_signers(
    existing_root: Option<&Envelope<RootSigned>>,
    signing_keys: &[MetadataSigningIdentity],
) -> (BTreeMap<String, TufKey>, BTreeMap<String, TufRoleSpec>) {
    let policy_keys = signing_keys
        .iter()
        .filter(|signer| signer.role_key)
        .collect::<Vec<_>>();
    let mut keys = BTreeMap::new();
    for signer in &policy_keys {
        keys.insert(
            signer.key_id.clone(),
            TufKey {
                key: signer.key.clone(),
            },
        );
    }
    let key_ids = policy_keys
        .iter()
        .map(|signer| signer.key_id.clone())
        .collect::<Vec<_>>();
    let default_threshold = std::cmp::min(2, key_ids.len()) as u32;
    let mut roles = BTreeMap::new();
    for role in [ROLE_ROOT, ROLE_TARGETS, ROLE_SNAPSHOT, ROLE_TIMESTAMP] {
        let previous_threshold = existing_root
            .and_then(|root| root.signed.roles.get(role))
            .map_or(default_threshold, |spec| spec.threshold);
        let threshold = previous_threshold
            .max(default_threshold)
            .min(key_ids.len() as u32);
        roles.insert(
            role.to_string(),
            TufRoleSpec {
                key_ids: key_ids.clone(),
                threshold,
            },
        );
    }
    (keys, roles)
}

async fn sign_root_envelope<T: Serialize>(
    signed: T,
    signing_keys: &[MetadataSigningIdentity],
    keys: &BTreeMap<String, TufKey>,
    roles: &BTreeMap<String, TufRoleSpec>,
    previous_root: Option<&Envelope<RootSigned>>,
    context: &MetadataContext<'_>,
    provider: &mut dyn RegistryMetadataSigner,
) -> Result<Envelope<T>> {
    let role_spec = roles
        .get(ROLE_ROOT)
        .ok_or_else(|| anyhow::anyhow!("TUF root metadata has no '{ROLE_ROOT}' role"))?;
    let previous_role = previous_root.and_then(|root| root.signed.roles.get(ROLE_ROOT));
    let payload = signed_payload_bytes(&signed)?;
    let mut signatures = Vec::new();
    let mut signed_key_ids = HashSet::new();
    for signer in signing_keys {
        let authorized_by_new = role_spec.key_ids.contains(&signer.key_id)
            && keys
                .get(&signer.key_id)
                .is_some_and(|key| key.key == signer.key);
        let authorized_by_previous =
            previous_root
                .zip(previous_role)
                .is_some_and(|(root, role)| {
                    role.key_ids.contains(&signer.key_id)
                        && root
                            .signed
                            .keys
                            .get(&signer.key_id)
                            .is_some_and(|key| key.key == signer.key)
                });
        if !(authorized_by_new || authorized_by_previous)
            || !signed_key_ids.insert(signer.key_id.clone())
        {
            continue;
        }
        let request =
            metadata_signing_request(&signed, context, ROLE_ROOT, &signer.key_id, &payload)?;
        let sig = provider
            .sign_metadata(request)
            .await
            .with_context(|| format!("signing root TUF metadata with '{}'", signer.key_id))?;
        signatures.push(TufSignature {
            key_id: signer.key_id.clone(),
            sig,
        });
    }
    Ok(Envelope { signed, signatures })
}

async fn sign_envelope<T: Serialize>(
    signed: T,
    role: &str,
    signing_keys: &[MetadataSigningIdentity],
    keys: &BTreeMap<String, TufKey>,
    roles: &BTreeMap<String, TufRoleSpec>,
    context: &MetadataContext<'_>,
    provider: &mut dyn RegistryMetadataSigner,
) -> Result<Envelope<T>> {
    let role_spec = roles
        .get(role)
        .ok_or_else(|| anyhow::anyhow!("TUF root metadata has no '{role}' role"))?;
    let payload = signed_payload_bytes(&signed)?;
    let mut signatures = Vec::new();
    for signer in signing_keys {
        if !role_spec.key_ids.contains(&signer.key_id) {
            continue;
        }
        let Some(expected_key) = keys.get(&signer.key_id) else {
            continue;
        };
        if expected_key.key != signer.key {
            bail!(
                "configured TUF signing key '{}' does not match root metadata",
                signer.key_id,
            );
        }
        let request = metadata_signing_request(&signed, context, role, &signer.key_id, &payload)?;
        let sig = provider
            .sign_metadata(request)
            .await
            .with_context(|| format!("signing {role} TUF metadata with '{}'", signer.key_id))?;
        signatures.push(TufSignature {
            key_id: signer.key_id.clone(),
            sig,
        });
    }
    Ok(Envelope { signed, signatures })
}

fn metadata_signing_request<T: Serialize>(
    signed: &T,
    context: &MetadataContext<'_>,
    role: &str,
    key_id: &str,
    payload: &[u8],
) -> Result<MetadataSigningRequest> {
    let value = serde_json::to_value(signed)?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .context("catalog metadata lacks a nonzero integer version")?;
    Ok(MetadataSigningRequest {
        registry: context.registry.to_string(),
        release: context.release.to_string(),
        role: role.to_string(),
        version,
        key_id: key_id.to_string(),
        payload: payload.to_vec(),
    })
}
