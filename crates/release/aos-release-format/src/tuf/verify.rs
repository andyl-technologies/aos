//! Offline verification of TUF root, snapshot, delegated targets, and immutable sets.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use serde::Serialize;

use crate::crypto::decode_trusted_ed25519_key_base64;
use crate::digest::Sha256Digest;
use crate::plan::ReleaseClass;
use crate::registry::{
    RegistryPolicy, RegistryTier, builtin_registry_policy, registry_policy_with_tier,
    validate_registry_identity,
};
use crate::signing::{
    SigningContext, SigningOperation, TrustedEd25519Key, validate_trusted_ed25519_keys,
    verify_ed25519_response,
};
use crate::validation::{parse_utc_rfc3339, require_strictly_sorted_unique};

use super::metadata::{
    DelegatedTargetsMetadataV1, ImmutableTufSetV1, RootMetadataV1, SnapshotMetadataV1,
    TUF_DELEGATED_TARGETS_V1, TUF_ROOT_V1, TUF_SNAPSHOT_V1, TUF_SPEC_VERSION, TUF_TARGETS_V1,
    TUF_TIMESTAMP_V1, TargetsMetadataV1, TimestampMetadataV1, TufEnvelopeV1, TufReleaseExpectation,
    TufRole, TufRolePolicyV1, TufRootTrust, metadata_description,
};

/// Verifies an independently bootstrapped root envelope and optional rotation.
///
/// Plan-free verification enforces production TUF quorum on built-in
/// production registries (`andyl/main`). Callers that hold a `ReleasePlan`
/// should prefer [`verify_root_envelope_with_tier`] so self-hosted
/// `production`-tier registries enforce the same quorum.
///
/// # Errors
///
/// Returns an error for malformed or expired root metadata, weak or collapsed
/// role policy, failed bootstrap/new-root thresholds, or an invalid rotation.
pub fn verify_root_envelope(
    root: &TufEnvelopeV1<RootMetadataV1>,
    trust: &TufRootTrust<'_>,
    previous_root: Option<&TufEnvelopeV1<RootMetadataV1>>,
    now: std::time::SystemTime,
) -> Result<()> {
    verify_root_envelope_with_tier(root, trust, previous_root, now, None)
}

/// Verifies an independently bootstrapped root envelope with an explicit
/// registry tier for self-hosted `<org>/<registry>` quorum enforcement.
///
/// # Errors
///
/// Returns an error for any failure reported by [`verify_root_envelope`], or
/// when `explicit_tier` conflicts with a built-in registry's fixed tier or
/// demands production quorum that the root role policy does not satisfy.
pub fn verify_root_envelope_with_tier(
    root: &TufEnvelopeV1<RootMetadataV1>,
    trust: &TufRootTrust<'_>,
    previous_root: Option<&TufEnvelopeV1<RootMetadataV1>>,
    now: std::time::SystemTime,
    explicit_tier: Option<RegistryTier>,
) -> Result<()> {
    validate_root_with_tier(&root.signed, explicit_tier)?;
    verify_root(root, trust, previous_root, now)
}

/// Verifies a snapshot envelope against the role policy in a trusted root.
///
/// This establishes snapshot authority and expiry. A caller verifying a full
/// immutable set must additionally compare every described predecessor via
/// [`verify_immutable_set`].
///
/// # Errors
///
/// Returns an error for malformed root/snapshot metadata, expiry, an invalid
/// role signature threshold, or a public verification-identity mismatch.
pub fn verify_snapshot_envelope(
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
    root: &RootMetadataV1,
    now: std::time::SystemTime,
) -> Result<()> {
    verify_snapshot_envelope_with_tier(snapshot, root, now, None)
}

/// Verifies a snapshot envelope against a trusted root with an explicit
/// registry tier for self-hosted `<org>/<registry>` quorum enforcement.
///
/// # Errors
///
/// Returns an error for any failure reported by [`verify_snapshot_envelope`]
/// or a tier/quorum mismatch on the trusted root.
pub fn verify_snapshot_envelope_with_tier(
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
    root: &RootMetadataV1,
    now: std::time::SystemTime,
    explicit_tier: Option<RegistryTier>,
) -> Result<()> {
    validate_root_with_tier(root, explicit_tier)?;
    if snapshot.signed.registry != root.registry {
        bail!("TUF snapshot registry differs from its trusted root");
    }
    let keys = root_keys(root)?;
    let policies = root_policies(root)?;
    verify_envelope(snapshot, policy(&policies, TufRole::Snapshot)?, &keys, now)?;
    verify_declared_identities(snapshot, root)
}

pub(super) trait SignedMetadata {
    fn role(&self) -> TufRole;
    fn version(&self) -> u64;
    fn expires(&self) -> &str;
    fn registry(&self) -> &str;
    fn schema(&self) -> &str;
    fn expected_schema(&self) -> &'static str;
    fn spec_version(&self) -> &str;
}

macro_rules! impl_signed_metadata {
    ($type:ty, $role:expr, $schema:expr) => {
        impl SignedMetadata for $type {
            fn role(&self) -> TufRole {
                $role
            }
            fn version(&self) -> u64 {
                self.version
            }
            fn expires(&self) -> &str {
                &self.expires
            }
            fn registry(&self) -> &str {
                &self.registry
            }
            fn schema(&self) -> &str {
                &self.schema_version
            }
            fn expected_schema(&self) -> &'static str {
                $schema
            }
            fn spec_version(&self) -> &str {
                &self.spec_version
            }
        }
    };
}

impl_signed_metadata!(RootMetadataV1, TufRole::Root, TUF_ROOT_V1);
impl_signed_metadata!(TargetsMetadataV1, TufRole::Targets, TUF_TARGETS_V1);
impl SignedMetadata for DelegatedTargetsMetadataV1 {
    fn role(&self) -> TufRole {
        self.role
    }
    fn version(&self) -> u64 {
        self.version
    }
    fn expires(&self) -> &str {
        &self.expires
    }
    fn registry(&self) -> &str {
        &self.registry
    }
    fn schema(&self) -> &str {
        &self.schema_version
    }
    fn expected_schema(&self) -> &'static str {
        TUF_DELEGATED_TARGETS_V1
    }
    fn spec_version(&self) -> &str {
        &self.spec_version
    }
}
impl_signed_metadata!(SnapshotMetadataV1, TufRole::Snapshot, TUF_SNAPSHOT_V1);
impl_signed_metadata!(TimestampMetadataV1, TufRole::Timestamp, TUF_TIMESTAMP_V1);

/// Verifies an immutable role-separated metadata set and its release target.
///
/// Plan-free verification enforces production TUF quorum on built-in
/// production registries (`andyl/main`). Callers that hold a `ReleasePlan`
/// should prefer [`verify_immutable_set_with_tier`] so self-hosted
/// `production`-tier registries enforce the same quorum.
///
/// # Errors
///
/// Returns an error for root bootstrap or rotation failure, collapsed role
/// keys, wrong thresholds, expiry, rollback, invalid delegation, signature
/// failure, snapshot mismatch, or release-manifest identity drift.
pub fn verify_immutable_set(
    set: &ImmutableTufSetV1,
    trust: &TufRootTrust<'_>,
    previous_root: Option<&TufEnvelopeV1<RootMetadataV1>>,
    now: std::time::SystemTime,
    expected: &TufReleaseExpectation<'_>,
) -> Result<()> {
    verify_immutable_set_with_tier(set, trust, previous_root, now, expected, None)
}

/// Verifies an immutable role-separated metadata set with an explicit registry
/// tier for self-hosted `<org>/<registry>` quorum enforcement.
///
/// # Errors
///
/// Returns an error for any failure reported by [`verify_immutable_set`], or
/// when `explicit_tier` conflicts with a built-in registry's fixed tier or
/// demands production quorum that the root role policy does not satisfy.
pub fn verify_immutable_set_with_tier(
    set: &ImmutableTufSetV1,
    trust: &TufRootTrust<'_>,
    previous_root: Option<&TufEnvelopeV1<RootMetadataV1>>,
    now: std::time::SystemTime,
    expected: &TufReleaseExpectation<'_>,
    explicit_tier: Option<RegistryTier>,
) -> Result<()> {
    validate_root_with_tier(&set.root.signed, explicit_tier)?;
    if set.root.signed.registry != expected.registry {
        bail!("immutable TUF registry does not match the release plan");
    }
    if set.targets.signed.registry != set.root.signed.registry
        || set.delegated.signed.registry != set.root.signed.registry
        || set.snapshot.signed.registry != set.root.signed.registry
    {
        bail!("immutable TUF metadata crosses registry trust domains");
    }
    verify_root(&set.root, trust, previous_root, now)?;
    let keys = root_keys(&set.root.signed)?;
    let policies = root_policies(&set.root.signed)?;

    validate_targets(&set.targets.signed)?;
    verify_envelope(
        &set.targets,
        policy(&policies, TufRole::Targets)?,
        &keys,
        now,
    )?;
    verify_declared_identities(&set.targets, &set.root.signed)?;
    validate_delegated(
        &set.delegated.signed,
        expected.release_id,
        expected.release_class,
        expected.manifest_digest,
    )?;
    verify_envelope(
        &set.delegated,
        policy(&policies, TufRole::for_release(expected.release_class))?,
        &keys,
        now,
    )?;
    verify_declared_identities(&set.delegated, &set.root.signed)?;
    verify_envelope(
        &set.snapshot,
        policy(&policies, TufRole::Snapshot)?,
        &keys,
        now,
    )?;
    verify_declared_identities(&set.snapshot, &set.root.signed)?;
    validate_snapshot(set)?;
    Ok(())
}

pub(super) fn validate_root(root: &RootMetadataV1) -> Result<()> {
    validate_root_with_tier(root, None)
}

pub(super) fn validate_root_with_tier(
    root: &RootMetadataV1,
    explicit_tier: Option<RegistryTier>,
) -> Result<()> {
    validate_common(root, TUF_ROOT_V1)?;
    if !root.consistent_snapshot {
        bail!("TUF root must require consistent snapshots");
    }
    // When an explicit tier is supplied (from the frozen ReleasePlan), resolve
    // full registry policy so self-hosted `production`-tier registries enforce
    // the exact same production TUF root quorum (`(3, 2)` for root/targets/
    // stable, `(2, 1)` for candidate) as `andyl/main`. Plan-free verification
    // enforces production quorum on built-in `andyl/main` and base `(1, 1)`
    // role separation on non-built-in slugs until bound to a plan.
    let production_assurance = match explicit_tier {
        Some(tier) => {
            registry_policy_with_tier(&root.registry, Some(tier))?.requires_production_assurance()
        }
        None => builtin_registry_policy(&root.registry)?
            .is_some_and(RegistryPolicy::requires_production_assurance),
    };
    let keys = root_keys(root)?;
    let policies = root_policies(root)?;
    if policies.len() != 7 {
        bail!("TUF root must define every independent role exactly once");
    }
    let mut assigned = BTreeSet::new();
    for role in [
        TufRole::Root,
        TufRole::Targets,
        TufRole::Stable,
        TufRole::Candidate,
        TufRole::Edge,
        TufRole::Snapshot,
        TufRole::Timestamp,
    ] {
        let role_policy = policy(&policies, role)?;
        if role_policy.threshold == 0
            || usize::from(role_policy.threshold) > role_policy.key_ids.len()
            || role_policy.key_ids.is_empty()
        {
            bail!("TUF role has an unattainable threshold");
        }
        let (minimum_keys, minimum_threshold) = match (production_assurance, role) {
            (true, TufRole::Root | TufRole::Targets | TufRole::Stable) => (3, 2),
            (true, TufRole::Candidate) => (2, 1),
            _ => (1, 1),
        };
        if role_policy.key_ids.len() < minimum_keys || role_policy.threshold < minimum_threshold {
            bail!("TUF role is weaker than the registry assurance policy");
        }
        for key_id in &role_policy.key_ids {
            if !keys.contains_key(key_id.as_str()) {
                bail!("TUF role references an unknown key");
            }
            if !assigned.insert(key_id) {
                bail!("TUF signing key is collapsed across independent roles");
            }
        }
    }
    Ok(())
}

pub(super) fn validate_targets(targets: &TargetsMetadataV1) -> Result<()> {
    validate_common(targets, TUF_TARGETS_V1)?;
    let expected = [
        (TufRole::Stable, "releases/stable/"),
        (TufRole::Candidate, "releases/candidate/"),
        (TufRole::Edge, "releases/edge/"),
    ];
    if targets.delegations.len() != expected.len()
        || targets
            .delegations
            .iter()
            .zip(expected)
            .any(|(found, (role, prefix))| {
                found.role != role || found.path_prefix != prefix || !found.terminating
            })
    {
        bail!("TUF targets delegations are not canonical and disjoint");
    }
    Ok(())
}

pub(super) fn validate_delegated(
    delegated: &DelegatedTargetsMetadataV1,
    release_id: &str,
    release_class: ReleaseClass,
    manifest_digest: Sha256Digest,
) -> Result<()> {
    validate_common(delegated, TUF_DELEGATED_TARGETS_V1)?;
    let role = TufRole::for_release(release_class);
    if delegated.role != role || delegated.targets.is_empty() {
        bail!("delegated TUF role does not authorize this release class");
    }
    let prefix = format!("releases/{}/", role.as_str());
    if delegated
        .targets
        .windows(2)
        .any(|pair| pair[0].path >= pair[1].path)
    {
        bail!("delegated TUF targets must be unique and sorted");
    }
    let matches = delegated
        .targets
        .iter()
        .filter(|target| {
            target.release_id == release_id
                && target.release_class == release_class
                && target.manifest_digest == manifest_digest
        })
        .count();
    if matches != 1
        || delegated.targets.iter().any(|target| {
            !target.path.starts_with(&prefix)
                || target.path.contains("/../")
                || target.path.ends_with('/')
                || target.length == 0
                || target.record.as_ref().is_some_and(|record| {
                    !record.path.starts_with(&prefix)
                        || record.path.contains("/../")
                        || record.path == target.path
                        || record.length == 0
                })
        })
    {
        bail!("delegated TUF targets do not contain one exact authorized release");
    }
    Ok(())
}

pub(super) fn validate_snapshot(set: &ImmutableTufSetV1) -> Result<()> {
    validate_common(&set.snapshot.signed, TUF_SNAPSHOT_V1)?;
    let expected = vec![
        metadata_description(
            format!("{}.root.json", set.root.signed.version),
            set.root.signed.version,
            &set.root,
        )?,
        metadata_description(
            format!("{}.targets.json", set.targets.signed.version),
            set.targets.signed.version,
            &set.targets,
        )?,
        metadata_description(
            format!(
                "{}.{}.json",
                set.delegated.signed.version,
                set.delegated.signed.role.as_str()
            ),
            set.delegated.signed.version,
            &set.delegated,
        )?,
    ];
    if set.snapshot.signed.metadata != expected {
        bail!("TUF snapshot does not bind the exact immutable metadata set");
    }
    Ok(())
}

pub(super) fn verify_root(
    root: &TufEnvelopeV1<RootMetadataV1>,
    trust: &TufRootTrust<'_>,
    previous: Option<&TufEnvelopeV1<RootMetadataV1>>,
    now: std::time::SystemTime,
) -> Result<()> {
    if trust.threshold == 0 || usize::from(trust.threshold) > trust.keys.len() {
        bail!("TUF root bootstrap threshold is unattainable");
    }
    verify_with_keys(root, trust.keys, trust.threshold, now)?;
    if let Some(previous) = previous {
        validate_root(&previous.signed)?;
        if root.signed.registry != previous.signed.registry {
            bail!("TUF root rotation cannot change registry identity");
        }
        if root.signed.version != previous.signed.version.saturating_add(1) {
            bail!("TUF root rotation must increase the version by exactly one");
        }
        let old_keys = root_keys(&previous.signed)?;
        let old_policies = root_policies(&previous.signed)?;
        verify_envelope(root, policy(&old_policies, TufRole::Root)?, &old_keys, now)?;
    }
    let new_keys = root_keys(&root.signed)?;
    let new_policies = root_policies(&root.signed)?;
    verify_envelope(root, policy(&new_policies, TufRole::Root)?, &new_keys, now)?;
    verify_declared_identities(root, &root.signed)
}

pub(super) fn verify_envelope<T: SignedMetadata + Serialize>(
    envelope: &TufEnvelopeV1<T>,
    role_policy: &TufRolePolicyV1,
    keys: &BTreeMap<&str, TrustedEd25519Key>,
    now: std::time::SystemTime,
) -> Result<()> {
    validate_common(&envelope.signed, envelope.signed.expected_schema())?;
    if role_policy.role != envelope.signed.role() {
        bail!("TUF envelope was checked against the wrong role policy");
    }
    let selected = role_policy
        .key_ids
        .iter()
        .filter_map(|key_id| keys.get(key_id.as_str()).cloned())
        .collect::<Vec<_>>();
    verify_with_keys(envelope, &selected, role_policy.threshold, now)
}

pub(super) fn verify_with_keys<T: SignedMetadata + Serialize>(
    envelope: &TufEnvelopeV1<T>,
    trusted_keys: &[TrustedEd25519Key],
    threshold: u16,
    now: std::time::SystemTime,
) -> Result<()> {
    validate_trusted_ed25519_keys(trusted_keys)?;
    validate_common(&envelope.signed, envelope.signed.expected_schema())?;
    require_not_expired(envelope.signed.expires(), now)?;
    let payload_digest = Sha256Digest::of_canonical(
        &format!("aos.release.tuf-{}/v1", envelope.signed.role().as_str()),
        &envelope.signed,
    )?;
    let trusted = trusted_keys
        .iter()
        .map(|key| (key.key_id.as_str(), key))
        .collect::<BTreeMap<_, _>>();
    let mut accepted = BTreeSet::new();
    for signature in &envelope.signatures {
        let request = &signature.request;
        if request.role != envelope.signed.role().signer_role()
            || request.operation != SigningOperation::SignPayload
            || request.payload_digest != payload_digest
            || !matches!(
                &request.context,
                SigningContext::Tuf { metadata_role, metadata_version }
                    if metadata_role == envelope.signed.role().as_str()
                        && *metadata_version == envelope.signed.version()
            )
        {
            bail!("TUF signature request is outside its metadata role");
        }
        let Some(key) = trusted.get(request.key_id.as_str()) else {
            continue;
        };
        if !accepted.insert(request.key_id.as_str()) {
            bail!("TUF envelope repeats an authorized signing key");
        }
        verify_ed25519_response(request, &signature.response, key)?;
        if signature.response.verification_material_digest != Sha256Digest::of_bytes(key.public_key)
        {
            bail!("TUF signature returned the wrong public verification material");
        }
    }
    if accepted.len() < usize::from(threshold) {
        bail!("TUF role signature threshold is not satisfied");
    }
    Ok(())
}

pub(super) fn verify_declared_identities<T>(
    envelope: &TufEnvelopeV1<T>,
    root: &RootMetadataV1,
) -> Result<()> {
    let identities = root
        .keys
        .iter()
        .map(|key| (key.key_id.as_str(), key.verification_identity.as_str()))
        .collect::<BTreeMap<_, _>>();
    for signature in &envelope.signatures {
        if let Some(expected) = identities.get(signature.request.key_id.as_str())
            && signature.response.verification_identity != *expected
        {
            bail!("TUF signature verification identity differs from root metadata");
        }
    }
    Ok(())
}

pub(super) fn validate_common(metadata: &impl SignedMetadata, schema: &str) -> Result<()> {
    if metadata.schema() != schema
        || metadata.spec_version() != TUF_SPEC_VERSION
        || metadata.version() == 0
    {
        bail!("invalid TUF metadata identity");
    }
    validate_registry_identity(metadata.registry())?;
    Ok(())
}

pub(super) fn root_keys(root: &RootMetadataV1) -> Result<BTreeMap<&str, TrustedEd25519Key>> {
    require_strictly_sorted_unique(&root.keys, |key| key.key_id.as_str(), "TUF root keys")?;
    let keys = root
        .keys
        .iter()
        .map(|key| {
            let trusted = decode_trusted_ed25519_key_base64(
                key.key_id.clone(),
                &key.public_key_base64,
                "TUF Ed25519 key",
            )?;
            Ok((key.key_id.as_str(), trusted))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let trusted = keys.values().cloned().collect::<Vec<_>>();
    validate_trusted_ed25519_keys(&trusted)?;
    Ok(keys)
}

pub(super) fn root_policies(root: &RootMetadataV1) -> Result<BTreeMap<TufRole, &TufRolePolicyV1>> {
    require_strictly_sorted_unique(&root.roles, |value| value.role, "TUF root role policies")?;
    Ok(root.roles.iter().map(|value| (value.role, value)).collect())
}

pub(super) fn policy<'a>(
    policies: &'a BTreeMap<TufRole, &'a TufRolePolicyV1>,
    role: TufRole,
) -> Result<&'a TufRolePolicyV1> {
    policies
        .get(&role)
        .copied()
        .with_context(|| format!("TUF root lacks the {} role", role.as_str()))
}

pub(super) fn parse_utc(value: &str, label: &str) -> Result<std::time::SystemTime> {
    parse_utc_rfc3339(value, label)
}

pub(super) fn require_valid_expiry(value: &str) -> Result<()> {
    let _ = parse_utc(value, "TUF expiry")?;
    Ok(())
}

pub(super) fn require_not_expired(value: &str, now: std::time::SystemTime) -> Result<()> {
    let expiry = parse_utc_rfc3339(value, "TUF expiry")?;
    if expiry <= now {
        bail!("TUF metadata is expired");
    }
    Ok(())
}
