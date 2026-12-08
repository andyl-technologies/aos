//! TUF role key resolution, root/plan policy verification, and threshold checks.
//!
//! Ensures every TUF role in root metadata matches the frozen release plan's
//! key IDs and threshold, and verifies operator-supplied public key files
//! against the signed root before signing or share aggregation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_release_format::plan::ReleasePlan;
use aos_release_format::signing::{SignerRequirement, TrustedEd25519Key};
use aos_release_format::tuf::{RootMetadataV1, TufRole, TufRolePolicyV1};
use base64::Engine as _;

use crate::capture;

/// Requires one root role to retain its exact frozen release signer policy.
///
/// # Errors
///
/// Returns an error for a missing role or different key IDs or threshold.
pub(in crate) fn require_policy_match(
    root: &RootMetadataV1,
    plan: &ReleasePlan,
    role: TufRole,
) -> Result<()> {
    let policy = root_policy(root, role)?;
    let requirement = plan_requirement(plan, role)?;
    let mut root_ids = policy.key_ids.clone();
    let mut plan_ids = requirement.key_ids.clone();
    root_ids.sort();
    plan_ids.sort();
    if root_ids != plan_ids || policy.threshold != requirement.threshold {
        bail!(
            "release plan and TUF root {} policies differ",
            role.as_str()
        );
    }
    Ok(())
}

pub(super) fn role_keys(
    root: &RootMetadataV1,
    plan: &ReleasePlan,
    role: TufRole,
    specifications: &[String],
) -> Result<Vec<(TrustedEd25519Key, String, String)>> {
    let policy = root_policy(root, role)?;
    let requirement = plan_requirement(plan, role)?;
    require_policy_match(root, plan, role)?;
    if specifications.len() != usize::from(policy.threshold) {
        bail!(
            "TUF {} signing requires exactly its threshold",
            role.as_str()
        );
    }
    let paths = parse_key_paths(specifications)?;
    let mut keys = Vec::with_capacity(paths.len());
    for (key_id, path) in paths {
        if !policy.key_ids.contains(&key_id) {
            bail!(
                "TUF {} signing key is outside its role policy",
                role.as_str()
            );
        }
        let declared = root
            .keys
            .iter()
            .find(|key| key.key_id == key_id)
            .context("TUF role references an absent root key")?;
        let declared_bytes =
            base64::engine::general_purpose::STANDARD.decode(&declared.public_key_base64)?;
        let trusted = TrustedEd25519Key::from_encoded(
            key_id,
            &capture::control_file(&path, "TUF role public key")?,
        )?;
        if trusted.public_key.as_slice() != declared_bytes {
            bail!("TUF role public key differs from trusted root metadata");
        }
        keys.push((
            trusted,
            declared.verification_identity.clone(),
            requirement.provider_revision.clone(),
        ));
    }
    Ok(keys)
}

pub(super) fn resolve_multiparty_role_keys(
    root: &RootMetadataV1,
    plan: &ReleasePlan,
    role: TufRole,
    specifications: &[String],
    allow_root_fallback: bool,
) -> Result<(Vec<TrustedEd25519Key>, BTreeMap<String, String>)> {
    let policy = root_policy(root, role)?;
    let _ = plan_requirement(plan, role)?;

    if specifications.is_empty() && allow_root_fallback {
        let mut trusted = Vec::with_capacity(policy.key_ids.len());
        let mut identities = BTreeMap::new();
        for key_id in &policy.key_ids {
            let declared = root
                .keys
                .iter()
                .find(|key| key.key_id == *key_id)
                .context("TUF role references an absent root key")?;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(&declared.public_key_base64)
                .context("decoding root TUF public key")?;
            trusted.push(TrustedEd25519Key::from_encoded(key_id.clone(), &raw)?);
            identities.insert(key_id.clone(), declared.verification_identity.clone());
        }
        return Ok((trusted, identities));
    }

    if specifications.len() < usize::from(policy.threshold)
        || specifications.len() > policy.key_ids.len()
    {
        bail!(
            "TUF {} multi-party verification requires between {} and {} key specifications",
            role.as_str(),
            policy.threshold,
            policy.key_ids.len()
        );
    }

    let paths = parse_key_paths(specifications)?;
    let mut trusted = Vec::with_capacity(paths.len());
    let mut identities = BTreeMap::new();
    for (key_id, path) in paths {
        if !policy.key_ids.contains(&key_id) {
            bail!(
                "TUF {} signing key is outside its role policy",
                role.as_str()
            );
        }
        let declared = root
            .keys
            .iter()
            .find(|key| key.key_id == key_id)
            .context("TUF role references an absent root key")?;
        let declared_bytes =
            base64::engine::general_purpose::STANDARD.decode(&declared.public_key_base64)?;
        let key = TrustedEd25519Key::from_encoded(
            key_id.clone(),
            &capture::control_file(&path, "TUF role public key")?,
        )?;
        if key.public_key.as_slice() != declared_bytes {
            bail!("TUF role public key differs from trusted root metadata");
        }
        trusted.push(key);
        identities.insert(key_id, declared.verification_identity.clone());
    }
    Ok((trusted, identities))
}

pub(super) fn root_policy(root: &RootMetadataV1, role: TufRole) -> Result<&TufRolePolicyV1> {
    root.roles
        .iter()
        .find(|policy| policy.role == role)
        .with_context(|| format!("TUF root lacks {} policy", role.as_str()))
}

pub(super) fn plan_requirement(plan: &ReleasePlan, role: TufRole) -> Result<&SignerRequirement> {
    plan.signers
        .iter()
        .find(|requirement| requirement.role == role.signer_role())
        .with_context(|| format!("release plan lacks {} signer policy", role.as_str()))
}

pub(super) fn parse_key_paths(values: &[String]) -> Result<BTreeMap<String, PathBuf>> {
    let mut paths = BTreeMap::new();
    for value in values {
        let (key_id, path) = value
            .split_once('=')
            .context("TUF key specification must use KEY_ID=PATH")?;
        if key_id.is_empty()
            || path.is_empty()
            || paths
                .insert(key_id.to_string(), PathBuf::from(path))
                .is_some()
        {
            bail!("TUF key specifications require unique nonempty ids and paths");
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use aos_release_format::digest::Sha256Digest;
    use aos_release_format::plan::{ReleaseClass, ReleasePlan, RetentionPolicy, SourceIdentity};
    use aos_release_format::registry::EXPERIMENTAL_REGISTRY;
    use aos_release_format::tuf::{TUF_ROOT_V1, TUF_SPEC_VERSION, TufKeyV1};

    use super::*;
    use crate::tuf::parse_utc;
    use crate::tuf::signing::metadata_version;

    fn make_key_bytes(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    fn write_pub_file(dir: &Path, name: &str, bytes: &[u8; 32]) -> Result<PathBuf> {
        let path = dir.join(name);
        fs::write(&path, bytes)?;
        Ok(path)
    }

    fn sample_root_and_plan()
    -> Result<(RootMetadataV1, ReleasePlan, [u8; 32], [u8; 32], [u8; 32])> {
        let k1 = make_key_bytes(0x11);
        let k2 = make_key_bytes(0x22);
        let k3 = make_key_bytes(0x33);
        let b64 = |b: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(b);

        let root = RootMetadataV1 {
            schema_version: TUF_ROOT_V1.to_owned(),
            spec_version: TUF_SPEC_VERSION.to_owned(),
            registry: EXPERIMENTAL_REGISTRY.to_owned(),
            version: 1,
            expires: "2030-01-01T00:00:00Z".to_owned(),
            consistent_snapshot: true,
            keys: vec![
                TufKeyV1 {
                    key_id: "targets-1".to_owned(),
                    public_key_base64: b64(&k1),
                    verification_identity: "targets-1@aos".to_owned(),
                },
                TufKeyV1 {
                    key_id: "targets-2".to_owned(),
                    public_key_base64: b64(&k2),
                    verification_identity: "targets-2@aos".to_owned(),
                },
                TufKeyV1 {
                    key_id: "targets-3".to_owned(),
                    public_key_base64: b64(&k3),
                    verification_identity: "targets-3@aos".to_owned(),
                },
            ],
            roles: vec![TufRolePolicyV1 {
                role: TufRole::Targets,
                threshold: 2,
                key_ids: vec![
                    "targets-1".to_owned(),
                    "targets-2".to_owned(),
                    "targets-3".to_owned(),
                ],
            }],
        };

        let contract = crate::workflow::testing::contract()?;
        let plan = ReleasePlan {
            schema_version: aos_release_format::RELEASE_PLAN.to_owned(),
            qualification: contract,
            qualification_predecessor: None,
            release_id: "release-2026.9.0".to_owned(),
            version: "2026.9.0".to_owned(),
            release_class: ReleaseClass::Edge,
            registry: EXPERIMENTAL_REGISTRY.to_owned(),
            registry_base_commit: "0".repeat(64),
            registry_base_generation: 1,
            source: SourceIdentity {
                commit: "a".repeat(40),
                tree_digest: Sha256Digest::of_bytes("tree"),
                protected_branch: "master".to_owned(),
                source_tag: "release/2026.9.0".to_owned(),
                contributor_authorization_digest: Sha256Digest::of_bytes("auth"),
            },
            packages: Vec::new(),
            images: Vec::new(),
            signers: vec![SignerRequirement {
                role: TufRole::Targets.signer_role(),
                threshold: 2,
                key_ids: vec![
                    "targets-3".to_owned(),
                    "targets-1".to_owned(),
                    "targets-2".to_owned(),
                ],
                provider_revision: "rev-1".to_owned(),
            }],
            surfaces: Vec::new(),
            destinations: Vec::new(),
            change_scope: None,
            profile_overrides: Vec::new(),
            retention: RetentionPolicy {
                policy_id: "retention".to_owned(),
                policy_digest: Sha256Digest::of_bytes("retention"),
                require_corresponding_source: true,
            },
            public_evidence_policy_digest: Sha256Digest::of_bytes("public-policy"),
            restricted_operator_policy_digest: Sha256Digest::of_bytes("operator-policy"),
        };

        Ok((root, plan, k1, k2, k3))
    }

    #[test]
    fn require_policy_match_accepts_reordered_keys_and_rejects_drift() -> Result<()> {
        let (mut root, plan, _, _, _) = sample_root_and_plan()?;
        require_policy_match(&root, &plan, TufRole::Targets)?;

        // Missing role fails closed.
        assert!(require_policy_match(&root, &plan, TufRole::Snapshot).is_err());

        // Threshold mismatch fails closed.
        root.roles[0].threshold = 1;
        assert!(require_policy_match(&root, &plan, TufRole::Targets).is_err());

        // Key set drift fails closed.
        root.roles[0].threshold = 2;
        root.roles[0].key_ids.pop();
        assert!(require_policy_match(&root, &plan, TufRole::Targets).is_err());
        Ok(())
    }

    #[test]
    fn role_keys_enforces_exact_threshold_and_public_key_match() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (root, plan, k1, k2, k3) = sample_root_and_plan()?;
        let p1 = write_pub_file(dir.path(), "k1.pub", &k1)?;
        let p2 = write_pub_file(dir.path(), "k2.pub", &k2)?;
        let p3 = write_pub_file(dir.path(), "k3.pub", &k3)?;
        let wrong = write_pub_file(dir.path(), "wrong.pub", &[0xff; 32])?;

        // Exact threshold succeeds.
        let resolved = role_keys(
            &root,
            &plan,
            TufRole::Targets,
            &[
                format!("targets-1={}", p1.display()),
                format!("targets-2={}", p2.display()),
            ],
        )?;
        assert_eq!(resolved.len(), 2);

        // Fewer or more than threshold fails closed for local signing.
        assert!(
            role_keys(
                &root,
                &plan,
                TufRole::Targets,
                &[format!("targets-1={}", p1.display())],
            )
            .is_err()
        );
        assert!(
            role_keys(
                &root,
                &plan,
                TufRole::Targets,
                &[
                    format!("targets-1={}", p1.display()),
                    format!("targets-2={}", p2.display()),
                    format!("targets-3={}", p3.display()),
                ],
            )
            .is_err()
        );

        // Public key byte mismatch against root fails closed.
        assert!(
            role_keys(
                &root,
                &plan,
                TufRole::Targets,
                &[
                    format!("targets-1={}", wrong.display()),
                    format!("targets-2={}", p2.display()),
                ],
            )
            .is_err()
        );

        // Key outside role policy fails closed.
        assert!(
            role_keys(
                &root,
                &plan,
                TufRole::Targets,
                &[
                    format!("targets-1={}", p1.display()),
                    format!("rogue={}", p2.display()),
                ],
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn resolve_multiparty_role_keys_handles_root_fallback_and_quorum_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (root, plan, k1, k2, k3) = sample_root_and_plan()?;
        let p1 = write_pub_file(dir.path(), "k1.pub", &k1)?;
        let p2 = write_pub_file(dir.path(), "k2.pub", &k2)?;
        let p3 = write_pub_file(dir.path(), "k3.pub", &k3)?;

        // Empty specs with allow_root_fallback resolves all declared root keys.
        let (fallback_keys, fallback_ids) =
            resolve_multiparty_role_keys(&root, &plan, TufRole::Targets, &[], true)?;
        assert_eq!(fallback_keys.len(), 3);
        assert_eq!(
            fallback_ids.get("targets-2").map(String::as_str),
            Some("targets-2@aos")
        );

        // Empty specs without fallback fails closed.
        assert!(resolve_multiparty_role_keys(&root, &plan, TufRole::Targets, &[], false).is_err());

        // Between threshold (2) and total keys (3) succeeds.
        let (all_three, _) = resolve_multiparty_role_keys(
            &root,
            &plan,
            TufRole::Targets,
            &[
                format!("targets-1={}", p1.display()),
                format!("targets-2={}", p2.display()),
                format!("targets-3={}", p3.display()),
            ],
            false,
        )?;
        assert_eq!(all_three.len(), 3);

        // Below threshold fails closed.
        assert!(
            resolve_multiparty_role_keys(
                &root,
                &plan,
                TufRole::Targets,
                &[format!("targets-1={}", p1.display())],
                false,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn parse_key_paths_utc_and_metadata_version_fail_closed_on_malformed_inputs() -> Result<()> {
        assert!(parse_key_paths(&["no-equals".to_owned()]).is_err());
        assert!(parse_key_paths(&["=path.pub".to_owned()]).is_err());
        assert!(parse_key_paths(&["id=".to_owned()]).is_err());
        assert!(parse_key_paths(&["dup=a.pub".to_owned(), "dup=b.pub".to_owned()]).is_err());

        assert!(parse_utc("2030-01-01T00:00:00Z", "test").is_ok());
        assert!(parse_utc("2030-01-01T00:00:00+00:00", "test").is_err());
        assert!(parse_utc("not-a-timestampZ", "test").is_err());

        assert_eq!(metadata_version(&serde_json::json!({"version": 42}))?, 42);
        assert!(metadata_version(&serde_json::json!({"version": "42"})).is_err());
        assert!(metadata_version(&serde_json::json!({})).is_err());
        Ok(())
    }
}
