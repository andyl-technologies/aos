//! Structural validation for immutable update plans and verification intents.
//!
//! Enforces strict ordering, HTTPS-only source and verification URLs,
//! dependency-ordered artifact intents, and quick-to-final gate inclusion.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use url::Url;

use super::gates::validate_gates;
use super::{PackageUpdatePlanV1, PackageUpdateUnitPlan, SourceVerificationIntent};
use crate::PACKAGE_UPDATE_PLAN_V1;
use crate::identity::UnitId;
use crate::inventory::{
    ArtifactInput, validate_keyring_path, validate_owner, validate_sshsig_namespace,
    validate_trusted_ed25519_keys,
};

pub(super) fn validate_plan(plan: &PackageUpdatePlanV1) -> Result<()> {
    if plan.schema != PACKAGE_UPDATE_PLAN_V1 {
        bail!("unsupported package update plan schema");
    }
    plan.base_commit.validate()?;
    plan.base_tree.validate()?;
    if plan.base_commit.algorithm != plan.base_tree.algorithm {
        bail!("plan base commit and tree use different object formats");
    }
    if plan.units.is_empty()
        || plan.units.len() > 32
        || plan.expires_at_unix <= plan.created_at_unix
        || (plan.units.len() == 1 && plan.cohort.is_some())
        || (plan.units.len() > 1 && plan.cohort.is_none())
    {
        bail!("plan version or lifetime is invalid");
    }
    let mut fields = BTreeSet::new();
    let mut unit_ids = BTreeSet::new();
    let mut previous = None;
    for unit in &plan.units {
        if !unit_ids.insert(&unit.unit_id)
            || previous.is_some_and(|prior: &UnitId| prior >= &unit.unit_id)
            || unit.component_targets.is_empty()
            || unit.component_targets.len() > 64
            || unit.current_package_version.is_empty()
            || unit.target_package_version.is_empty()
        {
            bail!("plan unit set or version vector is invalid");
        }
        previous = Some(&unit.unit_id);
        validate_unit_plan(unit, &mut fields)?;
    }
    validate_gates(&plan.quick_gates, "quick")?;
    validate_gates(&plan.final_gates, "final")?;
    let final_ids = plan
        .final_gates
        .iter()
        .map(|gate| gate.id.as_str())
        .collect::<BTreeSet<_>>();
    if plan
        .quick_gates
        .iter()
        .any(|gate| !final_ids.contains(gate.id.as_str()))
    {
        bail!("final gate plan does not contain every quick gate");
    }
    if let Some(reason) = &plan.expedite_reason
        && (reason.trim().is_empty()
            || reason.len() > 1024
            || reason
                .bytes()
                .any(|byte| byte == 0 || byte.is_ascii_control()))
    {
        bail!("plan expedite reason is empty, oversized, or contains control characters");
    }
    Ok(())
}

fn validate_unit_plan(
    unit: &PackageUpdateUnitPlan,
    fields: &mut BTreeSet<(UnitId, String, Vec<String>)>,
) -> Result<()> {
    if unit.repair_scope.len() > 64
        || unit.repair_scope.windows(2).any(|pair| pair[0] >= pair[1])
        || unit.repair_scope.iter().any(|field| {
            field.is_empty()
                || field.len() > 128
                || !field.bytes().enumerate().all(|(index, byte)| {
                    byte == b'_'
                        || byte == b'-'
                        || byte.is_ascii_alphabetic()
                        || (index > 0 && byte.is_ascii_digit())
                })
        })
    {
        bail!("plan contains an invalid repair scope");
    }
    for mutation in &unit.semantic_mutations {
        validate_owner(&mutation.owner)?;
        if mutation.field_path.is_empty()
            || mutation.field_path.len() > 12
            || mutation.expected == mutation.replacement
            || !fields.insert((
                unit.unit_id.clone(),
                mutation.owner.clone(),
                mutation.field_path.clone(),
            ))
        {
            bail!("plan contains invalid or duplicate semantic mutation");
        }
    }
    if unit.sources.len() > 128 {
        bail!("plan source set is oversized");
    }
    for source in &unit.sources {
        if source.urls.is_empty()
            || source.urls.len() > 16
            || source.upstream_id.is_empty()
            || source.upstream_id.len() > 512
        {
            bail!("plan source URL set is empty or oversized");
        }
        for value in &source.urls {
            let url = Url::parse(value).context("parsing planned source URL")?;
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                bail!("planned source URL is unsafe");
            }
        }
        for host in &source.allowed_redirect_hosts {
            if host.is_empty()
                || host.len() > 253
                || host.starts_with('.')
                || host.ends_with('.')
                || !host.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'.')
                })
            {
                bail!("planned redirect host is invalid");
            }
        }
        if let Some(verification) = &source.verification {
            validate_verification_intent(verification, &unit.unit_id)?;
        }
    }
    if unit.artifacts.len() > 128 {
        bail!("plan artifact set is oversized");
    }
    let mut artifact_ids = BTreeSet::new();
    for artifact in &unit.artifacts {
        if !artifact_ids.insert(&artifact.slot)
            || artifact.inputs.is_empty()
            || !artifact.expected_hash.starts_with("sha256-")
            || !artifact.expected_derivation.starts_with("/nix/store/")
            || !artifact.expected_derivation.ends_with(".drv")
        {
            bail!("plan contains an invalid or duplicate artifact intent");
        }
        for input in &artifact.inputs {
            if let ArtifactInput::Artifact {
                artifact: dependency,
            } = input
                && !artifact_ids.contains(dependency)
            {
                bail!("plan artifacts are not ordered by their dependency graph");
            }
        }
    }
    Ok(())
}

fn validate_https_url_list(urls: &[String], label: &str) -> Result<()> {
    if urls.is_empty() || urls.len() > 16 {
        bail!("planned {label} URL set is empty or oversized");
    }
    for value in urls {
        let url = Url::parse(value).with_context(|| format!("parsing planned {label} URL"))?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            bail!("planned {label} URL is unsafe");
        }
    }
    Ok(())
}

pub(super) fn validate_artifact_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 512
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("planned verification artifactName is invalid: {name:?}");
    }
    Ok(())
}

pub(super) fn validate_verification_intent(
    intent: &SourceVerificationIntent,
    unit_id: &UnitId,
) -> Result<()> {
    match intent {
        SourceVerificationIntent::DetachedSshsig {
            signature_urls,
            namespace,
            trusted_keys,
        } => {
            validate_https_url_list(signature_urls, "signature")?;
            validate_sshsig_namespace(namespace, unit_id)?;
            validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
        }
        SourceVerificationIntent::DetachedEd25519 {
            signature_urls,
            trusted_keys,
        } => {
            validate_https_url_list(signature_urls, "signature")?;
            validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
        }
        SourceVerificationIntent::DetachedOpenpgp {
            signature_urls,
            keyring_path,
        } => {
            validate_https_url_list(signature_urls, "signature")?;
            validate_keyring_path(keyring_path, unit_id)?;
        }
        SourceVerificationIntent::SignedSha256Sums {
            manifest_urls,
            signature_urls,
            signature_format,
            namespace,
            trusted_keys,
            keyring_path,
            artifact_name,
        } => {
            validate_https_url_list(manifest_urls, "manifest")?;
            validate_https_url_list(signature_urls, "signature")?;
            signature_format.validate_manifest_auth(
                namespace.as_deref(),
                trusted_keys,
                keyring_path.as_deref(),
                unit_id,
            )?;
            if let Some(name) = artifact_name {
                validate_artifact_name(name)?;
            }
        }
    }
    Ok(())
}
