//! Read-only Git and Nix evaluation that freezes a canonical release plan.

mod git;
#[cfg(test)]
mod tests;

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::inventory::{DerivationInventoryV1, PackageInventoryV1};
use aos_release_format::manifest::ReleaseManifestV1;
use aos_release_format::plan::{ReleasePlan, ReleasePlanRequest, SourceIdentity};
use aos_release_format::platform::Platform;
use aos_release_format::profile_override::{AcceptedOverride, verify_overrides};
use aos_release_format::qualification::{ChangeScope, QualificationContract};

use crate::options::ReleasePlanArgs;

use super::capture;

pub(super) use git::{BRANCH_PREFIX_ENV, require_planned_source};

/// Evaluates immutable source and package intent and writes one new plan.
pub(super) fn run(args: &ReleasePlanArgs, nix: &NixRunner, printer: &Printer) -> Result<()> {
    let request_bytes = capture::control_file(&args.request, "release plan request")?;
    let mut request: ReleasePlanRequest =
        canonical::from_slice(&request_bytes, "release plan request")?;
    if request.schema_version != aos_release_format::plan::PLAN_REQUEST {
        bail!(
            "release plans require an {} request",
            aos_release_format::plan::PLAN_REQUEST
        );
    }
    for destination in &request.destinations {
        aos_release_format::registry::channel_kind(&destination.channel)?;
    }

    let authorization = capture::control_file(
        &args.contributor_authorization,
        "contributor-authorization evidence",
    )?;
    let authorization_digest = Sha256Digest::of_bytes(&authorization);
    if authorization_digest != request.source.contributor_authorization_digest {
        bail!("contributor-authorization evidence digest does not match the request");
    }

    let release_platforms = Platform::ALL.map(Platform::as_str);
    let inventory_bytes =
        nix.eval_release_json_bytes("releasePackageInventory", None, &release_platforms)?;
    let inventory: PackageInventoryV1 = serde_json::from_slice(&inventory_bytes)
        .context("decoding Nix release package inventory")?;
    inventory.validate()?;
    let qualification: QualificationContract =
        serde_json::from_value(nix.eval_json("releaseQualification")?)
            .context("decoding the shared Nix qualification contract")?;
    qualification.validate()?;
    if request.public_evidence_policy_digest != qualification.digest()? {
        bail!(
            "reviewed request must bind the complete shared qualification policy; inspect aos maintain release step contract"
        );
    }
    let accepted = apply_overrides(args, &qualification, &mut request)?;

    let build_platform: String =
        serde_json::from_value(nix.eval_json("stdenv.buildPlatform.system")?)
            .context("decoding the native Nix build platform")?;
    let mut derivations = Vec::with_capacity(Platform::ALL.len());
    for platform in Platform::ALL {
        // Passing the native platform as crossSystem selects a cross stdenv.
        // Native cells must retain the repository's ordinary build toolchain.
        let target = (platform.as_str() != build_platform).then_some(platform.as_str());
        let value =
            nix.eval_release_json("releasePackageDerivations", target, &release_platforms)?;
        let evaluated: DerivationInventoryV1 = serde_json::from_value(value)
            .with_context(|| format!("decoding {platform} derivation inventory"))?;
        if evaluated.platform != platform {
            bail!("Nix derivation inventory returned the wrong target");
        }
        evaluated.validate()?;
        derivations.push(evaluated);
    }
    let source = git::derive_source_identity(
        nix.root(),
        !accepted.is_empty(),
        &request.source,
        authorization_digest,
        args.branch_prefix.as_deref(),
    )?;
    let predecessor = args
        .predecessor_manifest
        .as_deref()
        .map(read_manifest)
        .transpose()?;
    let plan = materialize_with_scope(
        request,
        &inventory,
        &derivations,
        source,
        qualification,
        predecessor.as_ref(),
    )?;
    for accepted in &accepted {
        accepted.validate_for(&plan)?;
    }
    super::artifact_profiles::require_plan(nix, &plan)?;
    let bytes = canonical::to_vec(&plan)?;
    crate::write_new_file(&args.output, &bytes)?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.plan-result/v1",
        "release_id": plan.release_id,
        "version": plan.version,
        "plan_digest": Sha256Digest::of_bytes(&bytes),
        "package_count": plan.packages.len(),
        "destinations": plan.destinations.iter().map(|destination| &destination.name).collect::<Vec<_>>(),
        "change_scope": plan.change_scope,
        "profile_overrides": plan.profile_overrides,
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Wrote release plan {} with {} package matrices and {} destinations to {}",
        plan.release_id,
        plan.packages.len(),
        plan.destinations.len(),
        args.output.display()
    ));
    Ok(())
}

/// Materializes the plan with a change scope derived from the plan itself.
///
/// Planning precedes building, so the scope compares planned store paths
/// with the predecessor manifest. The first pass freezes the package matrix
/// under a fail-closed provisional scope; the second binds the derived scope,
/// which may narrow change-scoped gates. A scope already present in the
/// request must equal the derived one.
fn materialize_with_scope(
    request: ReleasePlanRequest,
    inventory: &PackageInventoryV1,
    derivations: &[DerivationInventoryV1],
    source: SourceIdentity,
    qualification: QualificationContract,
    predecessor: Option<&ReleaseManifestV1>,
) -> Result<ReleasePlan> {
    let requested_scope = request.change_scope.clone();
    let mut provisional = request.clone();
    provisional.change_scope = Some(ChangeScope {
        schema_version: aos_release_format::qualification::change_scope::CHANGE_SCOPE.to_owned(),
        predecessor_manifest_digest: None,
        image_affecting: true,
        container_affecting: true,
        changed_package_cells: Vec::new(),
        reason: "provisional scope before change classification".to_owned(),
    });
    let first = provisional.materialize(
        inventory,
        derivations,
        source.clone(),
        qualification.clone(),
    )?;
    let scope =
        aos_release_format::qualification::change_scope::classify_plan(&first, predecessor)?;
    if requested_scope
        .as_ref()
        .is_some_and(|requested| requested != &scope)
    {
        bail!("requested change scope differs from the scope derived from the predecessor");
    }
    let mut request = request;
    request.change_scope = Some(scope);
    request.materialize(inventory, derivations, source, qualification)
}

/// Verifies signed profile overrides and applies them to the request.
///
/// Each `--override` directory holds the approvals (`*.json` envelopes) of one
/// override; they must reach the release-evidence threshold. The accepted
/// soak and rings replace the requested destination's, and the override
/// reference is bound into the plan.
fn apply_overrides(
    args: &ReleasePlanArgs,
    contract: &QualificationContract,
    request: &mut ReleasePlanRequest,
) -> Result<Vec<AcceptedOverride>> {
    if args.overrides.is_empty() {
        if !request.profile_overrides.is_empty() {
            bail!("the request references profile overrides; supply them with --override");
        }
        return Ok(Vec::new());
    }
    let keys = super::verify::load_trusted_keys(&args.override_keys)?;
    let mut accepted = Vec::with_capacity(args.overrides.len());
    let mut references = Vec::new();
    for directory in &args.overrides {
        let envelopes = override_envelopes(directory)?;
        let approval = verify_overrides(
            contract,
            &request.registry,
            &request.release_id,
            &request.signers,
            &envelopes,
            &keys,
        )
        .with_context(|| format!("verifying profile override {}", directory.display()))?;
        let wanted = approval.requested_destination()?;
        let destination = request
            .destinations
            .iter_mut()
            .find(|destination| {
                destination.surface == wanted.surface && destination.channel == wanted.channel
            })
            .with_context(|| {
                format!(
                    "profile override names unrequested destination {}",
                    approval.payload.destination
                )
            })?;
        if destination.effective.is_some() {
            bail!(
                "destination {} has more than one override",
                approval.payload.destination
            );
        }
        destination.effective = wanted.effective;
        references.push(approval.reference.clone());
        accepted.push(approval);
    }
    if !request.profile_overrides.is_empty() && request.profile_overrides != references {
        bail!("the request's override references differ from the supplied overrides");
    }
    request.profile_overrides = references;
    Ok(accepted)
}

fn override_envelopes(directory: &Path) -> Result<Vec<Vec<u8>>> {
    let mut paths = std::fs::read_dir(directory)
        .with_context(|| format!("reading profile override {}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
        .iter()
        .map(|path| capture::control_file(path, "profile override approval"))
        .collect()
}

/// Reads a manifest payload or signed manifest envelope.
fn read_manifest(path: &Path) -> Result<ReleaseManifestV1> {
    let bytes = capture::control_file(path, "predecessor manifest")?;
    let value: serde_json::Value = canonical::from_slice(&bytes, "predecessor manifest")?;
    if value.get("payload").is_some() {
        Ok(
            canonical::from_slice::<aos_release_format::manifest::ManifestEnvelopeV1>(
                &bytes,
                "predecessor manifest envelope",
            )?
            .payload,
        )
    } else {
        canonical::from_slice(&bytes, "predecessor manifest payload")
    }
}
