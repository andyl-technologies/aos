//! Closed unsigned release-payload assembly.
//!
//! Assembly consumes only finalized, independently reviewable inputs. It
//! copies their exact bytes into a new payload, derives the artifact graph,
//! and validates the resulting unsigned manifest before making the output
//! visible.
//!
//! The build checks fail assembly directly: the build report must bind the
//! plan, its repeat-build results must satisfy the registry tier, and the
//! advisory disposition must cover the exact SBOM with no unresolved
//! advisories unless the tier accepts them. The manifest records no separate
//! result for these checks, since one exists only when they all passed.

mod cache;
mod images;
mod oci;
mod registry;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_release_format::advisory::{ADVISORY_DISPOSITION_V1, AdvisoryDispositionV1};
use aos_release_format::artifact::{
    ArtifactKind, ArtifactRecord, ArtifactRelationship, BundlePath, Compression,
    ImageArtifactIdentity,
};
use aos_release_format::build::BuildReportV1;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::{
    FinalArtifactSet, ImageResult, PackageResult, ReleaseManifestV1,
};
use aos_release_format::plan::{PlatformCell, ReleasePlan};
use aos_release_format::platform::MatrixCell;
use aos_release_format::registry::{RegistryTier, registry_policy};
use aos_release_format::sbom::SpdxDocument;
use aos_release_format::signing::{SignerRole, TrustedEd25519Key};
use serde::Serialize;

use crate::options::ReleaseAssembleArgs;

use super::capture;

const LICENSE_INVENTORY_V1: &str = "aos.release.license-inventory/v1";

#[derive(Serialize)]
struct LicenseInventoryV1<'a> {
    schema_version: &'static str,
    plan_digest: Sha256Digest,
    packages: Vec<LicenseInventoryEntry<'a>>,
}

#[derive(Serialize)]
struct LicenseInventoryEntry<'a> {
    artifact_id: &'a str,
    package: &'a str,
    version: &'a str,
    license_expression: &'a str,
    source_artifact_ids: Vec<&'a str>,
}

struct PayloadBuilder {
    root: PathBuf,
    artifacts: Vec<ArtifactRecord>,
    /// `(dev, ino)` pairs already hardlinked into this payload tree so duplicate
    /// references (such as two outputs sharing a store path) fall back to a copy
    /// rather than creating an intra-tree hardlink alias.
    linked_inodes: BTreeSet<(u64, u64)>,
}

impl PayloadBuilder {
    fn new(root: PathBuf) -> Result<Self> {
        fs::create_dir(&root)
            .with_context(|| format!("creating release payload {}", root.display()))?;
        Ok(Self {
            root,
            artifacts: Vec::new(),
            linked_inodes: BTreeSet::new(),
        })
    }

    fn copy(
        &mut self,
        source: &Path,
        id: String,
        kind: ArtifactKind,
        relative: String,
        attributes: ArtifactAttributes,
    ) -> Result<()> {
        self.stage(source, id, kind, relative, attributes, false)
    }

    /// Stages an immutable binary artifact, hardlinking when the filesystem
    /// allows and no intra-tree alias would be created, else falling back to copy.
    fn link_immutable(
        &mut self,
        source: &Path,
        id: String,
        kind: ArtifactKind,
        relative: String,
        attributes: ArtifactAttributes,
    ) -> Result<()> {
        self.stage(source, id, kind, relative, attributes, true)
    }

    fn stage(
        &mut self,
        source: &Path,
        id: String,
        kind: ArtifactKind,
        relative: String,
        attributes: ArtifactAttributes,
        allow_hard_link: bool,
    ) -> Result<()> {
        let destination = self.root.join(&relative);
        let parent = destination
            .parent()
            .context("release artifact destination has no parent")?;
        fs::create_dir_all(parent)?;
        let can_link = allow_hard_link
            && fs::symlink_metadata(source)
                .ok()
                .filter(|meta| meta.file_type().is_file())
                .is_some_and(|meta| self.linked_inodes.insert((meta.dev(), meta.ino())));
        let captured = if can_link {
            capture::link_or_copy_payload_file(source, &destination, &relative)?
        } else {
            capture::copy_payload_file(source, &destination, &relative)?
        };
        if let Some(expected) = attributes.expected
            && (captured.size_bytes != expected.0 || captured.sha256 != expected.1)
        {
            bail!("release artifact {id} differs from its finalized identity");
        }
        self.artifacts.push(ArtifactRecord {
            id,
            kind,
            platform: attributes.platform,
            system_variant: attributes.system_variant,
            image: attributes.image,
            path: captured.path,
            size_bytes: captured.size_bytes,
            sha256: captured.sha256,
            media_type: attributes.media_type,
            compression: attributes.compression,
            derivation: attributes.derivation,
            output: attributes.output,
            store_path: attributes.store_path,
            nar_hash: attributes.nar_hash,
            relationships: attributes.relationships,
        });
        Ok(())
    }

    fn write(
        &mut self,
        bytes: &[u8],
        id: String,
        kind: ArtifactKind,
        relative: String,
        media_type: &str,
    ) -> Result<()> {
        let source = self
            .root
            .join(format!(".generated-{}", self.artifacts.len()));
        crate::write_new_file_mode(&source, bytes, 0o644)?;
        let result = self.copy(
            &source,
            id,
            kind,
            relative,
            ArtifactAttributes::exact(media_type, bytes)?,
        );
        fs::remove_file(&source)?;
        result
    }
}

struct ArtifactAttributes {
    platform: Option<aos_release_format::platform::Platform>,
    system_variant: Option<String>,
    image: Option<ImageArtifactIdentity>,
    media_type: String,
    compression: Compression,
    derivation: Option<String>,
    output: Option<String>,
    store_path: Option<String>,
    nar_hash: Option<Sha256Digest>,
    relationships: Vec<ArtifactRelationship>,
    expected: Option<(u64, Sha256Digest)>,
}

impl ArtifactAttributes {
    fn plain(media_type: &str) -> Self {
        Self {
            platform: None,
            system_variant: None,
            image: None,
            media_type: media_type.to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
            expected: None,
        }
    }

    fn exact(media_type: &str, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            expected: Some((u64::try_from(bytes.len())?, Sha256Digest::of_bytes(bytes))),
            ..Self::plain(media_type)
        })
    }
}

/// Requires the build report's repeat-build results to satisfy the registry.
///
/// Production registries fail closed on any output without a successful
/// repeat build. Testing registries accept outputs recorded as not
/// reproduced or not checked, but a report must either skip repeat builds
/// for every output or run them for every output.
///
/// # Errors
///
/// Returns an error for an unknown registry, an output the tier does not
/// accept, or a report that mixes skipped and executed repeat builds.
fn require_repeat_build_policy(registry: &str, report: &BuildReportV1) -> Result<()> {
    let tier = registry_policy(registry)?.tier();
    report.require_reproducibility_policy(tier)?;

    let not_checked = report.not_checked().count();
    if not_checked > 0 && not_checked < report.outputs.len() {
        bail!("build report mixes skipped and executed repeat builds");
    }
    Ok(())
}

struct VerifiedAssemblyInputs {
    plan_bytes: Vec<u8>,
    plan: ReleasePlan,
    plan_digest: Sha256Digest,
    build_bytes: Vec<u8>,
    report: BuildReportV1,
    sbom_bytes: Vec<u8>,
    advisory_bytes: Vec<u8>,
    authorization_bytes: Vec<u8>,
}

fn load_and_verify_assembly_inputs(args: &ReleaseAssembleArgs) -> Result<VerifiedAssemblyInputs> {
    let completed = require_utc(&args.completed_at, "assembly completion time")?;
    let plan_bytes = read_canonical(&args.plan, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

    let build_bytes = read_canonical(&args.build_report, "build report")?;
    let report: BuildReportV1 = canonical::from_slice(&build_bytes, "build report")?;
    report.validate(&plan, plan_digest)?;
    if require_utc(&report.completed_at, "build completion time")? > completed {
        bail!("assembly completed before its build report");
    }
    require_repeat_build_policy(&plan.registry, &report)?;

    let sbom_bytes = read_canonical(&args.sbom, "release SBOM")?;
    let sbom: SpdxDocument = canonical::from_slice(&sbom_bytes, "release SBOM")?;
    sbom.validate()?;
    if sbom != SpdxDocument::from_build(&report) {
        bail!("release SBOM differs from the validated build report");
    }

    let advisory_bytes = read_canonical(&args.advisory_disposition, "advisory disposition")?;
    let advisory: AdvisoryDispositionV1 =
        canonical::from_slice(&advisory_bytes, "advisory disposition")?;
    validate_advisory(
        &advisory,
        plan_digest,
        Sha256Digest::of_bytes(&sbom_bytes),
        completed,
        registry_policy(&plan.registry)?.tier(),
    )?;

    let authorization_bytes =
        capture::control_file(&args.contributor_authorization, "contributor authorization")?;
    if Sha256Digest::of_bytes(&authorization_bytes) != plan.source.contributor_authorization_digest
    {
        bail!("contributor authorization differs from the release plan");
    }

    Ok(VerifiedAssemblyInputs {
        plan_bytes,
        plan,
        plan_digest,
        build_bytes,
        report,
        sbom_bytes,
        advisory_bytes,
        authorization_bytes,
    })
}

fn stage_evidence_artifacts(
    args: &ReleaseAssembleArgs,
    inputs: &VerifiedAssemblyInputs,
    payload: &mut PayloadBuilder,
) -> Result<()> {
    payload.copy(
        &args.build_report,
        "provenance/build-report".to_owned(),
        ArtifactKind::Provenance,
        "evidence/build-report.json".to_owned(),
        ArtifactAttributes::exact(
            "application/vnd.aos.release.build-report.v1+json",
            &inputs.build_bytes,
        )?,
    )?;
    payload.copy(
        &args.sbom,
        "sbom/release".to_owned(),
        ArtifactKind::Sbom,
        "evidence/sbom.spdx.json".to_owned(),
        ArtifactAttributes::exact("application/spdx+json", &inputs.sbom_bytes)?,
    )?;
    payload.copy(
        &args.contributor_authorization,
        "evidence/contributor-authorization".to_owned(),
        ArtifactKind::Evidence,
        "evidence/contributor-authorization.json".to_owned(),
        ArtifactAttributes::exact("application/json", &inputs.authorization_bytes)?,
    )?;
    payload.copy(
        &args.advisory_disposition,
        "evidence/advisory-disposition".to_owned(),
        ArtifactKind::Evidence,
        "evidence/advisory-disposition.json".to_owned(),
        ArtifactAttributes::exact(
            "application/vnd.aos.release.advisory-disposition.v1+json",
            &inputs.advisory_bytes,
        )?,
    )
}

fn build_manifest(
    inputs: &VerifiedAssemblyInputs,
    mut payload_artifacts: Vec<ArtifactRecord>,
) -> Result<ReleaseManifestV1> {
    let mut artifacts = vec![ArtifactRecord {
        id: "control/release-plan".to_owned(),
        kind: ArtifactKind::ReleasePlan,
        platform: None,
        system_variant: None,
        image: None,
        path: BundlePath::parse("release-plan.json")?,
        size_bytes: u64::try_from(inputs.plan_bytes.len())?,
        sha256: inputs.plan_digest,
        media_type: "application/json".to_owned(),
        compression: Compression::None,
        derivation: None,
        output: None,
        store_path: None,
        nar_hash: None,
        relationships: Vec::new(),
    }];
    artifacts.append(&mut payload_artifacts);
    artifacts.sort_by(|left, right| left.id.cmp(&right.id));

    let manifest = ReleaseManifestV1 {
        schema_version: aos_release_format::RELEASE_MANIFEST_V2.to_owned(),
        release_id: inputs.plan.release_id.clone(),
        version: inputs.plan.version.clone(),
        release_class: inputs.plan.release_class,
        registry: inputs.plan.registry.clone(),
        plan_digest: inputs.plan_digest,
        source_commit: inputs.plan.source.commit.clone(),
        packages: package_results(&inputs.plan),
        images: image_results(&inputs.plan),
        artifacts,
    };
    manifest.validate(&inputs.plan)?;
    Ok(manifest)
}

/// Assembles finalized package, registry, image, OCI, and evidence bytes.
pub(super) fn run(args: &ReleaseAssembleArgs, nix: &NixRunner, printer: &Printer) -> Result<()> {
    if args.output.exists() {
        bail!(
            "release assembly output already exists: {}",
            args.output.display()
        );
    }
    let inputs = load_and_verify_assembly_inputs(args)?;

    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".aos-release-assemble-")
        .tempdir_in(parent)?;
    let assembled = temporary.path().join("assembled");
    fs::create_dir(&assembled)?;
    let mut payload = PayloadBuilder::new(assembled.join("payload"))?;

    stage_evidence_artifacts(args, &inputs, &mut payload)?;

    let cache_key = cache_key(&args.cache_key, &inputs.plan)?;
    let cache = cache::assemble(&args.cache, &inputs.report, &cache_key, &mut payload)?;
    let license_bytes = license_inventory(inputs.plan_digest, &inputs.report, &cache.source_ids)?;
    payload.write(
        &license_bytes,
        "license/release-inventory".to_owned(),
        ArtifactKind::License,
        "evidence/license-inventory.json".to_owned(),
        "application/vnd.aos.release.license-inventory.v1+json",
    )?;
    cache::attach_supply_chain_relationships(&mut payload.artifacts, &cache)?;

    registry::assemble(
        &args.registry,
        &args.registry_result,
        &inputs.plan,
        inputs.plan_digest,
        &mut payload,
    )?;
    images::assemble(&args.image_sets, &inputs.plan, nix, &mut payload)?;
    if let Some(container) = &args.container {
        oci::assemble(container, &args.registry, &inputs.plan, &mut payload)?;
    } else {
        oci::require_absent(&args.registry)?;
    }

    let manifest = build_manifest(&inputs, payload.artifacts)?;
    let manifest_bytes = canonical::to_vec(&manifest)?;
    crate::write_new_file_mode(
        &assembled.join("release-manifest-payload.json"),
        &manifest_bytes,
        0o644,
    )?;
    File::open(&payload.root)?.sync_all()?;
    File::open(&assembled)?.sync_all()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &assembled,
        rustix::fs::CWD,
        &args.output,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(parent)?.sync_all()?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.assembly-result/v1",
        "release_id": inputs.plan.release_id,
        "artifacts": manifest.artifacts.len(),
        "payload": args.output.join("payload"),
        "manifest_payload": args.output.join("release-manifest-payload.json"),
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Assembled {} exact artifacts at {}",
        manifest.artifacts.len(),
        args.output.display()
    ));
    Ok(())
}

fn package_results(plan: &ReleasePlan) -> Vec<PackageResult> {
    plan.packages
        .iter()
        .map(|package| PackageResult {
            name: package.name.clone(),
            platforms: package
                .platforms
                .iter()
                .map(|cell| PlatformCell {
                    platform: cell.platform,
                    decision: map_decision(&cell.decision),
                })
                .collect(),
        })
        .collect()
}

fn image_results(plan: &ReleasePlan) -> Vec<ImageResult> {
    plan.images
        .iter()
        .map(|image| ImageResult {
            system_variant: image.system_variant.clone(),
            platforms: image
                .platforms
                .iter()
                .map(|cell| PlatformCell {
                    platform: cell.platform,
                    decision: map_decision(&cell.decision),
                })
                .collect(),
        })
        .collect()
}

fn map_decision(
    decision: &MatrixCell<aos_release_format::plan::PlannedArtifactSet>,
) -> MatrixCell<FinalArtifactSet> {
    match decision {
        MatrixCell::Artifact { artifact } => MatrixCell::Artifact {
            artifact: FinalArtifactSet {
                artifact_ids: artifact
                    .artifacts
                    .iter()
                    .map(|artifact| artifact.id.clone())
                    .collect(),
            },
        },
        MatrixCell::NotApplicable { rule, reason } => MatrixCell::NotApplicable {
            rule: rule.clone(),
            reason: reason.clone(),
        },
        MatrixCell::Blocked {
            required_work,
            failure_evidence,
        } => MatrixCell::Blocked {
            required_work: required_work.clone(),
            failure_evidence: *failure_evidence,
        },
    }
}

fn license_inventory(
    plan_digest: Sha256Digest,
    report: &BuildReportV1,
    source_ids: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let packages = report
        .outputs
        .iter()
        .map(|output| {
            let source_artifact_ids = output
                .source_store_paths
                .iter()
                .map(|path| {
                    source_ids
                        .get(path)
                        .map(String::as_str)
                        .with_context(|| format!("missing source artifact for {path}"))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(LicenseInventoryEntry {
                artifact_id: &output.id,
                package: &output.package,
                version: &output.version,
                license_expression: &output.license_expression,
                source_artifact_ids,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    canonical::to_vec(&LicenseInventoryV1 {
        schema_version: LICENSE_INVENTORY_V1,
        plan_digest,
        packages,
    })
}

/// Validates the operator's advisory disposition against the exact inputs.
///
/// Every tier requires a disposition bound to this plan and SBOM that names
/// its advisory sources. Unresolved advisories block a production release;
/// the testing tier accepts them, and the disposition copied into the payload
/// lists them.
fn validate_advisory(
    advisory: &AdvisoryDispositionV1,
    plan_digest: Sha256Digest,
    sbom_digest: Sha256Digest,
    completed: std::time::SystemTime,
    tier: RegistryTier,
) -> Result<()> {
    aos_release_format::artifact::require_identifier(
        &advisory.authority_id,
        "advisory disposition authority",
    )?;
    if advisory.schema_version != ADVISORY_DISPOSITION_V1
        || advisory.plan_digest != plan_digest
        || advisory.sbom_digest != sbom_digest
        || advisory.sources.is_empty()
        || advisory
            .sources
            .windows(2)
            .any(|pair| pair[0].name >= pair[1].name)
        || advisory.sources.iter().any(|source| {
            source.name.trim().is_empty()
                || source.snapshot.trim().is_empty()
                || source.name.chars().any(char::is_control)
                || source.snapshot.chars().any(char::is_control)
        })
    {
        bail!("advisory disposition is incomplete or bound to different inputs");
    }

    if advisory
        .unresolved_advisories
        .iter()
        .any(|entry| entry.trim().is_empty() || entry.chars().any(char::is_control))
    {
        bail!("advisory disposition lists a blank or malformed unresolved advisory");
    }
    if !advisory.unresolved_advisories.is_empty() && !tier.accepts_unresolved_advisories() {
        bail!(
            "advisory disposition leaves {} advisories unresolved, which the {tier} registry tier refuses",
            advisory.unresolved_advisories.len()
        );
    }
    if require_utc(&advisory.reviewed_at, "advisory review time")? > completed {
        bail!("advisory disposition was reviewed after assembly completion");
    }
    Ok(())
}

fn cache_key(specification: &str, plan: &ReleasePlan) -> Result<TrustedEd25519Key> {
    let spec = aos_crypto::key_spec::parse_key_spec(specification)
        .context("cache key must use nonempty KEY_ID=PATH")?;
    let (key_id, path) = (spec.key_id, Path::new(spec.path));
    let requirement = plan
        .signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::Cache)
        .context("release plan lacks cache signer policy")?;
    if requirement.threshold != 1 || requirement.key_ids.as_slice() != [key_id] {
        bail!("cache key differs from the release plan's exact threshold-one signer policy");
    }
    super::finalize_cache::load_cache_public_key(key_id, path)
}

use crate::read_canonical;

fn require_utc(value: &str, label: &str) -> Result<std::time::SystemTime> {
    aos_release_format::validation::parse_utc_rfc3339(value, label)
}

#[cfg(test)]
mod tests {
    use aos_release_format::advisory::AdvisorySource;
    use aos_release_format::build::{BUILD_REPORT_V1, BuildOutputEvidence, ReproducibilityResult};
    use aos_release_format::platform::Platform;
    use aos_release_format::registry::{EXPERIMENTAL_REGISTRY, MAIN_REGISTRY};

    use super::*;

    fn report_with(reproducibility: ReproducibilityResult) -> BuildReportV1 {
        BuildReportV1 {
            schema_version: BUILD_REPORT_V1.to_owned(),
            plan_digest: Sha256Digest::of_bytes("plan"),
            source_commit: "0".repeat(40),
            outputs: vec![BuildOutputEvidence {
                id: "package/example/x86_64-linux".to_owned(),
                package: "example".to_owned(),
                version: "1.0.0".to_owned(),
                license_expression: "Apache-2.0".to_owned(),
                source_store_paths: vec![],
                platform: Platform::X86_64Linux,
                derivation: "/nix/store/22222222222222222222222222222222-example.drv".to_owned(),
                output: "out".to_owned(),
                store_path: "/nix/store/11111111111111111111111111111111-example".to_owned(),
                nar_hash: format!("sha256:{}", "a".repeat(64)),
                nar_size: 1,
                closure_size: 1,
                references: vec![],
                reproducibility,
            }],
            sources: vec![],
            completed_at: "2026-10-04T00:00:00Z".to_owned(),
        }
    }

    fn disposition(unresolved: &[&str]) -> AdvisoryDispositionV1 {
        AdvisoryDispositionV1 {
            schema_version: ADVISORY_DISPOSITION_V1.to_owned(),
            plan_digest: Sha256Digest::of_bytes("plan"),
            sbom_digest: Sha256Digest::of_bytes("sbom"),
            reviewed_at: "2026-10-04T00:00:00Z".to_owned(),
            authority_id: "release-security-review".to_owned(),
            sources: vec![AdvisorySource {
                name: "osv".to_owned(),
                snapshot: "sha256:0".to_owned(),
            }],
            unresolved_advisories: unresolved.iter().map(|entry| (*entry).to_owned()).collect(),
        }
    }

    fn check_disposition(advisory: &AdvisoryDispositionV1, tier: RegistryTier) -> Result<()> {
        let completed = require_utc("2026-10-05T00:00:00Z", "completion")?;
        validate_advisory(
            advisory,
            Sha256Digest::of_bytes("plan"),
            Sha256Digest::of_bytes("sbom"),
            completed,
            tier,
        )
    }

    #[test]
    fn resolved_dispositions_pass_on_every_tier() -> Result<()> {
        for tier in [RegistryTier::Testing, RegistryTier::Production] {
            check_disposition(&disposition(&[]), tier)?;
        }
        Ok(())
    }

    #[test]
    fn testing_tier_accepts_unresolved_advisories() -> Result<()> {
        let advisory = disposition(&["crates.io:example@1.0.0: GHSA-0000-0000-0000"]);

        check_disposition(&advisory, RegistryTier::Testing)
    }

    #[test]
    fn production_tier_refuses_unresolved_advisories() {
        let advisory = disposition(&["crates.io:example@1.0.0: GHSA-0000-0000-0000"]);

        let error = check_disposition(&advisory, RegistryTier::Production)
            .expect_err("production assembly must fail closed");
        assert!(error.to_string().contains("1 advisories unresolved"));
    }

    #[test]
    fn blank_unresolved_entries_are_malformed_on_every_tier() {
        for tier in [RegistryTier::Testing, RegistryTier::Production] {
            assert!(check_disposition(&disposition(&["  "]), tier).is_err());
        }
    }

    #[test]
    fn production_registry_rejects_not_reproduced_outputs() {
        let report = report_with(ReproducibilityResult::NotReproduced);

        let error = require_repeat_build_policy(MAIN_REGISTRY, &report)
            .expect_err("production assembly must fail closed");

        assert!(
            error
                .to_string()
                .contains("without a successful repeat build")
        );
    }

    #[test]
    fn testing_registries_accept_not_reproduced_outputs() -> Result<()> {
        let report = report_with(ReproducibilityResult::NotReproduced);

        require_repeat_build_policy(EXPERIMENTAL_REGISTRY, &report)?;
        require_repeat_build_policy("andyl/experimental-v2", &report)?;
        Ok(())
    }

    #[test]
    fn every_registry_accepts_reproduced_outputs() -> Result<()> {
        let report = report_with(ReproducibilityResult::Reproduced);

        require_repeat_build_policy(MAIN_REGISTRY, &report)?;
        require_repeat_build_policy(EXPERIMENTAL_REGISTRY, &report)?;
        Ok(())
    }

    #[test]
    fn testing_registries_accept_reports_that_skip_every_repeat_build() -> Result<()> {
        let mut report = report_with(ReproducibilityResult::NotChecked);
        let mut second = report.outputs[0].clone();
        second.id = "package/example/aarch64-linux".to_owned();
        report.outputs.push(second);

        require_repeat_build_policy(EXPERIMENTAL_REGISTRY, &report)?;
        assert!(require_repeat_build_policy(MAIN_REGISTRY, &report).is_err());
        Ok(())
    }

    #[test]
    fn reports_mixing_skipped_and_executed_repeat_builds_are_rejected() {
        let mut report = report_with(ReproducibilityResult::NotChecked);
        let mut executed = report.outputs[0].clone();
        executed.id = "package/example/aarch64-linux".to_owned();
        executed.reproducibility = ReproducibilityResult::Reproduced;
        report.outputs.push(executed);

        let error = require_repeat_build_policy(EXPERIMENTAL_REGISTRY, &report)
            .expect_err("a partly skipped repeat build must fail assembly");

        assert!(error.to_string().contains("mixes skipped and executed"));
    }

    #[test]
    fn unknown_registries_fail_closed() {
        let report = report_with(ReproducibilityResult::Reproduced);

        assert!(require_repeat_build_policy("example/unknown", &report).is_err());
    }
}
