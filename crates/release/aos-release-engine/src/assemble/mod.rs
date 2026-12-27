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

use anyhow::{Context as _, Result, anyhow, bail};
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
use aos_release_format::registry::RegistryTier;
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

struct PendingStage {
    source: PathBuf,
    destination: PathBuf,
    id: String,
    kind: ArtifactKind,
    relative: String,
    attributes: ArtifactAttributes,
    can_link: bool,
}

pub(crate) struct PayloadBuilder {
    root: PathBuf,
    artifacts: Vec<ArtifactRecord>,
    /// Queued artifact staging tasks executed in parallel on [`Self::flush`].
    pending: Vec<PendingStage>,
    /// Destination relative paths already claimed in this payload tree.
    staged_paths: BTreeSet<String>,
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
            pending: Vec::new(),
            staged_paths: BTreeSet::new(),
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
        self.enqueue(source, id, kind, relative, attributes, false)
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
        self.enqueue(source, id, kind, relative, attributes, true)
    }

    fn enqueue(
        &mut self,
        source: &Path,
        id: String,
        kind: ArtifactKind,
        relative: String,
        attributes: ArtifactAttributes,
        allow_hard_link: bool,
    ) -> Result<()> {
        if !self.staged_paths.insert(relative.clone()) {
            bail!("release payload repeats destination path {relative}");
        }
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
        self.pending.push(PendingStage {
            source: source.to_path_buf(),
            destination,
            id,
            kind,
            relative,
            attributes,
            can_link,
        });
        Ok(())
    }

    /// Executes all queued staging tasks in parallel across a bounded worker
    /// pool and appends verified artifact records in deterministic enqueue order.
    ///
    /// Hardlink tasks (`can_link == true`) run in a first parallel phase before
    /// copy tasks (`can_link == false`). By construction of
    /// [`Self::linked_inodes`], every task in the link phase touches a distinct
    /// source `(dev, ino)`, so stripping write bits and creating hardlinks
    /// cannot race with a concurrent copy reading the same source inode's
    /// `FileSnapshot`.
    fn flush(&mut self) -> Result<()> {
        let pending = std::mem::take(&mut self.pending);
        if pending.is_empty() {
            return Ok(());
        }

        let total = pending.len();
        let mut link_tasks = Vec::new();
        let mut copy_tasks = Vec::new();
        for (index, task) in pending.into_iter().enumerate() {
            if task.can_link {
                link_tasks.push((index, task));
            } else {
                copy_tasks.push((index, task));
            }
        }

        let linked = capture::parallel_try_map(link_tasks, |(index, task)| {
            Ok((index, stage_pending_artifact(task)?))
        })?;
        let copied = capture::parallel_try_map(copy_tasks, |(index, task)| {
            Ok((index, stage_pending_artifact(task)?))
        })?;

        let mut ordered: Vec<Option<ArtifactRecord>> = vec![None; total];
        for (index, record) in linked.into_iter().chain(copied) {
            if let Some(slot) = ordered.get_mut(index) {
                *slot = Some(record);
            }
        }

        self.artifacts.reserve(total);
        for slot in ordered {
            self.artifacts
                .push(slot.ok_or_else(|| anyhow!("missing staged artifact record after flush"))?);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn stage_synthetic_image_artifact(
        &mut self,
        platform: aos_release_format::platform::Platform,
        system_variant: &str,
    ) -> Result<()> {
        let contract_id = format!("provenance/image/{system_variant}/{platform}/finalized-set");
        let contract_rel =
            format!("evidence/images/{system_variant}/{platform}/finalized-set.json");
        let contract_bytes = format!("{{\"platform\":\"{platform}\"}}").into_bytes();
        self.write(
            &contract_bytes,
            contract_id.clone(),
            ArtifactKind::Provenance,
            contract_rel,
            "application/json",
        )?;
        let Some(last) = self.artifacts.last_mut() else {
            bail!("synthetic image provenance artifact missing");
        };
        last.platform = Some(platform);

        let disk_id = format!("image/{system_variant}/{platform}/logical-disk");
        let disk_rel = format!("images/{system_variant}/{platform}/logical-disk");
        let disk_bytes = format!("synthetic-logical-disk-{platform}").into_bytes();
        self.write(
            &disk_bytes,
            disk_id,
            ArtifactKind::Image,
            disk_rel,
            "application/octet-stream",
        )?;
        let Some(disk) = self.artifacts.last_mut() else {
            bail!("synthetic image disk artifact missing");
        };
        disk.platform = Some(platform);
        disk.system_variant = Some(system_variant.to_owned());
        disk.image = Some(ImageArtifactIdentity {
            contract_schema: "aos.test.image-provider/v1".to_owned(),
            contract_artifact: contract_id.clone(),
            role: "aos.test.image-artifact.logical-disk/v1".to_owned(),
        });
        disk.relationships.push(ArtifactRelationship {
            relation: aos_release_format::artifact::ArtifactRelation::Documents,
            target: contract_id,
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
        if !self.staged_paths.insert(relative.clone()) {
            bail!("release payload repeats destination path {relative}");
        }
        let destination = self.root.join(&relative);
        let parent = destination
            .parent()
            .context("release artifact destination has no parent")?;
        fs::create_dir_all(parent)?;
        let sequence = self.artifacts.len().saturating_add(self.pending.len());
        let source = self.root.join(format!(".generated-{sequence}"));
        crate::write_new_file_mode(&source, bytes, 0o644)?;
        let result = stage_pending_artifact(PendingStage {
            source: source.clone(),
            destination,
            id,
            kind,
            relative,
            attributes: ArtifactAttributes::exact(media_type, bytes)?,
            can_link: false,
        });
        let remove_result = fs::remove_file(&source);
        let record = result?;
        remove_result?;
        self.artifacts.push(record);
        Ok(())
    }
}

fn stage_pending_artifact(task: PendingStage) -> Result<ArtifactRecord> {
    let captured = if task.can_link {
        capture::link_or_copy_payload_file(&task.source, &task.destination, &task.relative)?
    } else {
        capture::copy_payload_file(&task.source, &task.destination, &task.relative)?
    };
    if let Some(expected) = task.attributes.expected
        && (captured.size_bytes != expected.0 || captured.sha256 != expected.1)
    {
        bail!(
            "release artifact {} differs from its finalized identity",
            task.id
        );
    }
    Ok(ArtifactRecord {
        id: task.id,
        kind: task.kind,
        platform: task.attributes.platform,
        system_variant: task.attributes.system_variant,
        image: task.attributes.image,
        path: captured.path,
        size_bytes: captured.size_bytes,
        sha256: captured.sha256,
        media_type: task.attributes.media_type,
        compression: task.attributes.compression,
        derivation: task.attributes.derivation,
        output: task.attributes.output,
        store_path: task.attributes.store_path,
        nar_hash: task.attributes.nar_hash,
        relationships: task.attributes.relationships,
    })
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
fn require_repeat_build_policy_for_tier(tier: RegistryTier, report: &BuildReportV1) -> Result<()> {
    report.require_reproducibility_policy(tier)?;

    let not_checked = report.not_checked().count();
    if not_checked > 0 && not_checked < report.outputs.len() {
        bail!("build report mixes skipped and executed repeat builds");
    }
    Ok(())
}

#[cfg(test)]
fn require_repeat_build_policy(registry: &str, report: &BuildReportV1) -> Result<()> {
    let tier = aos_release_format::registry::registry_policy(registry)?.tier();
    require_repeat_build_policy_for_tier(tier, report)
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
    let tier = plan.registry_tier()?;
    require_repeat_build_policy_for_tier(tier, &report)?;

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
        tier,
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
    run_with_image_assembler(args, printer, |plan, payload| {
        images::assemble(&args.image_sets, plan, nix, payload)
    })
}

pub(crate) fn run_with_image_assembler<F>(
    args: &ReleaseAssembleArgs,
    printer: &Printer,
    assemble_images: F,
) -> Result<()>
where
    F: FnOnce(&ReleasePlan, &mut PayloadBuilder) -> Result<()>,
{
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
    assemble_images(&inputs.plan, &mut payload)?;
    if let Some(container) = &args.container {
        oci::assemble(container, &args.registry, &inputs.plan, &mut payload)?;
    } else {
        oci::require_absent(&args.registry)?;
    }

    let manifest = build_manifest(&inputs, {
        payload.flush()?;
        payload.artifacts
    })?;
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

    #[test]
    fn payload_builder_parallel_flush_rejects_size_and_digest_mismatches() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let src_ok = workspace.path().join("ok.bin");
        let src_tampered = workspace.path().join("tampered.bin");
        fs::write(&src_ok, b"expected-ok")?;
        fs::write(&src_tampered, b"actual-bytes")?;

        let mut payload = PayloadBuilder::new(workspace.path().join("payload-size-mismatch"))?;
        payload.copy(
            &src_ok,
            "evidence/ok".to_owned(),
            ArtifactKind::Evidence,
            "evidence/ok.bin".to_owned(),
            ArtifactAttributes::exact("application/octet-stream", b"expected-ok")?,
        )?;
        payload.copy(
            &src_tampered,
            "evidence/tampered".to_owned(),
            ArtifactKind::Evidence,
            "evidence/tampered.bin".to_owned(),
            ArtifactAttributes::exact("application/octet-stream", b"short")?,
        )?;
        let err = payload
            .flush()
            .expect_err("size mismatch must fail closed during parallel flush");
        assert!(
            err.to_string()
                .contains("differs from its finalized identity")
        );

        let mut payload_digest =
            PayloadBuilder::new(workspace.path().join("payload-digest-mismatch"))?;
        payload_digest.copy(
            &src_tampered,
            "evidence/tampered-same-len".to_owned(),
            ArtifactKind::Evidence,
            "evidence/tampered.bin".to_owned(),
            ArtifactAttributes::exact("application/octet-stream", b"ACTUAL-BYTES")?,
        )?;
        let err = payload_digest
            .flush()
            .expect_err("digest mismatch must fail closed during parallel flush");
        assert!(
            err.to_string()
                .contains("differs from its finalized identity")
        );
        Ok(())
    }

    #[test]
    fn payload_builder_parallel_flush_stages_shared_source_inodes_without_racing() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let workspace = tempfile::tempdir()?;

        for round in 0..16_usize {
            let source_dir = workspace.path().join(format!("sources-{round}"));
            let payload_dir = workspace.path().join(format!("payload-{round}"));
            fs::create_dir_all(&source_dir)?;

            let mut sources = Vec::new();
            for index in 0..24_usize {
                let path = source_dir.join(format!("blob-{index:02}.nar.zst"));
                let mut bytes = vec![u8::try_from((round * 31 + index) % 251)?; 16 * 1024];
                bytes[0] = u8::try_from(index)?;
                bytes[1] = u8::try_from(round)?;
                fs::write(&path, &bytes)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
                let digest = Sha256Digest::of_bytes(&bytes);
                let size = u64::try_from(bytes.len())?;
                sources.push((path, bytes, digest, size));
            }

            let mut payload = PayloadBuilder::new(payload_dir.clone())?;
            let mut expected = Vec::new();

            for (index, (path, bytes, digest, size)) in sources.iter().enumerate() {
                if index % 2 == 1 {
                    let pre_copy_id = format!("artifact/{index:02}/pre-copy");
                    let pre_copy_rel = format!("cache/pre-copy-{index:02}.nar.zst");
                    payload.copy(
                        path,
                        pre_copy_id.clone(),
                        ArtifactKind::Evidence,
                        pre_copy_rel.clone(),
                        ArtifactAttributes::exact("application/octet-stream", bytes)?,
                    )?;
                    expected.push((pre_copy_id, pre_copy_rel, *digest, *size));
                }

                let link_id = format!("artifact/{index:02}/link");
                let link_rel = format!("cache/link-{index:02}.nar.zst");
                payload.link_immutable(
                    path,
                    link_id.clone(),
                    ArtifactKind::Evidence,
                    link_rel.clone(),
                    ArtifactAttributes::exact("application/octet-stream", bytes)?,
                )?;
                expected.push((link_id, link_rel, *digest, *size));

                let dup_link_id = format!("artifact/{index:02}/dup-link");
                let dup_link_rel = format!("cache/dup-link-{index:02}.nar.zst");
                payload.link_immutable(
                    path,
                    dup_link_id.clone(),
                    ArtifactKind::Evidence,
                    dup_link_rel.clone(),
                    ArtifactAttributes::exact("application/octet-stream", bytes)?,
                )?;
                expected.push((dup_link_id, dup_link_rel, *digest, *size));

                let copy_id = format!("artifact/{index:02}/copy");
                let copy_rel = format!("cache/copy-{index:02}.nar.zst");
                payload.copy(
                    path,
                    copy_id.clone(),
                    ArtifactKind::Evidence,
                    copy_rel.clone(),
                    ArtifactAttributes::exact("application/octet-stream", bytes)?,
                )?;
                expected.push((copy_id, copy_rel, *digest, *size));
            }

            payload.flush()?;

            assert_eq!(payload.artifacts.len(), expected.len());
            let mut staged_inodes = BTreeSet::new();
            for (record, (exp_id, exp_rel, exp_digest, exp_size)) in
                payload.artifacts.iter().zip(&expected)
            {
                assert_eq!(&record.id, exp_id);
                assert_eq!(record.path.as_str(), exp_rel.as_str());
                assert_eq!(record.sha256, *exp_digest);
                assert_eq!(record.size_bytes, *exp_size);

                let staged_path = payload_dir.join(record.path.as_str());
                let meta = fs::symlink_metadata(&staged_path)?;
                assert!(
                    staged_inodes.insert((meta.dev(), meta.ino())),
                    "payload must not contain intra-tree inode aliases ({exp_rel})"
                );
                assert_eq!(Sha256Digest::of_bytes(fs::read(&staged_path)?), *exp_digest);
            }
        }

        Ok(())
    }
}
