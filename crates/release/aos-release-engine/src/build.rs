//! Exact planned Nix realization, reproducibility checks, and build evidence.
//!
//! Every planned derivation is realized. A production-tier plan then
//! repeat-builds each derivation with Nix `--check` and fails the step closed
//! on any difference. A testing-tier plan skips the repeat build, whose result
//! could not change its outcome, and records every output as
//! [`ReproducibilityResult::NotChecked`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nar::cache::canonical_sha256_hex;
use aos_nix::{CheckReport, NixRunner};
use aos_release_format::build::{
    BUILD_REPORT_V1, BuildOutputEvidence, BuildReportV1, BuildSourceEvidence, PlannedNixOutput,
    ReproducibilityResult, planned_nix_outputs,
};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{ContainerPlan, ImagePlan, PackagePlan, ReleasePlan};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::registry::RegistryTier;
use aos_release_format::sbom::SpdxDocument;
use aos_release_format::state::{JournalEntry, ReleaseState};
use serde::Deserialize;

use crate::options::ReleaseBuildArgs;

use super::capture;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NixPathInfo {
    nar_hash: String,
    nar_size: u64,
    closure_size: u64,
    deriver: Option<String>,
    references: Vec<String>,
}

/// Realizes every planned derivation twice and writes a closed evidence tree.
pub(super) fn run(args: &ReleaseBuildArgs, nix: &NixRunner, printer: &Printer) -> Result<()> {
    let started_at = require_utc_time(&args.started_at, "build start time")?;
    if started_at > std::time::SystemTime::now() {
        bail!("build start time is in the future");
    }

    let plan_bytes = capture::control_file(&args.plan, "release plan")?;
    canonical::require_canonical(&plan_bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    super::artifact_profiles::require_plan(nix, &plan)?;
    let tier = plan.registry_tier()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let planned = planned_nix_outputs(&plan)?;
    let derivations = planned
        .values()
        .map(|output| PathBuf::from(output.derivation))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let image_assemblies = planned_image_assemblies(&plan.images);
    let all_planned_derivations =
        collect_all_planned_derivations(&derivations, &image_assemblies, &plan.containers);

    instantiate_planned_roots(nix, &plan, &all_planned_derivations, printer)?;

    let (repeat_build, reused_check_count, checked_count) = if tier.requires_repeat_build_check() {
        printer.info(&format!(
            "Realizing {} exact outputs from {} derivations...",
            planned.len(),
            derivations.len()
        ));
        nix.realise_derivations(&derivations, false)?;

        let (reused_derivations, derivations_to_check) = if !args.no_delta_reuse
            && plan.qualification_predecessor.is_some()
        {
            if let Some(bundle) = args.predecessor_bundle.as_deref() {
                let predecessor_report = load_verified_predecessor_build_report(
                    &plan,
                    bundle,
                    &args.predecessor_trusted_keys,
                )?;
                let planned_store_paths = planned
                    .values()
                    .map(|output| PathBuf::from(output.store_path))
                    .collect::<Vec<_>>();
                let realized_info = nix.path_info_json(&planned_store_paths)?;
                let realized_digests = extract_realized_digests(&planned, &realized_info)?;
                partition_delta_check_derivations(&planned, &realized_digests, &predecessor_report)?
            } else {
                (Vec::new(), derivations.clone())
            }
        } else {
            (Vec::new(), derivations.clone())
        };

        let unreproduced = if derivations_to_check.is_empty() {
            printer.info(&format!(
                "Reused verified predecessor --check attestations for all {} derivation(s); \
                 no changed derivations require repeat builds",
                reused_derivations.len()
            ));
            BTreeMap::new()
        } else {
            if !reused_derivations.is_empty() {
                printer.info(&format!(
                    "Repeat-building {} changed/new derivation(s) with Nix --check \
                     ({} unchanged derivation(s) attested by verified predecessor)...",
                    derivations_to_check.len(),
                    reused_derivations.len()
                ));
            } else {
                printer.info("Repeat-building planned derivations with Nix --check...");
            }
            let checks = nix.check_derivations(&derivations_to_check)?;
            let unreproduced = admit_check_failures(tier, &checks)?;
            warn_unreproduced(printer, tier, &unreproduced);
            unreproduced
        };
        (
            RepeatBuild::Checked(unreproduced),
            reused_derivations.len(),
            derivations_to_check.len(),
        )
    } else {
        let planned_output_paths = planned
            .values()
            .map(|output| PathBuf::from(output.store_path))
            .collect::<Vec<_>>();
        let valid_outputs = query_valid_store_paths(
            &planned_output_paths,
            |path| fs::symlink_metadata(path).is_ok(),
            |batch| nix.path_info_json(batch),
        );
        let unrealized = select_unrealized_derivations(&planned, &valid_outputs);
        if unrealized.is_empty() {
            printer.info(&format!(
                "All {} planned outputs from {} derivations are already valid in the Nix store; \
                 skipping realization",
                planned.len(),
                derivations.len()
            ));
        } else {
            printer.info(&format!(
                "Realizing {} unrealized derivation(s) ({} of {} already valid in the Nix store)...",
                unrealized.len(),
                derivations.len().saturating_sub(unrealized.len()),
                derivations.len()
            ));
            nix.realise_derivations(&unrealized, false)?;
        }
        printer.info(&format!(
            "Skipping the Nix --check repeat build: the {tier} registry tier records \
             outputs as not checked"
        ));
        (RepeatBuild::Skipped, 0, 0)
    };
    let unreproduced = match &repeat_build {
        RepeatBuild::Checked(unreproduced) => unreproduced.clone(),
        RepeatBuild::Skipped => BTreeMap::new(),
    };

    // Always ensure every planned `logical-disk` unsigned image assembly is
    // realized before entering `[sign]`, even when every package output was
    // already valid in the Nix store or reused from a predecessor delta build.
    realize_planned_image_assemblies(nix, &image_assemblies, printer)?;

    if !plan.containers.is_empty() {
        let container_derivations: Vec<PathBuf> = plan
            .containers
            .iter()
            .map(|container| PathBuf::from(&container.derivation))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        printer.info(&format!(
            "Realizing {} planned OCI container derivation(s)...",
            container_derivations.len()
        ));
        nix.realise_derivations(&container_derivations, false)?;
    }

    let source_paths = planned
        .values()
        .flat_map(|output| output.source_store_paths)
        .cloned()
        .collect::<BTreeSet<_>>();
    let store_paths = planned
        .values()
        .map(|output| PathBuf::from(output.store_path))
        .chain(source_paths.iter().map(PathBuf::from))
        .collect::<Vec<_>>();
    let path_info = nix.path_info_json(&store_paths)?;
    let path_info = path_info
        .as_object()
        .context("Nix path-info response is not an object")?;
    let mut derivation_outputs = DerivationOutputCache::default();
    let mut outputs = Vec::with_capacity(planned.len());
    for (id, expected) in &planned {
        let value = path_info
            .get(expected.store_path)
            .with_context(|| format!("Nix omitted planned store path {}", expected.store_path))?;
        let mut info: NixPathInfo = serde_json::from_value(value.clone())
            .with_context(|| format!("decoding Nix facts for {}", expected.store_path))?;
        require_equivalent_deriver(
            id,
            info.deriver.as_deref(),
            expected.derivation,
            expected.store_path,
            |derivation| {
                derivation_outputs
                    .lookup(derivation, |path| nix.derivation_outputs(Path::new(path)))
                    .cloned()
            },
        )?;
        info.references.sort();
        info.references.dedup();
        outputs.push(BuildOutputEvidence {
            id: (*id).to_string(),
            package: expected.package.to_owned(),
            version: expected.version.to_owned(),
            license_expression: expected.license_expression.to_owned(),
            source_store_paths: expected.source_store_paths.to_vec(),
            platform: expected.platform,
            derivation: expected.derivation.to_string(),
            output: expected.output.to_string(),
            store_path: expected.store_path.to_string(),
            nar_hash: info.nar_hash,
            nar_size: info.nar_size,
            closure_size: info.closure_size,
            references: info.references,
            reproducibility: repeat_build.result_of(expected.derivation),
        });
    }
    let sources = source_paths
        .into_iter()
        .map(|store_path| {
            let value = path_info
                .get(&store_path)
                .with_context(|| format!("Nix omitted source store path {store_path}"))?;
            let info: NixPathInfo = serde_json::from_value(value.clone())
                .with_context(|| format!("decoding Nix source facts for {store_path}"))?;
            Ok(BuildSourceEvidence {
                store_path,
                nar_hash: info.nar_hash,
                nar_size: info.nar_size,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let completed_at = humantime::format_rfc3339(std::time::SystemTime::now()).to_string();
    let report = BuildReportV1 {
        schema_version: BUILD_REPORT_V1.to_string(),
        plan_digest,
        source_commit: plan.source.commit.clone(),
        outputs,
        sources,
        completed_at: completed_at.clone(),
    };
    report.validate(&plan, plan_digest)?;
    let sbom = SpdxDocument::from_build(&report);
    sbom.validate()?;

    let report_bytes = canonical::to_vec(&report)?;
    let sbom_bytes = canonical::to_vec(&sbom)?;
    let journal = build_journal(
        plan_digest,
        &args.started_at,
        &completed_at,
        &report_bytes,
        &sbom_bytes,
    )?;
    persist_build_tree(
        &args.output,
        &plan_bytes,
        &report_bytes,
        &sbom_bytes,
        &journal,
    )?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.build-result/v1",
        "plan_digest": plan_digest,
        "outputs": report.outputs.len(),
        "derivations": derivations.len(),
        "checked_derivations": checked_count,
        "reused_check_derivations": reused_check_count,
        "not_reproduced": unreproduced,
        "output": args.output,
    })) {
        return Ok(());
    }
    let not_reproduced = report.not_reproduced().count();
    let action = match repeat_build {
        RepeatBuild::Checked(_) => "Built and repeat-checked",
        RepeatBuild::Skipped => "Built (repeat build skipped)",
    };
    let summary = if not_reproduced == 0 {
        String::new()
    } else {
        format!(" ({not_reproduced} recorded as not reproduced)")
    };
    printer.success(&format!(
        "{action} {} planned outputs{summary}; evidence written to {}",
        report.outputs.len(),
        args.output.display()
    ));
    Ok(())
}

/// Cryptographically verifies a predecessor release bundle offline against
/// `trusted_key_specs`, checks its exact binding to
/// `plan.qualification_predecessor`, and returns its validated build report.
///
/// Fails closed if the predecessor bundle signature, manifest, artifact
/// digests, predecessor identity, or build report validation fail.
fn load_verified_predecessor_build_report(
    plan: &ReleasePlan,
    bundle: &Path,
    trusted_key_specs: &[String],
) -> Result<BuildReportV1> {
    let expected = plan
        .qualification_predecessor
        .as_ref()
        .context("delta --check reuse requires plan.qualification_predecessor")?;
    if trusted_key_specs.is_empty() {
        bail!(
            "verifying predecessor bundle {} requires at least one --predecessor-trusted-key",
            bundle.display()
        );
    }

    let captured = capture::bundle(bundle)
        .with_context(|| format!("capturing predecessor bundle {}", bundle.display()))?;
    let trusted = super::verify::load_trusted_keys(trusted_key_specs)?;
    let summary = aos_release_format::verify::verify_release(
        &captured.plan_bytes,
        &captured.manifest_bytes,
        &captured.files,
        &trusted,
    )
    .with_context(|| format!("verifying predecessor bundle {}", bundle.display()))?;

    let predecessor_plan: ReleasePlan =
        canonical::from_slice(&captured.plan_bytes, "predecessor release plan")?;
    if predecessor_plan.registry != expected.registry
        || summary.release_id != expected.release_id
        || summary.manifest_digest != expected.manifest_digest
    {
        bail!(
            "predecessor bundle {} ({} / {} / {}) does not match planned qualification_predecessor ({} / {} / {})",
            bundle.display(),
            predecessor_plan.registry,
            summary.release_id,
            summary.manifest_digest,
            expected.registry,
            expected.release_id,
            expected.manifest_digest
        );
    }

    let report_path = bundle.join("evidence/build-report.json");
    let report_bytes = capture::control_file(&report_path, "predecessor build report")?;
    canonical::require_canonical(&report_bytes, "predecessor build report")?;
    let captured_entry = captured
        .files
        .iter()
        .find(|file| file.path.as_str() == "evidence/build-report.json")
        .context("verified predecessor bundle lacks evidence/build-report.json")?;
    if Sha256Digest::of_bytes(&report_bytes) != captured_entry.sha256 {
        bail!("predecessor build report changed after bundle verification");
    }

    let report: BuildReportV1 = canonical::from_slice(&report_bytes, "predecessor build report")?;
    let predecessor_plan_digest = Sha256Digest::of_bytes(&captured.plan_bytes);
    report
        .validate(&predecessor_plan, predecessor_plan_digest)
        .context("validating verified predecessor build report")?;
    Ok(report)
}

/// Realized NAR identity of one planned store path before `--check` selection.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RealizedOutputDigest {
    nar_hash: String,
    nar_size: u64,
}

/// Extracts realized `(nar_hash, nar_size)` facts for every planned output from
/// a `nix path-info --json` response.
fn extract_realized_digests<'a>(
    planned: &BTreeMap<&'a str, PlannedNixOutput<'a>>,
    path_info: &serde_json::Value,
) -> Result<BTreeMap<String, RealizedOutputDigest>> {
    let object = path_info
        .as_object()
        .context("Nix path-info response is not an object")?;
    let mut digests = BTreeMap::new();
    for expected in planned.values() {
        let value = object
            .get(expected.store_path)
            .with_context(|| format!("Nix omitted planned store path {}", expected.store_path))?;
        let info: NixPathInfo = serde_json::from_value(value.clone())
            .with_context(|| format!("decoding Nix facts for {}", expected.store_path))?;
        digests.insert(
            expected.store_path.to_owned(),
            RealizedOutputDigest {
                nar_hash: info.nar_hash,
                nar_size: info.nar_size,
            },
        );
    }
    Ok(digests)
}

/// Partitions planned derivations into `(reused_from_predecessor, must_check)`.
///
/// A derivation may reuse the verified predecessor's `--check` attestation only
/// when **every** planned output owned by that derivation matches an entry in
/// `predecessor` on exact `(derivation, output, store_path)`, canonical NAR
/// SHA-256 digest, NAR byte size, and [`ReproducibilityResult::Reproduced`].
/// Any new, changed, missing, or non-reproduced output forces a fresh `--check`.
fn partition_delta_check_derivations<'a>(
    planned: &BTreeMap<&'a str, PlannedNixOutput<'a>>,
    realized: &BTreeMap<String, RealizedOutputDigest>,
    predecessor: &BuildReportV1,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut attested: BTreeMap<(&str, &str, &str), (String, u64)> = BTreeMap::new();
    for output in &predecessor.outputs {
        if output.reproducibility != ReproducibilityResult::Reproduced {
            continue;
        }
        let hash_hex = canonical_sha256_hex(&output.nar_hash)?;
        attested.insert(
            (
                output.derivation.as_str(),
                output.output.as_str(),
                output.store_path.as_str(),
            ),
            (hash_hex, output.nar_size),
        );
    }

    let mut by_derivation: BTreeMap<&str, Vec<&PlannedNixOutput<'a>>> = BTreeMap::new();
    for output in planned.values() {
        by_derivation
            .entry(output.derivation)
            .or_default()
            .push(output);
    }

    let mut reused = Vec::new();
    let mut must_check = Vec::new();
    for (derivation, outputs) in by_derivation {
        let mut all_matched = !outputs.is_empty();
        for output in outputs {
            let Some(current) = realized.get(output.store_path) else {
                all_matched = false;
                break;
            };
            let current_hash = canonical_sha256_hex(&current.nar_hash)?;
            let matched = attested
                .get(&(output.derivation, output.output, output.store_path))
                .is_some_and(|(pred_hash, pred_size)| {
                    *pred_hash == current_hash && *pred_size == current.nar_size
                });
            if !matched {
                all_matched = false;
                break;
            }
        }
        if all_matched {
            reused.push(PathBuf::from(derivation));
        } else {
            must_check.push(PathBuf::from(derivation));
        }
    }
    Ok((reused, must_check))
}

/// Maximum number of store paths checked per `nix path-info` validity batch.
const VALIDITY_BATCH_SIZE: usize = 128;

/// Memoizes `nix derivation show` output maps across repeated equivalent-deriver
/// checks within one build run.
#[derive(Default)]
struct DerivationOutputCache {
    outputs: BTreeMap<String, BTreeMap<String, String>>,
}

impl DerivationOutputCache {
    /// Returns cached outputs for `derivation`, invoking `load` once on miss.
    ///
    /// Failures from `load` are not cached so every subsequent lookup fails
    /// closed rather than concealing an unreadable derivation.
    fn lookup(
        &mut self,
        derivation: &str,
        load: impl FnOnce(&str) -> Result<BTreeMap<String, String>>,
    ) -> Result<&BTreeMap<String, String>> {
        if !self.outputs.contains_key(derivation) {
            let loaded = load(derivation)?;
            self.outputs.insert(derivation.to_owned(), loaded);
        }
        self.outputs
            .get(derivation)
            .with_context(|| format!("cached outputs disappeared for {derivation}"))
    }
}

/// Requires a realized output's recorded deriver to be the planned one or
/// an equivalent derivation.
///
/// Nix records whichever derivation first produced a store path as its
/// deriver. Input-addressed derivations that differ only in fixed-output
/// inputs, such as a source fetch with a different URL list but the same
/// hash, produce the same output paths. A different recorded deriver is
/// accepted only when it is a store derivation whose output of the same
/// name produces exactly the planned store path. The evidence still names
/// the planned derivation.
///
/// The plan names a package alias of a non-default output by the logical
/// output `out`, and a package output built by a separate derivation by its
/// package output name, so the Nix output name is found on the planned
/// derivation: it is the output that produces the planned store path.
///
/// `outputs` returns a derivation's Nix output names and the store path each
/// produces, as read by [`NixRunner::derivation_outputs`].
///
/// # Errors
///
/// Returns an error when no deriver is recorded, when the recorded deriver
/// is not a store derivation, when either derivation's outputs cannot be
/// read, when no output of the planned derivation produces the planned
/// store path, or when the recorded deriver's output of that name is absent
/// or produces a different path.
fn require_equivalent_deriver(
    id: &str,
    recorded: Option<&str>,
    planned: &str,
    store_path: &str,
    mut outputs: impl FnMut(&str) -> Result<BTreeMap<String, String>>,
) -> Result<()> {
    let Some(recorded) = recorded else {
        bail!("realized output {id} has no recorded deriver");
    };
    if recorded == planned {
        return Ok(());
    }
    if !recorded.starts_with("/nix/store/") || !recorded.ends_with(".drv") {
        bail!("realized output {id} names a deriver outside the Nix store: {recorded}");
    }

    let planned_outputs = outputs(planned)
        .with_context(|| format!("reading the outputs of {id}'s planned derivation"))?;
    let Some(output) = planned_outputs
        .iter()
        .find_map(|(name, path)| (path == store_path).then_some(name))
    else {
        bail!("no output of {id}'s planned derivation produces {store_path}");
    };

    let recorded_outputs = outputs(recorded)
        .with_context(|| format!("reading the outputs of {id}'s recorded deriver {recorded}"))?;
    if recorded_outputs.get(output).map(String::as_str) != Some(store_path) {
        bail!("realized output {id} has a different deriver than the plan");
    }
    Ok(())
}

/// Decides which failed repeat builds the plan's registry tier admits.
///
/// Returns each derivation to record as not reproduced, keyed by store path,
/// with the one-line reason its check failed. A tier that does not accept
/// unreproduced outputs fails closed with the full failure report, exactly
/// as the check pass did before tiers could record them.
///
/// # Errors
///
/// Returns the check pass's [`aos_nix::error::NixError::NixBuild`] report
/// when any derivation failed its check and `tier` does not accept
/// unreproduced outputs.
fn admit_check_failures(
    tier: RegistryTier,
    checks: &CheckReport,
) -> Result<BTreeMap<String, String>> {
    if !tier.accepts_not_reproduced_outputs() {
        checks.require_all_reproduced()?;
    }

    let unreproduced = checks
        .failures()
        .iter()
        .map(|failure| (failure.derivation.display().to_string(), failure.reason()))
        .collect();
    Ok(unreproduced)
}

/// The repeat-build pass as the registry tier ran it.
enum RepeatBuild {
    /// Every derivation was repeat-built; the map names those that did not
    /// reproduce, with their reasons.
    Checked(BTreeMap<String, String>),
    /// The tier does not run repeat builds.
    Skipped,
}

impl RepeatBuild {
    /// Returns the recorded repeat-build result for an output's derivation.
    fn result_of(&self, derivation: &str) -> ReproducibilityResult {
        match self {
            Self::Skipped => ReproducibilityResult::NotChecked,
            Self::Checked(unreproduced) if unreproduced.contains_key(derivation) => {
                ReproducibilityResult::NotReproduced
            }
            Self::Checked(_) => ReproducibilityResult::Reproduced,
        }
    }
}

/// Lists every derivation the release records as not reproduced.
fn warn_unreproduced(
    printer: &Printer,
    tier: RegistryTier,
    unreproduced: &BTreeMap<String, String>,
) {
    if unreproduced.is_empty() {
        return;
    }

    printer.warning(&format!(
        "{} derivations did not reproduce under Nix --check; the {tier} registry tier \
         records their outputs as not-reproduced and the release proceeds:",
        unreproduced.len()
    ));
    for (derivation, reason) in unreproduced {
        printer.warning(&format!("  {derivation}: {reason}"));
    }
}

/// Returns whether a planned store `.drv` already exists as a regular file.
fn is_store_derivation_present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Planned `logical-disk` unsigned image assembly derivation and output path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PlannedImageAssembly<'a> {
    derivation: &'a str,
    store_path: &'a str,
}

/// Collects every planned Linux image cell's `logical-disk` unsigned assembly
/// derivation and output store path.
fn planned_image_assemblies(images: &[ImagePlan]) -> Vec<PlannedImageAssembly<'_>> {
    let mut assemblies = Vec::new();
    for image in images {
        for cell in &image.platforms {
            let MatrixCell::Artifact { artifact } = &cell.decision else {
                continue;
            };
            for planned in &artifact.artifacts {
                if planned.id.rsplit('/').next() != Some("logical-disk") {
                    continue;
                }
                if let (Some(derivation), Some(store_path)) =
                    (planned.derivation.as_deref(), planned.store_path.as_deref())
                {
                    assemblies.push(PlannedImageAssembly {
                        derivation,
                        store_path,
                    });
                }
            }
        }
    }
    assemblies
}

/// Returns the sorted unique union of package, image assembly, and container
/// derivations that must exist in the Nix store before realization.
fn collect_all_planned_derivations(
    package_derivations: &[PathBuf],
    image_assemblies: &[PlannedImageAssembly<'_>],
    containers: &[ContainerPlan],
) -> Vec<PathBuf> {
    package_derivations
        .iter()
        .cloned()
        .chain(
            image_assemblies
                .iter()
                .map(|assembly| PathBuf::from(assembly.derivation)),
        )
        .chain(
            containers
                .iter()
                .map(|container| PathBuf::from(&container.derivation)),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Returns the sorted unique unsigned image assembly derivations whose output
/// store path is not yet valid in `valid_outputs`.
fn select_unrealized_image_assemblies(
    assemblies: &[PlannedImageAssembly<'_>],
    valid_outputs: &BTreeSet<String>,
) -> Vec<PathBuf> {
    assemblies
        .iter()
        .filter(|assembly| !valid_outputs.contains(assembly.store_path))
        .map(|assembly| PathBuf::from(assembly.derivation))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Verifies every planned `logical-disk` unsigned image assembly output path
/// in the Nix store and realizes any unrealized derivations.
fn realize_planned_image_assemblies(
    nix: &NixRunner,
    image_assemblies: &[PlannedImageAssembly<'_>],
    printer: &Printer,
) -> Result<()> {
    if image_assemblies.is_empty() {
        return Ok(());
    }

    let image_output_paths = image_assemblies
        .iter()
        .map(|assembly| PathBuf::from(assembly.store_path))
        .collect::<Vec<_>>();
    let valid_image_outputs = query_valid_store_paths(
        &image_output_paths,
        |path| fs::symlink_metadata(path).is_ok(),
        |batch| nix.path_info_json(batch),
    );
    let unrealized = select_unrealized_image_assemblies(image_assemblies, &valid_image_outputs);
    let total_derivations = image_assemblies
        .iter()
        .map(|assembly| assembly.derivation)
        .collect::<BTreeSet<_>>()
        .len();

    if unrealized.is_empty() {
        printer.info(&format!(
            "All {} planned unsigned image assembly output(s) from {} derivation(s) are already \
             valid in the Nix store; skipping image assembly realization",
            image_assemblies.len(),
            total_derivations
        ));
        return Ok(());
    }

    printer.info(&format!(
        "Realizing {} unrealized planned unsigned image assembly derivation(s) ({} of {} already \
         valid in the Nix store)...",
        unrealized.len(),
        total_derivations.saturating_sub(unrealized.len()),
        total_derivations
    ));
    nix.realise_derivations(&unrealized, false)
}

/// Platforms, image cells, and containers whose planned derivations are missing from the store.
struct MissingInstantiationTargets<'a> {
    missing_derivations: BTreeSet<&'a Path>,
    package_platforms: Vec<Platform>,
    images: Vec<(&'a str, Platform)>,
    containers: Vec<&'a str>,
}

/// Partitions planned derivations by store presence and selects only the
/// package platforms, image cells, and containers that own at least one
/// missing `.drv`.
fn select_missing_instantiation_targets<'a>(
    packages: &'a [PackagePlan],
    images: &'a [ImagePlan],
    containers: &'a [ContainerPlan],
    planned_derivations: &'a [PathBuf],
    is_present: impl Fn(&Path) -> bool,
) -> MissingInstantiationTargets<'a> {
    let missing_derivations: BTreeSet<&'a Path> = planned_derivations
        .iter()
        .map(PathBuf::as_path)
        .filter(|path| !is_present(path))
        .collect();
    if missing_derivations.is_empty() {
        return MissingInstantiationTargets {
            missing_derivations,
            package_platforms: Vec::new(),
            images: Vec::new(),
            containers: Vec::new(),
        };
    }

    let mut package_platforms = BTreeSet::new();
    for package in packages {
        for cell in &package.platforms {
            let MatrixCell::Artifact { artifact } = &cell.decision else {
                continue;
            };
            if artifact.artifacts.iter().any(|planned| {
                planned
                    .derivation
                    .as_deref()
                    .is_some_and(|drv| missing_derivations.contains(Path::new(drv)))
            }) {
                package_platforms.insert(cell.platform);
            }
        }
    }

    let mut missing_images = BTreeSet::new();
    for image in images {
        for cell in &image.platforms {
            let MatrixCell::Artifact { artifact } = &cell.decision else {
                continue;
            };
            if artifact.artifacts.iter().any(|planned| {
                planned
                    .derivation
                    .as_deref()
                    .is_some_and(|drv| missing_derivations.contains(Path::new(drv)))
            }) {
                missing_images.insert((image.system_variant.as_str(), cell.platform));
            }
        }
    }

    let mut missing_containers = BTreeSet::new();
    for container in containers {
        if missing_derivations.contains(Path::new(&container.derivation)) {
            missing_containers.insert(container.nix_attribute.as_str());
        }
    }

    MissingInstantiationTargets {
        missing_derivations,
        package_platforms: package_platforms.into_iter().collect(),
        images: missing_images.into_iter().collect(),
        containers: missing_containers.into_iter().collect(),
    }
}

/// Runs instantiation for every missing package platform, image cell, and
/// container concurrently and verifies that every missing planned derivation
/// was produced.
fn instantiate_missing_targets<FP, FI, FC>(
    targets: &MissingInstantiationTargets<'_>,
    instantiate_package_platform: FP,
    instantiate_image: FI,
    instantiate_container: FC,
) -> Result<()>
where
    FP: Fn(Platform) -> Result<Vec<PathBuf>> + Sync,
    FI: Fn(&str, Platform) -> Result<PathBuf> + Sync,
    FC: Fn(&str) -> Result<PathBuf> + Sync,
{
    if targets.missing_derivations.is_empty() {
        return Ok(());
    }

    let (package_results, image_results, container_results) = std::thread::scope(|scope| {
        let package_handles = targets
            .package_platforms
            .iter()
            .copied()
            .map(|platform| {
                let runner = &instantiate_package_platform;
                (platform, scope.spawn(move || runner(platform)))
            })
            .collect::<Vec<_>>();
        let image_handles = targets
            .images
            .iter()
            .copied()
            .map(|(variant, platform)| {
                let runner = &instantiate_image;
                (
                    variant,
                    platform,
                    scope.spawn(move || runner(variant, platform)),
                )
            })
            .collect::<Vec<_>>();
        let container_handles = targets
            .containers
            .iter()
            .copied()
            .map(|attribute| {
                let runner = &instantiate_container;
                (attribute, scope.spawn(move || runner(attribute)))
            })
            .collect::<Vec<_>>();

        let package_results = package_handles
            .into_iter()
            .map(|(platform, handle)| {
                let outcome = handle.join().map_err(|_| {
                    anyhow::anyhow!("package instantiation thread panicked for {platform}")
                })?;
                outcome.with_context(|| format!("instantiating release packages for {platform}"))
            })
            .collect::<Vec<_>>();

        let image_results = image_handles
            .into_iter()
            .map(|(variant, platform, handle)| {
                let outcome = handle.join().map_err(|_| {
                    anyhow::anyhow!(
                        "image instantiation thread panicked for {variant} on {platform}"
                    )
                })?;
                outcome.with_context(|| format!("instantiating image {variant} for {platform}"))
            })
            .collect::<Vec<_>>();

        let container_results = container_handles
            .into_iter()
            .map(|(attribute, handle)| {
                let outcome = handle.join().map_err(|_| {
                    anyhow::anyhow!("container instantiation thread panicked for {attribute}")
                })?;
                outcome.with_context(|| format!("instantiating container {attribute}"))
            })
            .collect::<Vec<_>>();

        (package_results, image_results, container_results)
    });

    let mut instantiated = BTreeSet::new();
    for result in package_results {
        instantiated.extend(result?);
    }
    for result in image_results {
        instantiated.insert(result?);
    }
    for result in container_results {
        instantiated.insert(result?);
    }

    let missing = targets
        .missing_derivations
        .iter()
        .filter(|derivation| !instantiated.contains(**derivation))
        .map(|derivation| derivation.display().to_string())
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        bail!(
            "current source did not instantiate planned derivations: {}",
            missing.join(", ")
        );
    }

    Ok(())
}

/// Queries Nix validity in batches for store paths already present on disk.
///
/// Any batch whose query fails is treated conservatively as invalid so its
/// derivations are passed to `nix-store --realise`.
fn query_valid_store_paths(
    paths: &[PathBuf],
    is_present: impl Fn(&Path) -> bool,
    query_batch: impl Fn(&[PathBuf]) -> Result<serde_json::Value>,
) -> BTreeSet<String> {
    let existing = paths
        .iter()
        .filter(|path| is_present(path))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    let mut valid = BTreeSet::new();
    for batch in existing.chunks(VALIDITY_BATCH_SIZE) {
        let Ok(value) = query_batch(batch) else {
            continue;
        };
        let Some(object) = value.as_object() else {
            continue;
        };
        for path in batch {
            let key = path.to_string_lossy();
            if object
                .get(key.as_ref())
                .is_some_and(|entry| !entry.is_null())
            {
                valid.insert(key.into_owned());
            }
        }
    }
    valid
}

/// Returns the sorted unique derivations that still have at least one planned
/// output absent from `valid_outputs`.
fn select_unrealized_derivations<'a>(
    planned: &BTreeMap<&'a str, PlannedNixOutput<'a>>,
    valid_outputs: &BTreeSet<String>,
) -> Vec<PathBuf> {
    planned
        .values()
        .filter(|output| !valid_outputs.contains(output.store_path))
        .map(|output| PathBuf::from(output.derivation))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn instantiate_planned_roots(
    nix: &NixRunner,
    plan: &ReleasePlan,
    planned_derivations: &[PathBuf],
    printer: &Printer,
) -> Result<()> {
    let targets = select_missing_instantiation_targets(
        &plan.packages,
        &plan.images,
        &plan.containers,
        planned_derivations,
        is_store_derivation_present,
    );
    if targets.missing_derivations.is_empty() {
        printer.info(&format!(
            "All {} planned derivations already exist in the Nix store; skipping instantiation",
            planned_derivations.len()
        ));
        return Ok(());
    }

    printer.info(&format!(
        "Instantiating {} missing planned derivation(s) across {} package platform(s), \
         {} image cell(s), and {} container(s)...",
        targets.missing_derivations.len(),
        targets.package_platforms.len(),
        targets.images.len(),
        targets.containers.len()
    ));

    // Instantiate exactly as `step plan` evaluated: the native platform
    // without `crossSystem`, because passing it selects a cross stdenv whose
    // derivations differ from the planned native ones, and pass the planned
    // release version via `--argstr releaseVersion` for system/container roots.
    let build_platform: String =
        serde_json::from_value(nix.eval_json("stdenv.buildPlatform.system")?)
            .context("decoding the native Nix build platform")?;
    let cross_target =
        |platform: Platform| (platform.as_str() != build_platform).then_some(platform.as_str());
    let release_platforms = Platform::ALL.map(Platform::as_str);

    instantiate_missing_targets(
        &targets,
        |platform| {
            nix.instantiate_all_for_target(
                "releasePackageDerivationRoots",
                cross_target(platform),
                &release_platforms,
            )
        },
        |variant, platform| {
            let attribute = format!("systems.{variant}.config.system.build.unsignedImageAssembly");
            nix.instantiate_for_release(&attribute, cross_target(platform), &plan.version)
        },
        |container_attr| {
            let attribute = format!("{container_attr}.publicationInputs");
            nix.instantiate_for_release(&attribute, None, &plan.version)
        },
    )
}

fn build_journal(
    plan_digest: Sha256Digest,
    started_at: &str,
    completed_at: &str,
    report: &[u8],
    sbom: &[u8],
) -> Result<Vec<u8>> {
    let planned = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_string(),
        sequence: 1,
        previous_entry_digest: None,
        plan_digest,
        manifest_digest: None,
        prior_state: None,
        new_state: ReleaseState::Planned,
        destination: None,
        operation_ids: vec!["release-plan".to_string()],
        attachments: vec![],
        recorded_at: started_at.to_string(),
    };
    planned.validate()?;
    let planned_digest = planned.digest()?;
    let built = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_string(),
        sequence: 2,
        previous_entry_digest: Some(planned_digest),
        plan_digest,
        manifest_digest: None,
        prior_state: Some(ReleaseState::Planned),
        new_state: ReleaseState::Built,
        destination: None,
        operation_ids: vec!["nix-realise-check".to_string()],
        attachments: vec![Sha256Digest::of_bytes(report), Sha256Digest::of_bytes(sbom)],
        recorded_at: completed_at.to_string(),
    };
    built.validate()?;
    aos_release_format::verify::verify_journal(&[planned.clone(), built.clone()])?;

    let mut bytes = canonical::to_vec(&planned)?;
    bytes.push(b'\n');
    bytes.extend(canonical::to_vec(&built)?);
    bytes.push(b'\n');
    Ok(bytes)
}

fn persist_build_tree(
    output: &Path,
    plan: &[u8],
    report: &[u8],
    sbom: &[u8],
    journal: &[u8],
) -> Result<()> {
    if output.exists() {
        bail!("build evidence output already exists: {}", output.display());
    }
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".tmp-build-")
        .tempdir_in(parent)?;
    let root = temporary.path().join("tree");
    fs::create_dir_all(root.join("evidence"))?;
    write_synced(&root.join("release-plan.json"), plan)?;
    write_synced(&root.join("evidence/build-report.json"), report)?;
    write_synced(&root.join("evidence/sbom.spdx.json"), sbom)?;
    write_synced(&root.join("release-journal.jsonl"), journal)?;
    File::open(root.join("evidence"))?.sync_all()?;
    File::open(&root)?.sync_all()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &root,
        rustix::fs::CWD,
        output,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .with_context(|| format!("installing new build evidence tree {}", output.display()))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn require_utc_time(value: &str, label: &str) -> Result<std::time::SystemTime> {
    aos_release_format::validation::parse_utc_rfc3339(value, label)
}

#[cfg(test)]
mod tests {
    use aos_nix::CheckFailure;

    use super::*;

    const PLANNED_DRV: &str = "/nix/store/k7gj3crbgracfq1wnn39g7jsc87df0jz-glibc-2.39.drv";
    const EQUIVALENT_DRV: &str = "/nix/store/1sfvcsz3kqc7a4xfy114x3yycsa61rxv-glibc-2.39.drv";
    const MAIN_PATH: &str = "/nix/store/49br0y2s9c52ln7bxph87faa3kdkiyfz-glibc-2.39";
    const GETENT_PATH: &str = "/nix/store/l8l50qx80k70lclql35krjs6kris01pb-glibc-2.39-getent";

    /// Lists the planned and equivalent derivations' `out` and `getent`
    /// outputs, with the recorded deriver's `getent` producing `getent`.
    fn outputs(getent: &'static str) -> impl Fn(&str) -> Result<BTreeMap<String, String>> {
        move |derivation| {
            let getent = match derivation {
                PLANNED_DRV => GETENT_PATH,
                EQUIVALENT_DRV => getent,
                _ => bail!("unexpected derivation {derivation}"),
            };
            Ok(BTreeMap::from([
                ("out".to_string(), MAIN_PATH.to_string()),
                ("getent".to_string(), getent.to_string()),
            ]))
        }
    }

    #[test]
    fn planned_deriver_is_accepted_without_a_lookup() -> Result<()> {
        require_equivalent_deriver("id", Some(PLANNED_DRV), PLANNED_DRV, GETENT_PATH, |_| {
            bail!("the planned deriver needs no lookup")
        })
    }

    #[test]
    fn equivalent_deriver_producing_the_planned_output_is_accepted() -> Result<()> {
        require_equivalent_deriver(
            "id",
            Some(EQUIVALENT_DRV),
            PLANNED_DRV,
            GETENT_PATH,
            outputs(GETENT_PATH),
        )
    }

    #[test]
    fn equivalence_uses_the_nix_output_not_the_logical_out_name() {
        // The recorded deriver's `out` is the shared main path, so a check on
        // the logical name would compare the wrong output.
        let result = require_equivalent_deriver(
            "id",
            Some(EQUIVALENT_DRV),
            PLANNED_DRV,
            GETENT_PATH,
            outputs("/nix/store/hsjw5riiksy5w04rc4413asvr5c4k9h7-glibc-2.39-getent"),
        );

        assert!(result.is_err_and(|error| error.to_string().contains("different deriver")));
    }

    #[test]
    fn separately_built_outputs_compare_their_own_output_name() -> Result<()> {
        // A package output such as glibc's `bin` can be the `out` of a
        // separate utilities derivation; the plan records that derivation.
        let planned = "/nix/store/m4lhxxij7p4zkcs17z48pmiab56rpgyl-glibc-2.39-utilities.drv";
        let recorded = "/nix/store/0c7kahqpg2c3nqm8cp7n0rc4f5b1n2ha-glibc-2.39-utilities.drv";
        let utilities = "/nix/store/9xyc5f1bzwdmvd0gv8grd0p8a0b5h0mx-glibc-2.39-utilities";

        require_equivalent_deriver("id", Some(recorded), planned, utilities, |derivation| {
            if derivation != planned && derivation != recorded {
                bail!("unexpected derivation {derivation}");
            }
            Ok(BTreeMap::from([("out".to_string(), utilities.to_string())]))
        })
    }

    #[test]
    fn planned_derivation_must_produce_the_planned_path() {
        let result = require_equivalent_deriver(
            "id",
            Some(EQUIVALENT_DRV),
            PLANNED_DRV,
            "/nix/store/mlpmyg9jpridbzyjk4327mzw7hj175j2-other",
            outputs(GETENT_PATH),
        );

        assert!(result.is_err_and(|error| error.to_string().contains("no output")));
    }

    #[test]
    fn recorded_deriver_must_have_the_planned_output() {
        let result = require_equivalent_deriver(
            "id",
            Some(EQUIVALENT_DRV),
            PLANNED_DRV,
            GETENT_PATH,
            |derivation| {
                let mut outputs = outputs(GETENT_PATH)(derivation)?;
                if derivation == EQUIVALENT_DRV {
                    outputs.remove("getent");
                }
                Ok(outputs)
            },
        );

        assert!(result.is_err_and(|error| error.to_string().contains("different deriver")));
    }

    #[test]
    fn missing_or_foreign_derivers_are_rejected() {
        let missing =
            require_equivalent_deriver("id", None, PLANNED_DRV, GETENT_PATH, outputs(GETENT_PATH));
        let foreign = require_equivalent_deriver(
            "id",
            Some("/tmp/glibc-2.39.drv"),
            PLANNED_DRV,
            GETENT_PATH,
            outputs(GETENT_PATH),
        );

        assert!(missing.is_err());
        assert!(foreign.is_err());
    }

    #[test]
    fn unreadable_outputs_fail_closed() {
        let result = require_equivalent_deriver(
            "id",
            Some(EQUIVALENT_DRV),
            PLANNED_DRV,
            GETENT_PATH,
            |_| bail!("derivation is not valid"),
        );

        assert!(result.is_err());
    }

    #[test]
    fn journal_records_only_direct_planned_to_built_transition() -> Result<()> {
        let bytes = build_journal(
            Sha256Digest::of_bytes("plan"),
            "2026-09-03T00:00:00Z",
            "2026-09-03T01:00:00Z",
            b"report",
            b"sbom",
        )?;
        let lines = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| canonical::from_slice(line, "test journal"))
            .collect::<Result<Vec<JournalEntry>>>()?;

        assert_eq!(lines.len(), 2);
        assert_eq!(
            aos_release_format::verify::verify_journal(&lines)?.global,
            ReleaseState::Built
        );
        Ok(())
    }

    #[test]
    fn evidence_tree_never_replaces_an_existing_output() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let output = temporary.path().join("build");
        persist_build_tree(&output, b"plan", b"report", b"sbom", b"journal")?;
        assert!(persist_build_tree(&output, b"other", b"other", b"other", b"other").is_err());
        assert_eq!(fs::read(output.join("release-plan.json"))?, b"plan");
        Ok(())
    }

    fn failed_check(derivation: &str, exit_code: i32, detail: &str) -> CheckFailure {
        CheckFailure {
            derivation: PathBuf::from(derivation),
            exit_code: Some(exit_code),
            detail: detail.to_owned(),
        }
    }

    fn mixed_check_pass() -> CheckReport {
        CheckReport::new(
            3,
            vec![
                failed_check(
                    "/nix/store/a-nondeterministic.drv",
                    104,
                    "error: derivation '/nix/store/a-nondeterministic.drv' may not be deterministic",
                ),
                failed_check(
                    "/nix/store/b-overloaded.drv",
                    100,
                    "building...\nerror: builder for '/nix/store/b-overloaded.drv' failed",
                ),
            ],
        )
    }

    #[test]
    fn testing_tier_records_failed_checks_against_their_outputs() -> Result<()> {
        let unreproduced = admit_check_failures(RegistryTier::Testing, &mixed_check_pass())?;

        assert_eq!(
            unreproduced
                .get("/nix/store/a-nondeterministic.drv")
                .map(String::as_str),
            Some("error: derivation '/nix/store/a-nondeterministic.drv' may not be deterministic")
        );
        assert_eq!(
            unreproduced
                .get("/nix/store/b-overloaded.drv")
                .map(String::as_str),
            Some("error: builder for '/nix/store/b-overloaded.drv' failed")
        );

        // Every output of a failed derivation is unreproduced; others are not.
        let repeat_build = RepeatBuild::Checked(unreproduced);
        assert_eq!(
            repeat_build.result_of("/nix/store/a-nondeterministic.drv"),
            ReproducibilityResult::NotReproduced
        );
        assert_eq!(
            repeat_build.result_of("/nix/store/b-overloaded.drv"),
            ReproducibilityResult::NotReproduced
        );
        assert_eq!(
            repeat_build.result_of("/nix/store/c-reproduced.drv"),
            ReproducibilityResult::Reproduced
        );
        Ok(())
    }

    #[test]
    fn production_tier_fails_closed_on_any_failed_check() {
        let error = admit_check_failures(RegistryTier::Production, &mixed_check_pass())
            .expect_err("production must not record unreproduced outputs");

        let Some(aos_nix::error::NixError::NixBuild { exit_code, stderr }) =
            error.downcast_ref::<aos_nix::error::NixError>()
        else {
            panic!("expected the check pass's Nix build report, got {error:#}");
        };
        assert_eq!(*exit_code, 104);
        assert!(stderr.contains("/nix/store/a-nondeterministic.drv (exit code 104)"));
        assert!(stderr.contains("/nix/store/b-overloaded.drv (exit code 100)"));
    }

    #[test]
    fn every_tier_admits_a_fully_reproduced_check_pass() -> Result<()> {
        let clean = CheckReport::new(3, vec![]);

        for tier in [RegistryTier::Production, RegistryTier::Testing] {
            let unreproduced = admit_check_failures(tier, &clean)?;
            assert!(unreproduced.is_empty());
            assert_eq!(
                RepeatBuild::Checked(unreproduced).result_of("/nix/store/a-x.drv"),
                ReproducibilityResult::Reproduced
            );
        }
        Ok(())
    }

    #[test]
    fn skipped_repeat_builds_record_every_output_as_not_checked() {
        assert_eq!(
            RepeatBuild::Skipped.result_of("/nix/store/a-x.drv"),
            ReproducibilityResult::NotChecked
        );
    }

    #[test]
    fn only_production_requires_repeat_builds() {
        assert!(RegistryTier::Production.requires_repeat_build_check());
        assert!(!RegistryTier::Testing.requires_repeat_build_check());
    }

    #[test]
    fn timestamps_must_be_real_utc_rfc3339_values() {
        assert!(require_utc_time("2026-09-03T00:00:00Z", "time").is_ok());
        assert!(require_utc_time("2026-99-99T00:00:00Z", "time").is_err());
        assert!(require_utc_time("2026-09-03T00:00:00+01:00", "time").is_err());
    }

    #[test]
    fn derivation_output_cache_memoizes_repeated_equivalent_deriver_lookups() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let loads = AtomicUsize::new(0);
        let mut cache = DerivationOutputCache::default();
        let loader = outputs(GETENT_PATH);

        for (id, store_path) in [("main", MAIN_PATH), ("getent", GETENT_PATH)] {
            require_equivalent_deriver(
                id,
                Some(EQUIVALENT_DRV),
                PLANNED_DRV,
                store_path,
                |derivation| {
                    cache
                        .lookup(derivation, |path| {
                            loads.fetch_add(1, Ordering::SeqCst);
                            loader(path)
                        })
                        .cloned()
                },
            )?;
        }

        assert_eq!(
            loads.load(Ordering::SeqCst),
            2,
            "each distinct derivation should be queried only once across multiple outputs"
        );

        let failed_loads = AtomicUsize::new(0);
        for _ in 0..2 {
            let err = cache.lookup("/nix/store/missing.drv", |_| {
                failed_loads.fetch_add(1, Ordering::SeqCst);
                bail!("transient read failure")
            });
            assert!(err.is_err());
        }
        assert_eq!(
            failed_loads.load(Ordering::SeqCst),
            2,
            "failed lookups must not be cached"
        );
        Ok(())
    }

    fn planned_cell(
        platform: Platform,
        id: &str,
        drv: &str,
        store_path: &str,
    ) -> aos_release_format::plan::PlatformCell<aos_release_format::plan::PlannedArtifactSet> {
        aos_release_format::plan::PlatformCell {
            platform,
            decision: MatrixCell::Artifact {
                artifact: aos_release_format::plan::PlannedArtifactSet {
                    artifacts: vec![aos_release_format::plan::PlannedArtifact {
                        id: id.to_owned(),
                        derivation: Some(drv.to_owned()),
                        output: Some("out".to_owned()),
                        store_path: Some(store_path.to_owned()),
                        source_store_paths: Vec::new(),
                    }],
                },
            },
        }
    }

    #[test]
    fn instantiate_skips_when_all_planned_derivations_exist_as_regular_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let drv_x86 = dir.path().join("x86.drv");
        let drv_arm = dir.path().join("arm.drv");
        fs::write(&drv_x86, b"drv")?;
        fs::write(&drv_arm, b"drv")?;

        let packages = vec![PackagePlan {
            name: "example".to_owned(),
            publication: None,
            platform_versions: BTreeMap::new(),
            platforms: vec![
                planned_cell(
                    Platform::X86_64Linux,
                    "package/example/x86_64-linux/out",
                    &drv_x86.display().to_string(),
                    MAIN_PATH,
                ),
                planned_cell(
                    Platform::Aarch64Linux,
                    "package/example/aarch64-linux/out",
                    &drv_arm.display().to_string(),
                    GETENT_PATH,
                ),
            ],
        }];
        let planned_drvs = vec![drv_x86.clone(), drv_arm.clone()];

        let targets = select_missing_instantiation_targets(
            &packages,
            &[],
            &[],
            &planned_drvs,
            is_store_derivation_present,
        );
        assert!(targets.missing_derivations.is_empty());
        assert!(targets.package_platforms.is_empty());
        assert!(targets.images.is_empty());
        assert!(targets.containers.is_empty());

        instantiate_missing_targets(
            &targets,
            |_| bail!("package instantiation must be skipped when all .drv files exist"),
            |_, _| bail!("image instantiation must be skipped when all .drv files exist"),
            |_| bail!("container instantiation must be skipped when all .drv files exist"),
        )?;

        #[cfg(unix)]
        {
            let link_drv = dir.path().join("symlink.drv");
            std::os::unix::fs::symlink(&drv_x86, &link_drv)?;
            assert!(
                !is_store_derivation_present(&link_drv),
                "symlinks must not satisfy store derivation presence checks"
            );
        }
        Ok(())
    }

    #[test]
    fn instantiate_runs_only_missing_platforms_and_images_concurrently() -> Result<()> {
        use std::sync::{Arc, Barrier, Mutex};

        let dir = tempfile::tempdir()?;
        let present_pkg = dir.path().join("present-x86.drv");
        let missing_arm_pkg = dir.path().join("missing-arm.drv");
        let missing_darwin_pkg = dir.path().join("missing-darwin.drv");
        let present_img = dir.path().join("present-img.drv");
        let missing_img = dir.path().join("missing-img.drv");
        fs::write(&present_pkg, b"drv")?;
        fs::write(&present_img, b"drv")?;

        let packages = vec![PackagePlan {
            name: "example".to_owned(),
            publication: None,
            platform_versions: BTreeMap::new(),
            platforms: vec![
                planned_cell(
                    Platform::X86_64Linux,
                    "package/example/x86_64-linux/out",
                    &present_pkg.display().to_string(),
                    MAIN_PATH,
                ),
                planned_cell(
                    Platform::Aarch64Linux,
                    "package/example/aarch64-linux/out",
                    &missing_arm_pkg.display().to_string(),
                    MAIN_PATH,
                ),
                planned_cell(
                    Platform::Aarch64Darwin,
                    "package/example/aarch64-darwin/out",
                    &missing_darwin_pkg.display().to_string(),
                    MAIN_PATH,
                ),
            ],
        }];
        let images = vec![ImagePlan {
            system_variant: "server".to_owned(),
            platforms: vec![
                planned_cell(
                    Platform::X86_64Linux,
                    "image/server/x86_64-linux/logical-disk",
                    &present_img.display().to_string(),
                    MAIN_PATH,
                ),
                planned_cell(
                    Platform::Aarch64Linux,
                    "image/server/aarch64-linux/logical-disk",
                    &missing_img.display().to_string(),
                    GETENT_PATH,
                ),
            ],
        }];
        let planned_drvs = vec![
            present_pkg,
            missing_arm_pkg.clone(),
            missing_darwin_pkg.clone(),
            present_img,
            missing_img.clone(),
        ];

        let targets = select_missing_instantiation_targets(
            &packages,
            &images,
            &[],
            &planned_drvs,
            is_store_derivation_present,
        );
        assert_eq!(
            targets.package_platforms,
            vec![Platform::Aarch64Linux, Platform::Aarch64Darwin]
        );
        assert_eq!(targets.images, vec![("server", Platform::Aarch64Linux)]);

        // A 3-party barrier only completes if all 2 missing package platforms
        // and the 1 missing image cell execute concurrently.
        let barrier = Arc::new(Barrier::new(3));
        let seen_platforms = Arc::new(Mutex::new(BTreeSet::new()));
        instantiate_missing_targets(
            &targets,
            |platform| {
                barrier.wait();
                seen_platforms
                    .lock()
                    .map_err(|_| anyhow::anyhow!("poisoned"))?
                    .insert(platform);
                match platform {
                    Platform::Aarch64Linux => Ok(vec![missing_arm_pkg.clone()]),
                    Platform::Aarch64Darwin => Ok(vec![missing_darwin_pkg.clone()]),
                    other => bail!("unexpected platform {other}"),
                }
            },
            |variant, platform| {
                barrier.wait();
                assert_eq!(variant, "server");
                assert_eq!(platform, Platform::Aarch64Linux);
                Ok(missing_img.clone())
            },
            |_| bail!("no container should be instantiated"),
        )?;
        assert_eq!(
            *seen_platforms
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned"))?,
            BTreeSet::from([Platform::Aarch64Linux, Platform::Aarch64Darwin])
        );

        // Fail closed when instantiation omits any missing planned derivation.
        let err = instantiate_missing_targets(
            &targets,
            |_| Ok(Vec::new()),
            |_, _| Ok(missing_img.clone()),
            |_| bail!("no container should be instantiated"),
        )
        .expect_err("omitted missing derivation must fail closed");
        assert!(
            err.to_string()
                .contains("did not instantiate planned derivations"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn unrealized_derivation_filtering_keeps_only_derivations_with_invalid_outputs() {
        let valid_only_drv = "/nix/store/11111111111111111111111111111111-valid.drv";
        let valid_only_out = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-valid";
        let partial_drv = "/nix/store/22222222222222222222222222222222-partial.drv";
        let partial_out_valid = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-partial";
        let partial_out_missing = "/nix/store/cccccccccccccccccccccccccccccccc-partial-dev";
        let failing_batch_drv = "/nix/store/33333333333333333333333333333333-corrupt.drv";
        let failing_batch_out = "/nix/store/dddddddddddddddddddddddddddddddd-corrupt";

        let make_output =
            |drv: &'static str, out: &'static str, store_path: &'static str| PlannedNixOutput {
                package: "example",
                version: "1.0.0",
                license_expression: "Apache-2.0",
                source_store_paths: &[],
                platform: Platform::X86_64Linux,
                derivation: drv,
                output: out,
                store_path,
            };

        let planned = BTreeMap::from([
            (
                "valid/out",
                make_output(valid_only_drv, "out", valid_only_out),
            ),
            (
                "partial/out",
                make_output(partial_drv, "out", partial_out_valid),
            ),
            (
                "partial/dev",
                make_output(partial_drv, "dev", partial_out_missing),
            ),
            (
                "corrupt/out",
                make_output(failing_batch_drv, "out", failing_batch_out),
            ),
        ]);

        let all_paths = planned
            .values()
            .map(|output| PathBuf::from(output.store_path))
            .collect::<Vec<_>>();

        // `partial_out_missing` is absent on disk; `failing_batch_out` returns
        // null from Nix path-info (invalid/unregistered).
        let valid = query_valid_store_paths(
            &all_paths,
            |path| path != Path::new(partial_out_missing),
            |batch| {
                assert!(
                    !batch.contains(&PathBuf::from(partial_out_missing)),
                    "paths missing on disk must not be passed to nix path-info"
                );
                Ok(serde_json::json!({
                    valid_only_out: { "narSize": 10 },
                    partial_out_valid: { "narSize": 20 },
                    failing_batch_out: null,
                }))
            },
        );

        assert_eq!(
            valid,
            BTreeSet::from([valid_only_out.to_owned(), partial_out_valid.to_owned()])
        );
        assert_eq!(
            select_unrealized_derivations(&planned, &valid),
            vec![PathBuf::from(partial_drv), PathBuf::from(failing_batch_drv)]
        );

        // If `nix path-info` fails for a batch, every path in that batch is
        // conservatively treated as unrealized.
        let none_valid = query_valid_store_paths(
            &all_paths,
            |_| true,
            |_| bail!("nix path-info failed for batch"),
        );
        assert!(none_valid.is_empty());
        assert_eq!(
            select_unrealized_derivations(&planned, &none_valid).len(),
            3
        );
    }

    #[test]
    fn delta_check_reuses_unchanged_reproduced_derivations_and_checks_any_change() -> Result<()> {
        let unchanged_drv = "/nix/store/11111111111111111111111111111111-unchanged.drv";
        let unchanged_out = "/nix/store/11111111111111111111111111111111-unchanged";
        let hash_changed_drv = "/nix/store/22222222222222222222222222222222-hash-changed.drv";
        let hash_changed_out = "/nix/store/22222222222222222222222222222222-hash-changed";
        let not_repro_drv = "/nix/store/33333333333333333333333333333333-not-repro.drv";
        let not_repro_out = "/nix/store/33333333333333333333333333333333-not-repro";
        let new_drv = "/nix/store/44444444444444444444444444444444-brand-new.drv";
        let new_out = "/nix/store/44444444444444444444444444444444-brand-new";
        let multi_drv = "/nix/store/55555555555555555555555555555555-multi.drv";
        let multi_out_a = "/nix/store/55555555555555555555555555555555-multi";
        let multi_out_b = "/nix/store/55555555555555555555555555555555-multi-dev";

        let make_planned =
            |drv: &'static str, out: &'static str, store_path: &'static str| PlannedNixOutput {
                package: "pkg",
                version: "1.0.0",
                license_expression: "Apache-2.0",
                source_store_paths: &[],
                platform: Platform::X86_64Linux,
                derivation: drv,
                output: out,
                store_path,
            };

        let planned = BTreeMap::from([
            (
                "unchanged/out",
                make_planned(unchanged_drv, "out", unchanged_out),
            ),
            (
                "hash-changed/out",
                make_planned(hash_changed_drv, "out", hash_changed_out),
            ),
            (
                "not-repro/out",
                make_planned(not_repro_drv, "out", not_repro_out),
            ),
            ("new/out", make_planned(new_drv, "out", new_out)),
            ("multi/out", make_planned(multi_drv, "out", multi_out_a)),
            ("multi/dev", make_planned(multi_drv, "dev", multi_out_b)),
        ]);

        let hash_a = format!("sha256:{}", "aa".repeat(32));
        let hash_b = format!("sha256:{}", "bb".repeat(32));
        let hash_c = format!("sha256:{}", "cc".repeat(32));

        let make_evidence = |id: &str,
                             drv: &str,
                             out: &str,
                             store_path: &str,
                             nar_hash: &str,
                             nar_size: u64,
                             repro: ReproducibilityResult| {
            BuildOutputEvidence {
                id: id.to_owned(),
                package: "pkg".to_owned(),
                version: "1.0.0".to_owned(),
                license_expression: "Apache-2.0".to_owned(),
                source_store_paths: Vec::new(),
                platform: Platform::X86_64Linux,
                derivation: drv.to_owned(),
                output: out.to_owned(),
                store_path: store_path.to_owned(),
                nar_hash: nar_hash.to_owned(),
                nar_size,
                closure_size: nar_size,
                references: Vec::new(),
                reproducibility: repro,
            }
        };

        let predecessor = BuildReportV1 {
            schema_version: BUILD_REPORT_V1.to_owned(),
            plan_digest: Sha256Digest::of_bytes(b"predecessor-plan"),
            source_commit: "0".repeat(40),
            outputs: vec![
                make_evidence(
                    "unchanged/out",
                    unchanged_drv,
                    "out",
                    unchanged_out,
                    &hash_a,
                    100,
                    ReproducibilityResult::Reproduced,
                ),
                make_evidence(
                    "hash-changed/out",
                    hash_changed_drv,
                    "out",
                    hash_changed_out,
                    &hash_a,
                    200,
                    ReproducibilityResult::Reproduced,
                ),
                make_evidence(
                    "not-repro/out",
                    not_repro_drv,
                    "out",
                    not_repro_out,
                    &hash_a,
                    300,
                    ReproducibilityResult::NotReproduced,
                ),
                // Multi-output derivation: `out` matches, `dev` has different nar_size.
                make_evidence(
                    "multi/out",
                    multi_drv,
                    "out",
                    multi_out_a,
                    &hash_a,
                    400,
                    ReproducibilityResult::Reproduced,
                ),
                make_evidence(
                    "multi/dev",
                    multi_drv,
                    "dev",
                    multi_out_b,
                    &hash_b,
                    500,
                    ReproducibilityResult::Reproduced,
                ),
            ],
            sources: Vec::new(),
            completed_at: "2026-10-01T00:00:00Z".to_owned(),
        };

        let realized = BTreeMap::from([
            (
                unchanged_out.to_owned(),
                RealizedOutputDigest {
                    nar_hash: hash_a.clone(),
                    nar_size: 100,
                },
            ),
            (
                hash_changed_out.to_owned(),
                RealizedOutputDigest {
                    nar_hash: hash_c.clone(),
                    nar_size: 200,
                },
            ),
            (
                not_repro_out.to_owned(),
                RealizedOutputDigest {
                    nar_hash: hash_a.clone(),
                    nar_size: 300,
                },
            ),
            (
                new_out.to_owned(),
                RealizedOutputDigest {
                    nar_hash: hash_a.clone(),
                    nar_size: 350,
                },
            ),
            (
                multi_out_a.to_owned(),
                RealizedOutputDigest {
                    nar_hash: hash_a,
                    nar_size: 400,
                },
            ),
            (
                multi_out_b.to_owned(),
                RealizedOutputDigest {
                    nar_hash: hash_b,
                    // Single-byte size change forces fresh check of the entire derivation.
                    nar_size: 501,
                },
            ),
        ]);

        let (reused, must_check) =
            partition_delta_check_derivations(&planned, &realized, &predecessor)?;
        assert_eq!(reused, vec![PathBuf::from(unchanged_drv)]);
        assert_eq!(
            must_check,
            vec![
                PathBuf::from(hash_changed_drv),
                PathBuf::from(not_repro_drv),
                PathBuf::from(new_drv),
                PathBuf::from(multi_drv),
            ]
        );
        Ok(())
    }

    #[test]
    fn predecessor_build_report_loader_fails_closed_on_missing_keys_or_tampered_bundle()
    -> Result<()> {
        let plan = crate::workflow::testing::sample_plan("release-2026.10.0-dev.20261001.1")?;
        let dir = tempfile::tempdir()?;

        // Missing trusted keys fails closed.
        let err = load_verified_predecessor_build_report(&plan, dir.path(), &[])
            .expect_err("must require trusted keys");
        assert!(err.to_string().contains("--predecessor-trusted-key"));

        // Corrupt/unverified bundle fails closed.
        let key_path = dir.path().join("key.pub");
        let pub_bytes = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .to_bytes();
        fs::write(&key_path, pub_bytes)?;
        let spec = format!("evidence-1={}", key_path.display());
        assert!(load_verified_predecessor_build_report(&plan, dir.path(), &[spec]).is_err());
        Ok(())
    }

    #[test]
    fn delta_build_selects_unrealized_image_assemblies_even_when_all_packages_are_valid()
    -> Result<()> {
        let mut plan = crate::workflow::testing::sample_plan("release-2026.12.0-dev.20261231.1")?;
        let pkg_drv = "/nix/store/11111111111111111111111111111111-pkg-unchanged.drv";
        let pkg_out = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg-unchanged";
        let img_x86_drv = "/nix/store/22222222222222222222222222222222-aos-image-unsigned-x86.drv";
        let img_x86_out = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-image-unsigned-x86";
        let img_arm_drv = "/nix/store/33333333333333333333333333333333-aos-image-unsigned-arm.drv";
        let img_arm_out = "/nix/store/cccccccccccccccccccccccccccccccc-aos-image-unsigned-arm";

        // Bind a valid package output on a delta plan (with predecessor set),
        // matching a second experimental delta release where no packages changed.
        assert!(plan.qualification_predecessor.is_some());
        plan.packages = vec![PackagePlan {
            name: "example".to_owned(),
            publication: Some(aos_release_format::inventory::PackagePublicationMetadata {
                version: "1.0.0".to_owned(),
                license_expression: "Apache-2.0".to_owned(),
                output_packages: BTreeMap::new(),
                description: "example package".to_owned(),
                homepage: None,
                maintainers: Vec::new(),
            }),
            platform_versions: BTreeMap::from([(Platform::X86_64Linux, "1.0.0".to_owned())]),
            platforms: vec![planned_cell(
                Platform::X86_64Linux,
                "package/example/x86_64-linux/out",
                pkg_drv,
                pkg_out,
            )],
        }];
        plan.images = vec![ImagePlan {
            system_variant: "aos-experimental".to_owned(),
            platforms: vec![
                aos_release_format::plan::PlatformCell {
                    platform: Platform::X86_64Linux,
                    decision: MatrixCell::Artifact {
                        artifact: aos_release_format::plan::PlannedArtifactSet {
                            artifacts: vec![
                                aos_release_format::plan::PlannedArtifact {
                                    id: "image/aos-experimental/x86_64-linux/logical-disk"
                                        .to_owned(),
                                    derivation: Some(img_x86_drv.to_owned()),
                                    output: Some("out".to_owned()),
                                    store_path: Some(img_x86_out.to_owned()),
                                    source_store_paths: Vec::new(),
                                },
                                aos_release_format::plan::PlannedArtifact {
                                    id: "image/aos-experimental/x86_64-linux/raw".to_owned(),
                                    derivation: None,
                                    output: None,
                                    store_path: None,
                                    source_store_paths: Vec::new(),
                                },
                            ],
                        },
                    },
                },
                aos_release_format::plan::PlatformCell {
                    platform: Platform::Aarch64Linux,
                    decision: MatrixCell::Artifact {
                        artifact: aos_release_format::plan::PlannedArtifactSet {
                            artifacts: vec![aos_release_format::plan::PlannedArtifact {
                                id: "image/aos-experimental/aarch64-linux/logical-disk".to_owned(),
                                derivation: Some(img_arm_drv.to_owned()),
                                output: Some("out".to_owned()),
                                store_path: Some(img_arm_out.to_owned()),
                                source_store_paths: Vec::new(),
                            }],
                        },
                    },
                },
            ],
        }];

        // All planned package outputs are already valid in `/nix/store`, so
        // package realization is a no-op (exact delta build scenario).
        let planned_packages = planned_nix_outputs(&plan)?;
        let pkg_paths = planned_packages
            .values()
            .map(|output| PathBuf::from(output.store_path))
            .collect::<Vec<_>>();
        let valid_packages = query_valid_store_paths(
            &pkg_paths,
            |_| true,
            |_| Ok(serde_json::json!({ pkg_out: { "narSize": 100 } })),
        );
        assert!(
            select_unrealized_derivations(&planned_packages, &valid_packages).is_empty(),
            "all package outputs are valid in the delta build"
        );

        // Image assemblies are collected independently of `planned_nix_outputs`
        // and included in both instantiation and realization checks.
        let assemblies = planned_image_assemblies(&plan.images);
        assert_eq!(assemblies.len(), 2);

        let package_drvs = vec![PathBuf::from(pkg_drv)];
        let all_drvs =
            collect_all_planned_derivations(&package_drvs, &assemblies, &plan.containers);
        let missing_targets = select_missing_instantiation_targets(
            &plan.packages,
            &plan.images,
            &plan.containers,
            &all_drvs,
            |path| path == Path::new(pkg_drv),
        );
        assert!(missing_targets.package_platforms.is_empty());
        assert_eq!(
            missing_targets.images,
            vec![
                ("aos-experimental", Platform::X86_64Linux),
                ("aos-experimental", Platform::Aarch64Linux),
            ]
        );

        // When x86_64-linux is absent on disk and aarch64-linux is already
        // valid, only the unrealized x86_64-linux assembly derivation is
        // scheduled for realization; when both are absent, both are realized.
        let image_paths = assemblies
            .iter()
            .map(|assembly| PathBuf::from(assembly.store_path))
            .collect::<Vec<_>>();
        let partially_valid = query_valid_store_paths(
            &image_paths,
            |path| path == Path::new(img_arm_out),
            |_| Ok(serde_json::json!({ img_arm_out: { "narSize": 200 } })),
        );
        assert_eq!(
            select_unrealized_image_assemblies(&assemblies, &partially_valid),
            vec![PathBuf::from(img_x86_drv)]
        );

        let none_valid =
            query_valid_store_paths(&image_paths, |_| false, |_| Ok(serde_json::json!({})));
        assert_eq!(
            select_unrealized_image_assemblies(&assemblies, &none_valid),
            vec![PathBuf::from(img_x86_drv), PathBuf::from(img_arm_drv)]
        );

        // Verify `realize_planned_image_assemblies` actually invokes
        // `nix-store --realise` for every unrealized assembly derivation.
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::fs::PermissionsExt as _;

            let dir = tempfile::tempdir()?;
            let repo_root = dir.path().join("repo");
            let bin_dir = dir.path().join("bin");
            let log_file = dir.path().join("nix-store.log");
            fs::create_dir_all(&repo_root)?;
            fs::create_dir_all(&bin_dir)?;
            fs::write(repo_root.join("default.nix"), "{}\n")?;

            let store_script = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\n",
                log_file.display()
            );
            let fake_store = bin_dir.join("nix-store");
            fs::write(&fake_store, store_script)?;
            fs::set_permissions(&fake_store, fs::Permissions::from_mode(0o755))?;

            let existing_path = std::env::var_os("PATH").unwrap_or_default();
            let mut combined_path = OsString::from(bin_dir.as_os_str());
            if !existing_path.is_empty() {
                combined_path.push(":");
                combined_path.push(existing_path);
            }
            let nix = NixRunner::for_root(&repo_root, 0, true)?
                .with_command_environment([(OsString::from("PATH"), combined_path)]);
            let printer = Printer::new(0, true, false);

            realize_planned_image_assemblies(&nix, &assemblies, &printer)?;
            let recorded = fs::read_to_string(&log_file)?;
            assert!(
                recorded.contains(&format!(
                    "--realise --keep-going {img_x86_drv} {img_arm_drv}"
                )),
                "expected realize_planned_image_assemblies to realise both unrealized image derivations, got:\n{recorded}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn instantiate_planned_roots_passes_release_version_for_images_and_containers() -> Result<()> {
        use std::ffi::OsString;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let repo_root = dir.path().join("repo");
        let bin_dir = dir.path().join("bin");
        let log_file = dir.path().join("nix-instantiate.log");
        fs::create_dir_all(&repo_root)?;
        fs::create_dir_all(&bin_dir)?;
        fs::write(repo_root.join("default.nix"), "{}\n")?;

        let img_drv = dir.path().join("aos-image-unsigned.drv");
        let ctr_drv = dir.path().join("aos-container-inputs.drv");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"{}\"\n\
             case \"$*\" in\n\
               *stdenv.buildPlatform.system*) printf '\"x86_64-linux\"\\n' ;;\n\
               *unsignedImageAssembly*) printf '%s\\n' \"{}\" ;;\n\
               *publicationInputs*) printf '%s\\n' \"{}\" ;;\n\
               *) exit 1 ;;\n\
             esac\n",
            log_file.display(),
            img_drv.display(),
            ctr_drv.display(),
        );
        let fake_instantiate = bin_dir.join("nix-instantiate");
        fs::write(&fake_instantiate, script)?;
        fs::set_permissions(&fake_instantiate, fs::Permissions::from_mode(0o755))?;

        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut combined_path = OsString::from(bin_dir.as_os_str());
        if !existing_path.is_empty() {
            combined_path.push(":");
            combined_path.push(existing_path);
        }
        let nix = NixRunner::for_root(&repo_root, 0, true)?
            .with_command_environment([(OsString::from("PATH"), combined_path)]);

        let mut plan = crate::workflow::testing::sample_plan("release-2026.12.0-dev.20261231.1")?;
        plan.version = "2026.12.0-dev.20261231.1".to_owned();
        plan.images = vec![ImagePlan {
            system_variant: "aos-experimental".to_owned(),
            platforms: vec![planned_cell(
                Platform::Aarch64Linux,
                "image/aos-experimental/aarch64-linux/logical-disk",
                &img_drv.display().to_string(),
                MAIN_PATH,
            )],
        }];
        plan.containers = vec![ContainerPlan {
            repository: "aos-experimental".to_owned(),
            image: "aos".to_owned(),
            package: "aos".to_owned(),
            nix_attribute: "systems.aos-experimental.build.containers.aos".to_owned(),
            derivation: ctr_drv.display().to_string(),
            output: "out".to_owned(),
            store_path: GETENT_PATH.to_owned(),
            platforms: vec![Platform::X86_64Linux, Platform::Aarch64Linux],
            oci_tags: Vec::new(),
            attestation: None,
        }];

        let printer = Printer::new(0, true, false);
        instantiate_planned_roots(&nix, &plan, &[img_drv, ctr_drv], &printer)?;

        let recorded = fs::read_to_string(&log_file)?;
        assert!(
            recorded.contains(
                "-A systems.aos-experimental.config.system.build.unsignedImageAssembly \
                 --argstr crossSystem aarch64-linux \
                 --argstr releaseVersion 2026.12.0-dev.20261231.1"
            ),
            "expected image instantiation to pass --argstr releaseVersion, got:\n{recorded}"
        );
        assert!(
            recorded.contains(
                "-A systems.aos-experimental.build.containers.aos.publicationInputs \
                 --argstr releaseVersion 2026.12.0-dev.20261231.1"
            ),
            "expected container instantiation to pass --argstr releaseVersion, got:\n{recorded}"
        );
        Ok(())
    }
}
