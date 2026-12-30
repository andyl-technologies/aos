//! Release-wide leaf invocations (build, image/registry/cache finalization, assembly, verification).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::signing::SignerRole;
use serde::Serialize;

use crate::options::{
    ReleaseAssembleArgs, ReleaseBuildArgs, ReleaseFinalizeArgs, ReleaseFinalizeCacheArgs,
    ReleaseFinalizeImageArgs, ReleaseFinalizeRegistryArgs, ReleasePrepareRegistryArgs,
    ReleaseVerifyArgs,
};
use crate::workflow::observe::Observation;
use crate::workflow::planner::{FinalizeContainerTarget, FinalizeImageTarget, Step};
use crate::workflow::{keys, sign, workdir};
use crate::{
    assemble, build, capture, finalize, finalize_cache, finalize_container, finalize_image,
    finalize_registry, verify,
};
use aos_release_format::plan::PlannedDestination;

use super::{Driver, now, unix_seconds};

/// Cache priority written into `nix-cache-info`.
const CACHE_PRIORITY: u32 = 40;

/// Bound on one image finalization signer operation.
const IMAGE_SIGNER_TIMEOUT_SECONDS: u64 = 300;

/// Maximum number of independent Linux image targets finalized concurrently.
const MAX_CONCURRENT_IMAGE_FINALIZATIONS: usize = 4;

/// Schema of the operator's recorded transaction acceptance.
const TRANSACTION_ACCEPTANCE: &str = "aos.release.transaction-acceptance/v1";

/// Schema of the driver's offline verification record.
const WORK_VERIFICATION: &str = "aos.release.work-verification/v1";

impl Driver<'_> {
    pub(super) fn build(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let predecessor_trusted_keys = if config.predecessor_bundle.is_some() {
            keys::trusted(config)?
        } else {
            Vec::new()
        };
        build::run(
            &ReleaseBuildArgs {
                plan: work.plan(),
                output: work.build(),
                started_at: now(),
                predecessor_bundle: config.predecessor_bundle.clone(),
                predecessor_trusted_keys,
                no_delta_reuse: self.session.no_delta_reuse,
            },
            self.nix()?,
            self.printer,
        )
    }

    /// Finalizes one or more independent planned Linux image cells concurrently.
    ///
    /// Each target owns an isolated `images/<platform>/<variant>/` work
    /// directory and touches no shared journal state. Every started target runs
    /// to completion so successful siblings are preserved across retries and
    /// staging trees are torn down cleanly; any target failure still fails
    /// closed with deterministic target ordering.
    pub(super) async fn finalize_images(&self, targets: &[FinalizeImageTarget]) -> Result<()> {
        if let [only] = targets {
            return self
                .finalize_image(&only.system_variant, only.platform)
                .await;
        }
        // Pre-create platform parent directories before spawning concurrent
        // targets so siblings sharing a platform never race on mkdir.
        for target in targets {
            let output = self
                .session
                .work
                .image_work(target.platform, &target.system_variant);
            if let Some(parent) = output.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        run_concurrent_image_targets(targets, MAX_CONCURRENT_IMAGE_FINALIZATIONS, |target| {
            self.finalize_image(&target.system_variant, target.platform)
        })
        .await
    }

    /// Runs pending image finalizations concurrently with an independent chain of
    /// registry/cache steps, letting in-flight work finish cleanly before failing
    /// closed if either branch returns an error.
    pub(in super::super) async fn execute_images_with_registry_chain(
        &self,
        targets: &[FinalizeImageTarget],
        registry_chain: &[Step],
        destination: &PlannedDestination,
        observation: &Observation,
    ) -> Result<()> {
        let images_label = Step::FinalizeImages(targets.to_vec()).describe(&destination.name);
        run_overlapped_branches(
            async {
                self.finalize_images(targets)
                    .await
                    .with_context(|| format!("{images_label} failed"))
            },
            registry_chain,
            |step| async move {
                let label = step.describe(&destination.name);
                self.printer.info(&format!("Running {label}"));
                self.execute(step, destination, observation)
                    .await
                    .with_context(|| format!("{label} failed"))
            },
        )
        .await
    }

    pub(super) async fn finalize_image(
        &self,
        system_variant: &str,
        platform: Platform,
    ) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let output = work.image_work(platform, system_variant);
        if let Some(parent) = output.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let signer_keys = [
            ("secure-boot-db", SignerRole::SecureBootDb),
            ("kernel-module", SignerRole::KernelModule),
            ("pcr-policy", SignerRole::PcrPolicy),
        ]
        .into_iter()
        .map(|(name, role)| Ok(format!("{name}={}", keys::single(config, role)?.key_id)))
        .collect::<Result<Vec<_>>>()?;
        let predecessor_trusted_keys = if config.predecessor_bundle.is_some() {
            keys::trusted(config)?
        } else {
            Vec::new()
        };
        finalize_image::run(
            &ReleaseFinalizeImageArgs {
                plan: work.plan(),
                assembly: self.planned_assembly(system_variant, platform)?,
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_keys,
                signer_timeout_seconds: IMAGE_SIGNER_TIMEOUT_SECONDS,
                predecessor_bundle: config.predecessor_bundle.clone(),
                predecessor_trusted_keys,
                no_delta_reuse: self.session.no_delta_reuse,
                work: output,
            },
            self.nix()?,
            self.printer,
        )
        .await
    }

    /// Returns the unsigned assembly store path the plan's logical disk names.
    fn planned_assembly(&self, system_variant: &str, platform: Platform) -> Result<PathBuf> {
        let image = self
            .session
            .plan
            .images
            .iter()
            .find(|image| image.system_variant == system_variant)
            .with_context(|| format!("the plan has no {system_variant} image"))?;
        let cell = image
            .platforms
            .iter()
            .find(|cell| cell.platform == platform)
            .with_context(|| format!("the plan has no {system_variant} {platform} cell"))?;
        let MatrixCell::Artifact { artifact } = &cell.decision else {
            bail!("the plan does not authorize a {system_variant} {platform} image");
        };
        artifact
            .artifacts
            .iter()
            .find(|planned| planned.id.rsplit('/').next() == Some("logical-disk"))
            .and_then(|planned| planned.store_path.as_deref())
            .map(PathBuf::from)
            .context("the planned image cell lacks its logical-disk assembly store path")
    }

    pub(super) async fn finalize_containers(
        &self,
        targets: &[FinalizeContainerTarget],
    ) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let container_key = keys::single(config, SignerRole::Container)?;
        for target in targets {
            let output = work.container_finalized(&target.repository, &target.image);
            finalize_container::run(
                &finalize_container::FinalizeContainerArgs {
                    plan: work.plan(),
                    repository: target.repository.clone(),
                    image: target.image.clone(),
                    inputs: None,
                    container_key: keys::spec(&container_key),
                    verification_identity: container_key.verification_identity.clone(),
                    signer_executable: config.signer.executable.clone(),
                    signer_config: config.signer.config.clone(),
                    signer_timeout_seconds: config.signer.timeout_seconds,
                    output,
                },
                self.printer,
            )
            .await?;
        }
        Ok(())
    }

    /// Builds multi-platform OCI container `publicationInputs` from the frozen
    /// release source checkout and signs them via `SignerRole::Container` into
    /// `inputs/container/`.
    ///
    /// Preserves any already-present external bundle at `inputs/container/`
    /// untouched.
    pub(super) async fn prepare_container(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let output = work.container();
        if output.is_dir() {
            return Ok(());
        }
        if std::fs::symlink_metadata(&output).is_ok() {
            bail!(
                "existing container input path is not a directory: {}",
                output.display()
            );
        }

        let plan = &self.session.plan;
        let nix = self.nix()?;
        crate::plan::require_planned_source(nix.root(), &plan.source)?;
        let variant = select_container_system_variant(plan)?;
        let expr = container_publication_inputs_nix_expr(
            nix.root(),
            variant,
            &plan.version,
            &plan.qualification.deferred_platforms,
        )?;
        self.printer.info(&format!(
            "Building multi-platform OCI container publicationInputs for variant '{variant}' \
             (release {})...",
            plan.version
        ));
        let publication_inputs = nix.build_expr(&expr).with_context(|| {
            format!(
                "building multi-platform OCI container publicationInputs for variant '{variant}'"
            )
        })?;

        let container_key = keys::single(config, SignerRole::Container)?;
        finalize_container::run_for_inputs(
            &finalize_container::FinalizeContainerInputsArgs {
                plan: work.plan(),
                inputs: publication_inputs,
                container_key: keys::spec(&container_key),
                verification_identity: container_key.verification_identity,
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                output,
            },
            self.printer,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn prepare_registry(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let provenance = keys::single(config, SignerRole::Provenance)?;
        let registry = keys::single(config, SignerRole::Registry)?;
        let (container_dir, container_repository) = self.resolved_container_bundle();
        let (container_release, container_signature_input) =
            container_dir.as_ref().map_or((None, None), |dir| {
                (
                    Some(dir.join("container-release.json")),
                    Some(dir.join("signature-input.json")),
                )
            });
        finalize_registry::prepare(
            &ReleasePrepareRegistryArgs {
                plan: work.plan(),
                build_report: work.build_report(),
                container_layout: container_dir.as_ref().map(|dir| dir.join("layout")),
                container_repository,
                container_release,
                container_signature_input,
                source_registry: work.source_registry(),
                output: work.registry(),
                transaction: work.transaction(),
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                provenance_key: keys::spec(&provenance),
                provenance_verification_identity: provenance.verification_identity,
                registry_key: keys::spec(&registry),
                registry_verification_identity: registry.verification_identity,
                signer_timeout_seconds: config.signer.timeout_seconds,
            },
            self.printer,
        )
        .await
    }

    /// Records that the operator accepted the exact generated transaction.
    pub(super) fn accept_transaction(&self) -> Result<()> {
        let work = &self.session.work;
        let transaction = capture::control_file(&work.transaction(), "registry transaction")?;
        #[derive(Serialize)]
        struct Acceptance {
            schema_version: &'static str,
            transaction_digest: Sha256Digest,
            accepted_at: String,
        }
        workdir::write_new_json(
            &work.transaction_acceptance(),
            &Acceptance {
                schema_version: TRANSACTION_ACCEPTANCE,
                transaction_digest: Sha256Digest::of_bytes(&transaction),
                accepted_at: now(),
            },
        )?;
        self.printer
            .success("Recorded operator acceptance of registry/transaction.json");
        Ok(())
    }

    pub(super) async fn finalize_registry(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let registry = keys::single(config, SignerRole::Registry)?;
        let (container_release, container_signature_input) = self.container_inputs();
        let cache_dir = work
            .cache()
            .is_dir()
            .then(|| work.cache())
            .or_else(|| config.predecessor_bundle.clone());
        let predecessor_catalog =
            find_predecessor_release_catalog(config.predecessor_bundle.as_deref());
        finalize_registry::finalize(
            &ReleaseFinalizeRegistryArgs {
                plan: work.plan(),
                build_report: work.build_report(),
                transaction: work.transaction(),
                prepared_registry: work.registry(),
                container_release,
                container_signature_input,
                result: work.registry_result(),
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                registry_key: keys::spec(&registry),
                registry_verification_identity: registry.verification_identity,
                signer_timeout_seconds: config.signer.timeout_seconds,
                git_name: config.git.name.clone(),
                git_email: config.git.email.clone(),
                git_unix_seconds: unix_seconds()?,
                git_offset_minutes: 0,
                cache_dir,
                predecessor_catalog,
            },
            self.printer,
        )
        .await
    }

    /// Returns the finalized container bundle directory and repository name,
    /// preferring first-class planned containers (`containers/<image>/finalized/`)
    /// and falling back to legacy `inputs/container/` only when `plan.containers`
    /// is empty.
    fn resolved_container_bundle(&self) -> (Option<PathBuf>, Option<String>) {
        if let Some(planned) = self.session.plan.containers.first() {
            let dir = self
                .session
                .work
                .container_finalized(&planned.repository, &planned.image);
            if dir.is_dir() {
                return (Some(dir), Some(planned.repository.clone()));
            }
            return (None, None);
        }
        let legacy = self.session.work.container();
        if legacy.is_dir() {
            (Some(legacy), None)
        } else {
            (None, None)
        }
    }

    /// Returns the container sidecar inputs for registry preparation/finalization.
    fn container_inputs(&self) -> (Option<PathBuf>, Option<PathBuf>) {
        let (dir, _) = self.resolved_container_bundle();
        dir.map_or((None, None), |dir| {
            (
                Some(dir.join("container-release.json")),
                Some(dir.join("signature-input.json")),
            )
        })
    }

    pub(super) async fn finalize_cache(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let cache = keys::single(config, SignerRole::Cache)?;
        finalize_cache::run(
            &ReleaseFinalizeCacheArgs {
                plan: work.plan(),
                build_report: work.build_report(),
                registry: work.registry(),
                cache_key: keys::spec(&cache),
                verification_identity: cache.verification_identity,
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                priority: CACHE_PRIORITY,
                jobs: None,
                predecessor_cache: config.predecessor_bundle.clone(),
                no_delta_reuse: self.session.no_delta_reuse,
                output: work.cache(),
            },
            self.printer,
        )
        .await
    }

    /// Evaluates repository advisory policy against the exact frozen plan and
    /// built SBOM, writing `inputs/advisory-disposition.json` automatically
    /// when no blocking unresolved advisories remain for the registry tier.
    ///
    /// Production registries fail closed on any unresolved advisory; testing
    /// registries record unresolved advisories according to tier policy.
    pub(super) async fn generate_advisory_disposition(&self) -> Result<()> {
        let work = &self.session.work;
        let output = work.advisory_disposition();
        if output.is_file() {
            return Ok(());
        }
        if let Some(parent) = output.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let repo = self.nix()?.root();
        let tier = self.session.plan.registry_tier()?;
        let today = aos_advisory::advisory::CalendarDate::today_utc()?;
        let reviewed_at = now();
        let report = aos_advisory::advisory::disposition::generate_disposition(
            &aos_advisory::advisory::disposition::DispositionRequest {
                repo,
                plan_path: &work.plan(),
                sbom_path: &work.sbom(),
                output_path: &output,
                today,
                reviewed_at: &reviewed_at,
                authority_id: "aos-release-advisory-gate",
                osv_report_path: None,
                live_config: None,
                allow_unresolved: tier.accepts_unresolved_advisories(),
            },
        )
        .await
        .with_context(|| {
            format!(
                "generating advisory disposition at {} (resolve blocking advisories or supply \
                 a reviewed disposition at {} and rerun advance)",
                work.relative(&output),
                work.relative(&output),
            )
        })?;
        self.printer.success(&format!(
            "Generated advisory disposition for {} ({} source(s), {} unresolved) at {}",
            self.session.plan.release_id,
            report.sources.len(),
            report.unresolved_advisories.len(),
            work.relative(&output),
        ));
        Ok(())
    }

    pub(super) fn assemble(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let image_sets = self
            .session
            .plan
            .images
            .iter()
            .flat_map(|image| {
                image
                    .platforms
                    .iter()
                    .filter(|cell| matches!(cell.decision, MatrixCell::Artifact { .. }))
                    .map(|cell| {
                        work.image_work(cell.platform, &image.system_variant)
                            .join("finalized")
                    })
            })
            .collect();
        let (container_dir, _) = self.resolved_container_bundle();
        assemble::run(
            &ReleaseAssembleArgs {
                plan: work.plan(),
                build_report: work.build_report(),
                sbom: work.sbom(),
                contributor_authorization: work.contributor_authorization(),
                advisory_disposition: work.advisory_disposition(),
                cache: work.cache(),
                cache_key: keys::spec(&keys::single(config, SignerRole::Cache)?),
                registry: work.registry(),
                registry_result: work.registry_result(),
                image_sets,
                container: container_dir,
                completed_at: now(),
                output: work.assembled(),
            },
            self.nix()?,
            self.printer,
        )
    }

    /// Prepares a canonical manifest threshold signing request under `finalized/signing/`.
    pub(in super::super) async fn prepare_finalize_signing(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let journal = work
            .ensure_journal_exported(&self.session.plan)?
            .unwrap_or_else(|| work.build_journal());
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: work.plan(),
                payload: work.assembled().join("payload"),
                manifest_payload: work.assembled().join("release-manifest-payload.json"),
                journal,
                signing_keys: Vec::new(),
                verification_identities: Vec::new(),
                prepare_only: true,
                signature_shares: Vec::new(),
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                recorded_at: now(),
                output: work.finalized_signing_request(),
            },
            self.printer,
        )
        .await
    }

    pub(super) async fn finalize(&self) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let has_signing_request = tokio::fs::metadata(work.finalized_signing_request())
            .await
            .is_ok_and(|metadata| metadata.is_file());
        let (signers, signature_shares) = if has_signing_request {
            let tally = sign::observe_request_dir(
                config,
                &work.finalized_signing(),
                aos_release_format::multiparty::ThresholdArtifactKind::ReleaseManifest,
            )?
            .context("missing prepared manifest signing request")?;
            let signers = config.role_keys(SignerRole::ReleaseEvidence)?.keys;
            let shares = tally
                .verified_shares
                .into_iter()
                .map(|(_, path)| path)
                .collect();
            (signers, shares)
        } else {
            (
                keys::threshold(config, SignerRole::ReleaseEvidence)?,
                Vec::new(),
            )
        };

        let journal = work
            .ensure_journal_exported(&self.session.plan)?
            .unwrap_or_else(|| work.build_journal());
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: work.plan(),
                payload: work.assembled().join("payload"),
                manifest_payload: work.assembled().join("release-manifest-payload.json"),
                journal,
                signing_keys: signers.iter().map(keys::spec).collect(),
                verification_identities: signers
                    .iter()
                    .map(|key| format!("{}={}", key.key_id, key.verification_identity))
                    .collect(),
                prepare_only: false,
                signature_shares,
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                recorded_at: now(),
                output: work.finalized(),
            },
            self.printer,
        )
        .await
    }

    /// Verifies the finalized bundle offline and records the verification.
    pub(super) fn verify(&self) -> Result<()> {
        let work = &self.session.work;
        let journal = work
            .ensure_journal_exported(&self.session.plan)?
            .unwrap_or_else(|| work.finalized_journal());
        let finalized_journal_digest = verify::run_with_journal_digest(
            &ReleaseVerifyArgs {
                bundle: work.bundle(),
                trusted_keys: keys::trusted(&self.session.config)?,
                journal: Some(journal),
            },
            self.printer,
        )?
        .context("bundle verification did not return a finalized journal digest")?;
        #[derive(Serialize)]
        struct Verification {
            schema_version: &'static str,
            finalized_journal_digest: Sha256Digest,
            verified_at: String,
        }
        workdir::write_new_json(
            &work.verification(),
            &Verification {
                schema_version: WORK_VERIFICATION,
                finalized_journal_digest,
                verified_at: now(),
            },
        )
    }
}

fn find_predecessor_release_catalog(predecessor_bundle: Option<&Path>) -> Option<PathBuf> {
    let releases_root = predecessor_bundle?.join("registry").join("releases");
    for class in ["stable", "candidate", "edge"] {
        let class_dir = releases_root.join(class);
        let Ok(entries) = std::fs::read_dir(&class_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let candidate = entry.path().join("release-catalog.json");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Selects the unique planned Linux system variant whose container definition
/// (`systems.<variant>.build.containers.aos`) should be built and signed.
///
/// Fails closed if `plan.images` carries no artifact-producing Linux variant,
/// names multiple variants without `"server"`, or contains a non-identifier
/// variant name.
fn select_container_system_variant(plan: &aos_release_format::plan::ReleasePlan) -> Result<&str> {
    let artifact_variants: Vec<&str> = plan
        .images
        .iter()
        .filter(|image| {
            image
                .platforms
                .iter()
                .any(|cell| matches!(cell.decision, MatrixCell::Artifact { .. }))
        })
        .map(|image| image.system_variant.as_str())
        .collect();
    let variant = match artifact_variants.as_slice() {
        [only] => *only,
        many if many.contains(&"server") => "server",
        [] => bail!("cannot build OCI container without a planned Linux system image variant"),
        many => bail!(
            "cannot auto-select OCI container system variant among {}; declare plan.containers \
             or supply inputs/container/",
            many.join(", ")
        ),
    };
    if variant.is_empty()
        || !variant
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("planned system variant '{variant}' is not a valid Nix attribute identifier");
    }
    Ok(variant)
}

/// Escapes `value` as a quoted Nix string literal without `${...}` interpolation.
fn nix_string_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Renders the Nix expression that builds multi-platform unsigned OCI
/// `publicationInputs` for `variant` bound to `release_version` and
/// `deferred_platforms`.
fn container_publication_inputs_nix_expr(
    repo_root: &Path,
    variant: &str,
    release_version: &str,
    deferred_platforms: &[Platform],
) -> Result<String> {
    let canonical_root = std::fs::canonicalize(repo_root)
        .with_context(|| format!("resolving repository root {}", repo_root.display()))?;
    let root_str = canonical_root
        .to_str()
        .context("repository root path is not UTF-8")?;
    aos_release_format::version::ReleaseVersion::parse(release_version)
        .with_context(|| format!("validating container release version '{release_version}'"))?;

    let root_lit = nix_string_literal(root_str);
    let variant_lit = nix_string_literal(variant);
    let version_lit = nix_string_literal(release_version);
    let deferred_list = deferred_platforms
        .iter()
        .map(|platform| nix_string_literal(platform.as_str()))
        .collect::<Vec<_>>()
        .join(" ");

    Ok(format!(
        r#"let
  root = builtins.toPath {root_lit};
  coordinator = import root {{ system = "x86_64-linux"; }};
  deferredPlatforms = [ {deferred_list} ];
  released = system: !(builtins.elem system deferredPlatforms);
  platformBuilds =
    coordinator.lib.optional (released "x86_64-linux")
      coordinator.systems.{variant_lit}.build.containers.aos
    ++ coordinator.lib.optional (released "aarch64-linux")
      (import root {{
        system = "x86_64-linux";
        crossSystem = "aarch64-linux";
        sharedBuildPackages = coordinator.buildPackages;
      }}).systems.{variant_lit}.build.containers.aos;
  releaseTargets = [
    {{ system = "aarch64-linux"; architecture = "arm64"; }}
    {{ system = "x86_64-linux"; architecture = "amd64"; }}
  ];
  qualificationCheck = args: import (root + "/tests/containers/production-multi-platform.nix") args;
in
  (coordinator.pkgs.mkOciMultiPlatformContainer {{
    inherit platformBuilds releaseTargets qualificationCheck deferredPlatforms;
    name = "aos";
    releaseIdentity = {version_lit};
  }}).publicationInputs"#
    ))
}

/// Runs independent image finalization targets concurrently under a bounded
/// semaphore, waiting for every started target and failing closed if any fails.
async fn run_concurrent_image_targets<'a, F, Fut>(
    targets: &'a [FinalizeImageTarget],
    max_concurrency: usize,
    run_target: F,
) -> Result<()>
where
    F: Fn(&'a FinalizeImageTarget) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let semaphore = tokio::sync::Semaphore::new(max_concurrency.max(1));
    let outcomes = futures_util::future::join_all(targets.iter().map(|target| {
        let semaphore = &semaphore;
        let future = run_target(target);
        async move {
            let _permit = semaphore
                .acquire()
                .await
                .context("image finalization concurrency limiter closed")?;
            future.await.with_context(|| {
                format!(
                    "finalize-image {} {}",
                    target.system_variant, target.platform
                )
            })
        }
    }))
    .await;

    let mut failures = Vec::new();
    for outcome in outcomes {
        if let Err(error) = outcome {
            failures.push(error);
        }
    }
    match failures.len() {
        0 => Ok(()),
        1 => Err(failures.swap_remove(0)),
        count => {
            let details = failures
                .iter()
                .map(|error| format!("  - {error:#}"))
                .collect::<Vec<_>>()
                .join("\n");
            bail!("{count} image finalization targets failed:\n{details}")
        }
    }
}

/// Overlaps image finalization with a sequential chain of independent
/// registry/cache steps using `tokio::join!`.
///
/// In-flight image finalizations always run to completion if the registry
/// branch fails so valid finalized outputs and staging-tree cleanups are
/// preserved. If image finalization fails first, no subsequent step in
/// `registry_steps` is started once the currently running step finishes.
async fn run_overlapped_branches<'a, I, F, Fut>(
    images_fut: I,
    registry_steps: &'a [Step],
    run_registry_step: F,
) -> Result<()>
where
    I: std::future::Future<Output = Result<()>>,
    F: Fn(&'a Step) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let images_failed = std::sync::atomic::AtomicBool::new(false);
    let images_branch = async {
        let result = images_fut.await;
        if result.is_err() {
            images_failed.store(true, std::sync::atomic::Ordering::Release);
        }
        result
    };
    let registry_branch = async {
        for step in registry_steps {
            if images_failed.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            run_registry_step(step).await?;
        }
        Ok(())
    };

    match tokio::join!(images_branch, registry_branch) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(image_error), Err(registry_error)) => bail!(
            "image finalization and registry/cache preparation both failed:\n  - {image_error:#}\n  - {registry_error:#}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn target(variant: &str, platform: Platform) -> FinalizeImageTarget {
        FinalizeImageTarget {
            system_variant: variant.to_owned(),
            platform,
        }
    }

    #[tokio::test]
    async fn concurrent_image_targets_execute_in_parallel() -> Result<()> {
        let targets = vec![
            target("server", Platform::X86_64Linux),
            target("server", Platform::Aarch64Linux),
        ];
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        run_concurrent_image_targets(&targets, 4, |_| {
            let barrier = Arc::clone(&barrier);
            let in_flight = Arc::clone(&in_flight);
            let peak = Arc::clone(&peak);
            async move {
                let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(current, Ordering::SeqCst);
                barrier.wait().await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            }
        })
        .await?;

        assert_eq!(peak.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_image_targets_fail_closed_and_finish_siblings() -> Result<()> {
        let targets = vec![
            target("server", Platform::X86_64Linux),
            target("server", Platform::Aarch64Linux),
        ];
        let completed = Arc::new(AtomicUsize::new(0));

        let err = run_concurrent_image_targets(&targets, 4, |target| {
            let completed = Arc::clone(&completed);
            async move {
                if target.platform == Platform::X86_64Linux {
                    bail!("synthetic x86 failure");
                }
                tokio::task::yield_now().await;
                completed.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
        .await
        .expect_err("failed target must fail closed");

        assert!(err.to_string().contains("server x86_64-linux"), "{err:#}");
        assert_eq!(
            completed.load(Ordering::SeqCst),
            1,
            "sibling target should complete cleanly so successful work is preserved"
        );
        Ok(())
    }

    #[tokio::test]
    async fn overlapped_branches_execute_images_and_registry_chain_concurrently() -> Result<()> {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let executed = Arc::new(std::sync::Mutex::new(Vec::<Step>::new()));
        let steps = [
            Step::PrepareRegistry,
            Step::FinalizeRegistry,
            Step::FinalizeCache,
        ];

        let images_barrier = Arc::clone(&barrier);
        run_overlapped_branches(
            async move {
                images_barrier.wait().await;
                Ok(())
            },
            &steps,
            |step| {
                let barrier = Arc::clone(&barrier);
                let executed = Arc::clone(&executed);
                let step = step.clone();
                async move {
                    if step == Step::PrepareRegistry {
                        barrier.wait().await;
                    }
                    executed
                        .lock()
                        .map_err(|_| anyhow::anyhow!("mutex poisoned"))?
                        .push(step);
                    Ok(())
                }
            },
        )
        .await?;

        let order = executed
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?
            .clone();
        assert_eq!(order, steps);
        Ok(())
    }

    #[tokio::test]
    async fn overlapped_branches_let_inflight_images_finish_when_registry_fails() -> Result<()> {
        let image_finished = Arc::new(AtomicUsize::new(0));
        let steps = [Step::PrepareRegistry, Step::FinalizeRegistry];

        let flag = Arc::clone(&image_finished);
        let err = run_overlapped_branches(
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                flag.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            &steps,
            |step| {
                let step = step.clone();
                async move {
                    if step == Step::PrepareRegistry {
                        bail!("synthetic prepare-registry failure");
                    }
                    Ok(())
                }
            },
        )
        .await
        .expect_err("registry failure must fail closed");

        assert!(
            err.to_string()
                .contains("synthetic prepare-registry failure")
        );
        assert_eq!(
            image_finished.load(Ordering::SeqCst),
            1,
            "in-flight image finalization must finish cleanly so valid outputs are preserved"
        );
        Ok(())
    }

    #[tokio::test]
    async fn overlapped_branches_stop_launching_next_registry_step_after_image_failure()
    -> Result<()> {
        let ran = Arc::new(std::sync::Mutex::new(Vec::<Step>::new()));
        let steps = [Step::PrepareRegistry, Step::FinalizeRegistry];

        let err = run_overlapped_branches(
            async move {
                bail!("synthetic image failure");
            },
            &steps,
            |step| {
                let ran = Arc::clone(&ran);
                let step = step.clone();
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                    ran.lock()
                        .map_err(|_| anyhow::anyhow!("mutex poisoned"))?
                        .push(step);
                    Ok(())
                }
            },
        )
        .await
        .expect_err("image failure must fail closed");

        assert!(err.to_string().contains("synthetic image failure"));
        let ran_steps = ran
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?
            .clone();
        assert!(
            !ran_steps.contains(&Step::FinalizeRegistry),
            "subsequent registry step must not start after image failure: {ran_steps:?}"
        );
        Ok(())
    }

    #[test]
    fn container_variant_selection_and_nix_expr_bind_variant_version_and_deferrals() -> Result<()> {
        let mut plan = crate::workflow::testing::sample_plan("release-2026.12.0-dev.20261229.1")?;
        assert_eq!(select_container_system_variant(&plan)?, "server");

        plan.images[0].system_variant = "aos-experimental".to_owned();
        assert_eq!(select_container_system_variant(&plan)?, "aos-experimental");

        // Ambiguous multi-variant plan without `server` fails closed.
        let mut second = plan.images[0].clone();
        second.system_variant = "edge".to_owned();
        plan.images.push(second);
        assert!(select_container_system_variant(&plan).is_err());

        // Empty image matrix fails closed.
        plan.images.clear();
        assert!(select_container_system_variant(&plan).is_err());

        let dir = tempfile::tempdir()?;
        let expr = container_publication_inputs_nix_expr(
            dir.path(),
            "aos-experimental",
            "2026.12.0-dev.20261229.1",
            &[Platform::Aarch64Linux],
        )?;
        assert!(expr.contains(r#"releaseIdentity = "2026.12.0-dev.20261229.1";"#));
        assert!(expr.contains(r#"systems."aos-experimental".build.containers.aos"#));
        assert!(expr.contains(r#"deferredPlatforms = [ "aarch64-linux" ];"#));
        assert!(expr.contains("mkOciMultiPlatformContainer"));
        assert!(expr.contains(".publicationInputs"));
        Ok(())
    }
}
