//! Plan-request assembly, work-directory preparation, and human-readable summary rendering.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{
    ImagePlan, PLAN_REQUEST, PlanningSource, ReleaseClass, ReleasePlanRequest,
    RequestedDestination, RetentionPolicy, SurfaceKind, SurfaceRole, class_allows_channel_kind,
};
use aos_release_format::platform::MatrixCell;
use aos_release_format::qualification::QualificationContract;
use aos_release_format::registry::{RegistryTier, builtin_registry_policy};
use aos_release_format::release_tests::QualificationPredecessor;
use aos_release_format::version::{ReleaseId, ReleaseVersion};

use super::inputs::{LiveState, RegistryBase, derive_images, predecessor, registry_base};
use crate::capture;
use crate::config::MaintainerConfig;
use crate::options::ReleaseNewArgs;
use crate::workflow::keys;
use crate::workflow::steps;
use crate::workflow::workdir::{self, ReleaseIndex, WORK_INDEX, WorkDir, digest_string};

/// A work directory with its derived request, before the plan is frozen.
pub(super) struct Prepared {
    /// The release's work directory.
    pub(super) work: WorkDir,
    /// Derived plan request, already written to `request.json`.
    pub(super) request: ReleasePlanRequest,
    /// Index to write once the plan is frozen.
    pub(super) index: ReleaseIndex,
    /// Request summary rows.
    pub(super) summary: Vec<(String, String)>,
}

/// Values a request needs beyond the configuration and contract.
struct RequestInputs {
    /// Calendar version.
    version: String,
    /// Immutable release identity.
    release_id: String,
    /// Class derived from the version.
    class: ReleaseClass,
    /// Registry base read from the staging surface or the first release's clone.
    base: RegistryBase,
    /// Whether the base is a new registry's root commit awaiting bootstrap.
    first_release: bool,
    /// Verified qualification predecessor, when configured.
    predecessor: Option<QualificationPredecessor>,
    /// Reviewed Linux image decisions.
    images: Vec<ImagePlan>,
}

/// Creates the work directory and writes the derived request.
///
/// # Errors
/// Returns an error for a registry mismatch, an existing plan, a failed
/// live lookup, or unreadable policy inputs.
pub(in crate::workflow::new) async fn prepare(
    args: &ReleaseNewArgs,
    config_path: &Path,
    config: &MaintainerConfig,
    live: &dyn LiveState,
) -> Result<Prepared> {
    if args.registry != config.registry {
        bail!(
            "configuration {} serves {}, not {}",
            config_path.display(),
            config.registry,
            args.registry
        );
    }
    let config = apply_cli_overrides(config, args)?;
    let config = &config;
    let version = ReleaseVersion::parse(&args.version)
        .with_context(|| format!("validating release version '{}'", args.version))?;
    let class = ReleaseClass::from_release_version(&version);
    let canonical_id = version.release_id();
    let release_id = match &args.release_id {
        Some(supplied) => {
            let parsed = ReleaseId::parse(supplied).with_context(|| {
                format!(
                    "--release-id '{supplied}' must use canonical form '{canonical_id}' \
                     (derived automatically from --version)"
                )
            })?;
            if parsed != canonical_id {
                bail!(
                    "--release-id '{supplied}' does not match canonical release id \
                     '{canonical_id}' for version '{version}'"
                );
            }
            parsed.to_string()
        }
        None => canonical_id.to_string(),
    };
    let work = WorkDir::new(
        &args
            .work
            .clone()
            .unwrap_or_else(|| config.work_root.join(&release_id)),
    )?;
    if tokio::fs::try_exists(work.plan()).await? {
        bail!(
            "{} already holds a frozen plan; to change anything, start a new release",
            work.root().display()
        );
    }
    if tokio::fs::try_exists(work.index_path()).await?
        && work.read_index()?.release_id != release_id
    {
        bail!("{} belongs to another release", work.root().display());
    }
    tokio::fs::create_dir_all(work.root()).await?;

    let authorization_path = config.contributor_authorization.clone();
    let authorization = tokio::task::spawn_blocking(move || {
        capture::control_file(&authorization_path, "contributor-authorization summary")
    })
    .await
    .context("joining contributor-authorization reader worker")??;
    write_or_match(&work.contributor_authorization(), &authorization).await?;

    let contract = live
        .contract(&config.registry, config.registry_tier, &work.contract())
        .await?;
    live.verify_surfaces(config).await?;
    let base = registry_base(args, config, live).await?;
    if args.packages_only && args.images.is_some() {
        bail!("--packages-only and --images are mutually exclusive");
    }
    let images: Vec<ImagePlan> = if args.packages_only {
        Vec::new()
    } else {
        match &args.images {
            Some(images_path) => {
                let images_path = images_path.clone();
                tokio::task::spawn_blocking(move || -> Result<Vec<ImagePlan>> {
                    let bytes = capture::control_file(&images_path, "image decisions")?;
                    canonical::from_slice(&bytes, "image decisions")
                })
                .await
                .context("joining image decisions reader worker")??
            }
            None => derive_images(&contract, live)?,
        }
    };
    let inputs = RequestInputs {
        version: args.version.clone(),
        release_id: release_id.clone(),
        class,
        base,
        first_release: args.first_release,
        predecessor: predecessor(config)?.map(|(predecessor, _)| predecessor),
        images,
    };
    let request = assemble_request(config, &contract, &inputs, &authorization)?;
    write_or_match(&work.request(), &canonical::to_vec(&request)?).await?;

    let config_path_owned = config_path.to_path_buf();
    let config_bytes = tokio::task::spawn_blocking(move || {
        capture::control_file(&config_path_owned, "maintainer configuration")
    })
    .await
    .context("joining maintainer configuration reader worker")??;
    let summary = summary(&request, &contract, args.override_dir.as_deref())?;
    Ok(Prepared {
        work,
        index: ReleaseIndex {
            schema_version: WORK_INDEX.to_owned(),
            registry: config.registry.clone(),
            version: args.version.clone(),
            release_id,
            config_digest: digest_string(&config_bytes),
            created_at: steps::now(),
            latest_journal: None,
        },
        request,
        summary,
    })
}

/// Applies `--tier` and `--hub` CLI overrides to the loaded configuration
/// while enforcing fail-closed consistency with the configuration and built-in
/// registry tiers.
fn apply_cli_overrides(
    config: &MaintainerConfig,
    args: &ReleaseNewArgs,
) -> Result<MaintainerConfig> {
    let mut effective = config.clone();
    if let Some(raw_tier) = args.tier.as_deref() {
        let cli_tier: RegistryTier = raw_tier.parse()?;
        if let Some(configured_tier) = effective.registry_tier
            && configured_tier != cli_tier
        {
            bail!(
                "--tier {cli_tier} conflicts with registry_tier = \"{configured_tier}\" in maintainer configuration"
            );
        }
        effective.registry_tier = Some(cli_tier);
        effective.validate()?;
    }
    if let Some(hub) = args.hub.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        effective = effective.with_hub_origin(hub)?;
    }
    Ok(effective)
}

/// Assembles the plan request from configuration, contract, and inputs.
///
/// # Errors
/// Returns an error for an unreadable policy file, an invalid signer roster,
/// or a retention policy file name that is not an identifier.
fn assemble_request(
    config: &MaintainerConfig,
    contract: &QualificationContract,
    inputs: &RequestInputs,
    authorization: &[u8],
) -> Result<ReleasePlanRequest> {
    let policy = config.registry_policy()?;
    let tier = policy.tier();
    let has_staging = config.has_staging_surface();
    let destinations = contract
        .destinations_for(tier)
        .filter(|destination| class_allows_channel_kind(inputs.class, &destination.channel))
        .filter(|destination| has_staging || destination.surface != SurfaceRole::Staging)
        .map(|destination| RequestedDestination {
            surface: destination.surface,
            channel: destination.channel.clone(),
            effective: None,
        })
        .collect();
    // Omit `registry_tier` for built-in registries so canonical bytes of
    // `andyl/main` and `andyl/experimental*` requests remain unchanged; freeze
    // it explicitly for self-hosted `<org>/<registry>` slugs.
    let registry_tier = if builtin_registry_policy(&config.registry)?.is_some() {
        None
    } else {
        Some(tier)
    };
    let retention = capture::control_file(&config.retention_policy, "retention policy")?;
    let operator = capture::control_file(
        &config.restricted_operator_policy,
        "restricted operator policy",
    )?;
    let policy_id = config
        .retention_policy
        .file_stem()
        .and_then(|stem| stem.to_str())
        .context("retention policy file name is not UTF-8")?
        .to_owned();

    Ok(ReleasePlanRequest {
        schema_version: PLAN_REQUEST.to_owned(),
        qualification_predecessor: inputs.predecessor.clone(),
        release_id: inputs.release_id.clone(),
        version: inputs.version.clone(),
        release_class: inputs.class,
        registry: config.registry.clone(),
        registry_tier,
        registry_base_commit: inputs.base.commit.clone(),
        registry_base_generation: inputs.base.generation,
        first_release: inputs.first_release,
        source: PlanningSource {
            protected_branch: config.protected_branch.clone(),
            source_tag: ReleaseVersion::parse(&inputs.version)?
                .source_tag()
                .to_string(),
            contributor_authorization_digest: Sha256Digest::of_bytes(authorization),
        },
        images: inputs.images.clone(),
        containers: Vec::new(),
        signers: keys::signer_requirements(config)?,
        surfaces: config
            .configured_surfaces()
            .into_iter()
            .map(|(role, surface)| surface.planned(role))
            .collect(),
        destinations,
        change_scope: None,
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id,
            policy_digest: Sha256Digest::of_bytes(&retention),
            require_corresponding_source: true,
        },
        public_evidence_policy_digest: contract.digest()?,
        restricted_operator_policy_digest: Sha256Digest::of_bytes(&operator),
    })
}

/// Renders the request summary `new` prints before planning.
///
/// # Errors
/// Returns an error when a requested destination's profile is unknown.
fn summary(
    request: &ReleasePlanRequest,
    contract: &QualificationContract,
    override_dir: Option<&Path>,
) -> Result<Vec<(String, String)>> {
    let tier = request.registry_policy()?.tier();
    let mut rows = vec![
        (
            "Release".to_owned(),
            format!(
                "{} ({}, {})",
                request.release_id, request.version, request.release_class
            ),
        ),
        (
            "Registry".to_owned(),
            format!(
                "{} at {} generation {}{}",
                request.registry,
                request.registry_base_commit,
                request.registry_base_generation,
                if request.first_release {
                    if request.registry_base_generation == 0 {
                        if request.surfaces.len() == 1 {
                            " (first release: bootstrap the production surface before publishing)"
                        } else {
                            " (first release: bootstrap both surfaces before publishing)"
                        }
                    } else {
                        " (first release on bootstrapped base)"
                    }
                } else {
                    ""
                }
            ),
        ),
        (
            "Source".to_owned(),
            format!(
                "{}, tag {}",
                request.source.protected_branch, request.source.source_tag
            ),
        ),
        (
            "Predecessor".to_owned(),
            request.qualification_predecessor.as_ref().map_or_else(
                || "none: every target is in scope".to_owned(),
                |predecessor| format!("{} {}", predecessor.release_id, predecessor.manifest_digest),
            ),
        ),
    ];
    for surface in &request.surfaces {
        rows.push((
            format!("Surface {}", surface.role),
            format!(
                "{} {} ({})",
                surface_kind_name(surface.kind),
                surface.origin,
                surface.identity
            ),
        ));
    }
    for destination in &request.destinations {
        let cell = contract.destination(tier, destination.surface, &destination.channel)?;
        rows.push((
            format!(
                "Destination {}/{}",
                destination.surface, destination.channel
            ),
            format!("profile {}", cell.profile),
        ));
    }
    let images: Vec<String> = request
        .images
        .iter()
        .flat_map(|image| {
            image.platforms.iter().map(move |cell| match cell.decision {
                MatrixCell::Artifact { .. } => {
                    format!("{} {}", image.system_variant, cell.platform)
                }
                MatrixCell::NotApplicable { .. } => {
                    format!("{} {} not applicable", image.system_variant, cell.platform)
                }
                MatrixCell::Blocked { .. } => {
                    format!("{} {} blocked", image.system_variant, cell.platform)
                }
            })
        })
        .collect();
    rows.push((
        "Images".to_owned(),
        if images.is_empty() {
            "none".to_owned()
        } else {
            images.join(", ")
        },
    ));
    for signer in &request.signers {
        rows.push((
            format!("Signer {:?}", signer.role),
            format!(
                "{} of {} ({})",
                signer.threshold,
                signer.key_ids.join(", "),
                signer.provider_revision
            ),
        ));
    }
    rows.push((
        "Override".to_owned(),
        override_dir.map_or_else(|| "none".to_owned(), |path| path.display().to_string()),
    ));
    rows.push((
        "Policies".to_owned(),
        format!(
            "contract {}, retention {} {}, operator {}",
            request.public_evidence_policy_digest,
            request.retention.policy_id,
            request.retention.policy_digest,
            request.restricted_operator_policy_digest
        ),
    ));
    Ok(rows)
}

/// Returns the configuration spelling of a surface kind.
const fn surface_kind_name(kind: SurfaceKind) -> &'static str {
    match kind {
        SurfaceKind::Hub => "hub",
        SurfaceKind::Static => "static",
    }
}

/// Writes `bytes` to a new file, or accepts an identical existing file.
///
/// A resumed `new` may find its own earlier outputs; anything different
/// means live state moved and the operator must start over.
async fn write_or_match(path: &Path, bytes: &[u8]) -> Result<()> {
    let path = path.to_path_buf();
    let bytes = bytes.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if path.exists() {
            if capture::control_file(&path, "work file")? != bytes {
                bail!(
                    "{} already exists with different content; remove the unfinished work directory",
                    path.display()
                );
            }
            return Ok(());
        }
        workdir::write_new_file(&path, &bytes)
    })
    .await
    .context("joining work file writer worker")?
}
