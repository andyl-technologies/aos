//! Live surface/registry lookups, first-release base resolution, and predecessor verification.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_image_finalizer::result::FinalizedImageKind;
use aos_nix::NixRunner;
use aos_registry_authoring::registry::release::{RootRegistryBase, inspect_root_base};
use aos_release_coordinator::readback;
use aos_release_format::canonical;
use aos_release_format::plan::{
    ImagePlan, PlannedArtifact, PlannedArtifactSet, PlatformCell, SurfaceKind, SurfaceRole,
};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::qualification::QualificationContract;
use aos_release_format::release_tests::QualificationPredecessor;
use async_trait::async_trait;

use crate::capture;
use crate::config::MaintainerConfig;
use crate::contract;
use crate::options::{ReleaseContractArgs, ReleaseNewArgs};
use crate::workflow::keys;

/// Bound on a static surface's `HEAD` object.
const MAX_HEAD_BYTES: usize = 4096;

/// Bound on a static surface's `info/refs` object.
const MAX_REFS_BYTES: usize = 16 * 1024 * 1024;

/// Registry state a plan starts from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::workflow::new) struct RegistryBase {
    /// Registry default-branch commit.
    pub(in crate::workflow::new) commit: String,
    /// Compare-and-swap generation; zero for static surfaces.
    pub(in crate::workflow::new) generation: u64,
}

/// Evaluated Nix identity of one Linux unsigned image assembly derivation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::workflow::new) struct UnsignedImageAssembly {
    /// Exact `/nix/store/*.drv` derivation path.
    pub(in crate::workflow::new) derivation: String,
    /// Exact `/nix/store/...` output store path.
    pub(in crate::workflow::new) store_path: String,
}

/// Live lookups `new` performs; stubbed in tests.
#[async_trait(?Send)]
pub(in crate::workflow::new) trait LiveState: Sync {
    /// Exports the qualification contract into `output` and returns it.
    async fn contract(
        &self,
        registry: &str,
        tier: Option<aos_release_format::registry::RegistryTier>,
        output: &Path,
    ) -> Result<QualificationContract>;

    /// Requires every configured surface to serve its configured identity.
    async fn verify_surfaces(&self, config: &MaintainerConfig) -> Result<()>;

    /// Reads the registry base served by `role`.
    ///
    /// Returns `None` when the surface holds no ready publication and no
    /// non-failed publication (including a Hub whose only prior publications
    /// are `failed`), which is the unbootstrapped first-release precondition.
    async fn served_base(
        &self,
        config: &MaintainerConfig,
        role: SurfaceRole,
    ) -> Result<Option<RegistryBase>>;

    /// Reports whether `role`'s registry already has at least one published
    /// release, after verifying that a Hub surface's index is `fresh` at
    /// `base_commit`.
    ///
    /// Fails closed when the surface is not a Hub, its index is not fresh at
    /// `base_commit`, or any Hub RPC fails.
    async fn has_published_releases(
        &self,
        config: &MaintainerConfig,
        role: SurfaceRole,
        base_commit: &str,
    ) -> Result<bool>;

    /// Reads the root commit of a first release's authoring clone.
    fn source_registry(&self, path: &Path) -> Result<RootRegistryBase>;

    /// Evaluates `systems.<variant>.config.system.build.unsignedImageAssembly`
    /// for one non-deferred Linux target and release version without building it.
    fn unsigned_image_assembly(
        &self,
        variant: &str,
        platform: Platform,
        release_version: &str,
    ) -> Result<UnsignedImageAssembly>;
}

/// Live lookups over Nix, the surfaces' public routes, and Hub RPC.
pub(super) struct Live<'a> {
    pub(super) nix: &'a NixRunner,
    pub(super) printer: &'a Printer,
}

#[async_trait(?Send)]
impl LiveState for Live<'_> {
    async fn contract(
        &self,
        registry: &str,
        tier: Option<aos_release_format::registry::RegistryTier>,
        output: &Path,
    ) -> Result<QualificationContract> {
        // A resumed `new` reuses the contract it already exported; the plan
        // leaf re-evaluates it and rejects any drift.
        if !output.exists() {
            contract::run(
                &ReleaseContractArgs {
                    registry: registry.to_owned(),
                    tier: tier.map(|value| value.as_str().to_owned()),
                    to: None,
                    input: None,
                    output: Some(output.to_path_buf()),
                },
                self.nix,
                self.printer,
            )?;
        }
        let bytes = capture::control_file(output, "qualification contract")?;
        let contract: QualificationContract =
            canonical::from_slice(&bytes, "qualification contract")?;
        contract.validate()?;
        Ok(contract)
    }

    async fn verify_surfaces(&self, config: &MaintainerConfig) -> Result<()> {
        let client = readback::public_client()?;
        for (role, surface) in config.configured_surfaces() {
            let planned = surface.planned(role);
            match planned.kind {
                SurfaceKind::Hub => {
                    readback::verify_deployment(&client, &planned.origin, &planned.identity).await
                }
                SurfaceKind::Static => {
                    let base = readback::base_url(planned.readback())?;
                    readback::verify_static_identity(&client, &base, &planned.identity).await
                }
            }
            .with_context(|| format!("verifying the {role} surface identity"))?;
        }
        Ok(())
    }

    async fn served_base(
        &self,
        config: &MaintainerConfig,
        role: SurfaceRole,
    ) -> Result<Option<RegistryBase>> {
        let surface = surface_for_role(config, role)?;
        match surface.kind {
            SurfaceKind::Static => {
                let planned = surface.planned(role);
                let client = readback::public_client()?;
                let base = readback::base_url(planned.readback())?;
                // The registry head object is written last, so its absence
                // means no publication was ever completed on the surface.
                let Some(head) =
                    readback::fetch_small(&client, &base, "HEAD", MAX_HEAD_BYTES).await?
                else {
                    return Ok(None);
                };
                let refs = readback::fetch_small(&client, &base, "info/refs", MAX_REFS_BYTES)
                    .await?
                    .with_context(|| {
                        format!("the {role} surface serves a registry HEAD without info/refs")
                    })?;
                Ok(Some(RegistryBase {
                    commit:
                        aos_registry_authoring::registry::hub_publication::inventory::publication_default_commit(
                            &head, &refs,
                        )?,
                    generation: 0,
                }))
            }
            SurfaceKind::Hub => {
                let hub = crate::hub_client::release_hub_client(
                    &surface.origin,
                    surface.token()?.as_deref(),
                )
                .await
                .with_context(|| format!("authenticating to the {role} Hub"))?;
                hub_served_base(&hub, &config.registry, role).await
            }
        }
    }

    async fn has_published_releases(
        &self,
        config: &MaintainerConfig,
        role: SurfaceRole,
        base_commit: &str,
    ) -> Result<bool> {
        let surface = surface_for_role(config, role)?;
        match surface.kind {
            SurfaceKind::Hub => {
                let hub = crate::hub_client::release_hub_client(
                    &surface.origin,
                    surface.token()?.as_deref(),
                )
                .await
                .with_context(|| format!("authenticating to the {role} Hub"))?;
                hub_has_published_releases(&hub, &config.registry, base_commit, role).await
            }
            SurfaceKind::Static => {
                bail!(
                    "--first-release on an already-bootstrapped surface is only supported for \
                     Hub registries, but the {role} surface is static; plan an ordinary release \
                     instead"
                );
            }
        }
    }

    fn source_registry(&self, path: &Path) -> Result<RootRegistryBase> {
        inspect_root_base(path)
            .with_context(|| format!("reading the first release base from {}", path.display()))
    }

    fn unsigned_image_assembly(
        &self,
        variant: &str,
        platform: Platform,
        release_version: &str,
    ) -> Result<UnsignedImageAssembly> {
        // Evaluate with the same native-vs-cross split as `step plan` and
        // `step build` so the native platform retains the ordinary stdenv, and
        // pass the planned release version via `--argstr releaseVersion`.
        let build_platform: String =
            serde_json::from_value(self.nix.eval_json("stdenv.buildPlatform.system")?)
                .context("decoding the native Nix build platform")?;
        let attribute = format!("systems.{variant}.config.system.build.unsignedImageAssembly");
        let target = (platform.as_str() != build_platform).then_some(platform.as_str());
        let derivation = self
            .nix
            .instantiate_for_release(&attribute, target, release_version)?;
        let outputs = self.nix.derivation_outputs(&derivation)?;
        let store_path = outputs.get("out").cloned().with_context(|| {
            format!(
                "unsigned image assembly derivation {} lacks an 'out' output",
                derivation.display()
            )
        })?;
        let derivation_text = derivation
            .to_str()
            .context("unsigned image assembly derivation path is not UTF-8")?
            .to_owned();
        Ok(UnsignedImageAssembly {
            derivation: derivation_text,
            store_path,
        })
    }
}

/// Auto-derives the canonical Linux [`ImagePlan`] matrix from the qualification
/// contract and clean checkout when `--images` is omitted.
///
/// Selects every distinct `system_variant` named by `contract.package_rules`
/// execution bindings (falling back to `server` when none are declared), marks
/// platforms in `contract.deferred_platforms` inapplicable under
/// `platform-release-deferred/v1`, and populates every non-deferred Linux cell
/// with all 11 canonical [`FinalizedImageKind`] planned artifacts (binding
/// `logical-disk` to the evaluated `unsignedImageAssembly` derivation and store
/// path).
///
/// # Errors
///
/// Returns an error if evaluating any non-deferred Linux `unsignedImageAssembly`
/// derivation or output store path fails.
pub(super) fn derive_images(
    contract: &QualificationContract,
    release_version: &str,
    live: &dyn LiveState,
) -> Result<Vec<ImagePlan>> {
    let mut variants: BTreeSet<String> = contract
        .package_rules
        .iter()
        .filter_map(|rule| {
            rule.execution
                .as_ref()
                .map(|execution| execution.system_variant().to_owned())
        })
        .collect();
    if variants.is_empty() {
        variants.insert("server".to_owned());
    }

    let mut kinds = FinalizedImageKind::ALL;
    kinds.sort_by_key(|kind| kind.artifact_id());

    // Collect every non-deferred (variant, platform) cell in sorted order and
    // evaluate their Nix unsignedImageAssembly derivations concurrently with
    // bounded parallelism, preserving deterministic output ordering.
    let non_deferred: Vec<(String, Platform)> = variants
        .iter()
        .flat_map(|variant| {
            Platform::LINUX
                .into_iter()
                .filter(|platform| !contract.is_deferred(*platform))
                .map(move |platform| (variant.clone(), platform))
        })
        .collect();
    let evaluated_assemblies =
        capture::parallel_try_map_with_workers(non_deferred, 4, |(variant, platform)| {
            let assembly = live
                .unsigned_image_assembly(&variant, platform, release_version)
                .with_context(|| {
                    format!("deriving unsigned image assembly for {variant} on {platform}")
                })?;
            Ok(((variant, platform), assembly))
        })?
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();

    let mut plans = Vec::with_capacity(variants.len());
    for variant in variants {
        let mut platforms = Vec::with_capacity(Platform::LINUX.len());
        for platform in Platform::LINUX {
            let decision = if contract.is_deferred(platform) {
                MatrixCell::NotApplicable {
                    rule: "platform-release-deferred/v1".to_owned(),
                    reason: "Release publication is deferred on this platform".to_owned(),
                }
            } else {
                let assembly = evaluated_assemblies
                    .get(&(variant.clone(), platform))
                    .with_context(|| {
                        format!("missing evaluated assembly for {variant} on {platform}")
                    })?;
                let artifacts = kinds
                    .into_iter()
                    .map(|kind| {
                        let id = format!("image/{variant}/{platform}/{}", kind.artifact_id());
                        if kind == FinalizedImageKind::LogicalDisk {
                            PlannedArtifact {
                                id,
                                derivation: Some(assembly.derivation.clone()),
                                output: Some("out".to_owned()),
                                store_path: Some(assembly.store_path.clone()),
                                source_store_paths: Vec::new(),
                            }
                        } else {
                            PlannedArtifact {
                                id,
                                derivation: None,
                                output: None,
                                store_path: None,
                                source_store_paths: Vec::new(),
                            }
                        }
                    })
                    .collect();
                MatrixCell::Artifact {
                    artifact: PlannedArtifactSet { artifacts },
                }
            };
            platforms.push(PlatformCell { platform, decision });
        }
        plans.push(ImagePlan {
            system_variant: variant,
            platforms,
        });
    }
    Ok(plans)
}

/// Resolves the configured surface for `role`.
fn surface_for_role(
    config: &MaintainerConfig,
    role: SurfaceRole,
) -> Result<&crate::config::SurfaceConfig> {
    match role {
        SurfaceRole::Staging => config
            .surfaces
            .staging
            .as_ref()
            .context("maintainer configuration has no staging surface"),
        SurfaceRole::Production => Ok(&config.surfaces.production),
    }
}

/// Resolves the registry base served by a Hub surface.
///
/// Uses a single-RPC `state = "ready"` fast path first (requiring `ordinal > 0`).
/// When no `ready` publication exists, paginates `ListRegistryPublications`
/// across all states (`state = ""`, `page_size = 200`), failing closed on any
/// publication whose `state != "failed"`, and treats a Hub holding zero
/// publications or only `failed` publications as unbootstrapped (`Ok(None)`).
///
/// # Errors
///
/// Returns an error if any Hub RPC fails, a ready publication carries a
/// non-positive ordinal or malformed pagination, or any non-failed publication
/// exists without a ready publication.
pub(in crate::workflow::new) async fn hub_served_base(
    hub: &aos_hub_client::hub::HubClient,
    registry: &str,
    base_role: SurfaceRole,
) -> Result<Option<RegistryBase>> {
    let ready = hub
        .call_topology(
            aos_hub_client::hub::hub_rpc::ListRegistryPublications,
            &aos_hub_api::ListRegistryPublicationsRequest {
                registry: registry.to_owned(),
                state: "ready".to_owned(),
                page_size: 1,
                page_token: String::new(),
            },
        )
        .await?;
    if let Some(current) = ready.publications.first() {
        if current.state != "ready" {
            bail!(
                "the {base_role} Hub returned non-ready publication (state: {}) for ready-base check",
                current.state
            );
        }
        let generation = u64::try_from(current.ordinal)
            .with_context(|| format!("{base_role} Hub publication ordinal is negative"))?;
        if generation == 0 {
            bail!("{base_role} Hub ready publication has invalid zero ordinal");
        }
        return Ok(Some(RegistryBase {
            commit: current.default_commit.clone(),
            generation,
        }));
    }
    if !ready.next_page_token.is_empty() {
        bail!(
            "the {base_role} Hub returned an empty ready-publication page with a continuation token"
        );
    }

    // Fail closed if any publication exists in a state other than `failed`
    // (including `preparing`, `writing_pointers`, `retired`, or any future state).
    if let Some(found) = crate::surface::find_non_failed_hub_publication(hub, registry).await? {
        match found.state.as_str() {
            "preparing" | "writing_pointers" => bail!(
                "the {base_role} Hub holds an in-progress ({}) registry publication with no \
                 ready publication; finish or abort the pending publication first",
                found.state
            ),
            "retired" => bail!(
                "the {base_role} Hub holds retired registry publications but none is ready; \
                 restore or repair the registry before planning a release"
            ),
            other => bail!(
                "the {base_role} Hub holds a non-failed ({other}) registry publication with no \
                 ready publication; resolve it before planning a release"
            ),
        }
    }

    // Only failed publications (or none at all) remain; treat the surface as unbootstrapped.
    Ok(None)
}

/// Checks via `RegistryService.GetRegistry` and `RegistryService.ListReleases`
/// whether a Hub registry already has one or more verified published releases.
///
/// `ListReleases` reads the indexed `releases` table, so this function fails
/// closed unless `GetRegistry` reports `index_state == "fresh"` and
/// `last_indexed_commit == base_commit` before querying `ListReleases`.
///
/// # Errors
///
/// Returns an error if either Hub RPC fails, the registry response is empty,
/// or the registry index is not `fresh` at `base_commit`.
pub(in crate::workflow::new) async fn hub_has_published_releases(
    hub: &aos_hub_client::hub::HubClient,
    registry: &str,
    base_commit: &str,
    role: SurfaceRole,
) -> Result<bool> {
    let meta = hub
        .call_topology(
            aos_hub_client::hub::hub_rpc::GetRegistry,
            &aos_hub_api::GetRegistryRequest {
                slug: registry.to_owned(),
            },
        )
        .await
        .with_context(|| {
            format!("checking registry index state for {registry} on the {role} Hub")
        })?;
    let record = meta.registry.with_context(|| {
        format!("the {role} Hub returned an empty registry record for {registry}")
    })?;
    if record.index_state != "fresh" {
        bail!(
            "cannot verify zero published releases for {registry} on the {role} Hub while its \
             registry index state is '{}' (expected 'fresh'); wait for indexing to converge \
             before planning --first-release",
            record.index_state
        );
    }
    if record.last_indexed_commit != base_commit {
        bail!(
            "cannot verify zero published releases for {registry} on the {role} Hub: \
             last_indexed_commit '{}' does not match served base commit '{base_commit}'; wait for \
             indexing to converge before planning --first-release",
            record.last_indexed_commit
        );
    }

    let response = hub
        .call_topology(
            aos_hub_client::hub::hub_rpc::ListReleases,
            &aos_hub_api::ListReleasesRequest {
                slug: registry.to_owned(),
                page_size: 1,
                page_token: String::new(),
            },
        )
        .await
        .with_context(|| format!("checking published releases for {registry} on the {role} Hub"))?;
    Ok(!response.releases.is_empty() || !response.next_page_token.is_empty())
}

/// Derives the registry base: the primary surface's (`staging` when
/// configured, otherwise `production`), or a first release's root.
///
/// With `--first-release`:
/// - when the primary surface holds no ready publication (`served == None`),
///   requires `--source-registry` and plans the authoring clone's root commit
///   at generation 0;
/// - when the primary surface already holds a ready Hub publication
///   (`served == Some`), verifies fail-closed that the registry index is
///   `fresh` at `base.commit` with zero published releases (and on a two-surface
///   configuration, validates that `production` is also bootstrapped at
///   `base.commit` with a fresh index and zero published releases) before
///   planning from `base` (cross-checking `--source-registry` when supplied).
///
/// # Errors
/// Returns an error when the surface holds no publication without
/// `--first-release`, already has published releases or a stale/non-fresh
/// index with `--first-release`, is a static surface already holding a
/// publication with `--first-release`, has an unbootstrapped or mismatched
/// production surface in a two-surface configuration, or the first release's
/// authoring clone is missing, unusable, names another registry, or disagrees
/// with the bootstrapped commit.
pub(super) async fn registry_base(
    args: &ReleaseNewArgs,
    config: &MaintainerConfig,
    live: &dyn LiveState,
) -> Result<RegistryBase> {
    let base_role = if config.has_staging_surface() {
        SurfaceRole::Staging
    } else {
        SurfaceRole::Production
    };
    let served = live.served_base(config, base_role).await?;
    match (args.first_release, served) {
        (false, Some(base)) => Ok(base),
        (false, None) => bail!(
            "the {base_role} surface holds no publication of {}; plan the registry's first \
             release with --first-release --source-registry <clean authoring clone>",
            config.registry
        ),
        (true, Some(base)) => {
            if live
                .has_published_releases(config, base_role, &base.commit)
                .await?
            {
                bail!(
                    "--first-release requires a {base_role} surface with zero published releases, \
                     but {} at {} generation {} already has published releases; plan an ordinary \
                     release with a predecessor instead",
                    config.registry,
                    base.commit,
                    base.generation
                );
            }
            if base.generation == 0 {
                bail!(
                    "--first-release on an already-bootstrapped {base_role} surface requires a \
                     Hub publication generation > 0, but {} at {} has generation 0; plan an \
                     ordinary release instead",
                    config.registry,
                    base.commit
                );
            }
            if base_role == SurfaceRole::Staging {
                let prod_base = live
                    .served_base(config, SurfaceRole::Production)
                    .await?
                    .with_context(|| {
                        format!(
                            "--first-release on an already-bootstrapped staging surface requires \
                             the production surface to also be bootstrapped at {}, but the \
                             production surface holds no ready publication; bootstrap production \
                             first",
                            base.commit
                        )
                    })?;
                if prod_base.commit != base.commit {
                    bail!(
                        "--first-release on an already-bootstrapped staging surface requires the \
                         production surface to serve the same base commit {}, but production \
                         serves {} (generation {})",
                        base.commit,
                        prod_base.commit,
                        prod_base.generation
                    );
                }
                if live
                    .has_published_releases(config, SurfaceRole::Production, &base.commit)
                    .await?
                {
                    bail!(
                        "--first-release requires a production surface with zero published \
                         releases, but {} at {} generation {} already has published releases; \
                         plan an ordinary release with a predecessor instead",
                        config.registry,
                        prod_base.commit,
                        prod_base.generation
                    );
                }
                if prod_base.generation == 0 {
                    bail!(
                        "--first-release on an already-bootstrapped production surface requires a \
                         Hub publication generation > 0, but {} at {} has generation 0; plan an \
                         ordinary release instead",
                        config.registry,
                        prod_base.commit
                    );
                }
            }
            if let Some(clone) = args.source_registry.as_deref() {
                let root = first_release_base(&config.registry, &live.source_registry(clone)?)?;
                if root.commit != base.commit {
                    bail!(
                        "--source-registry root commit {} does not match the {base_role} \
                         surface's bootstrapped commit {} (generation {})",
                        root.commit,
                        base.commit,
                        base.generation
                    );
                }
            }
            Ok(base)
        }
        (true, None) => {
            let clone = args.source_registry.as_deref().with_context(|| {
                format!(
                    "--first-release requires --source-registry when the {base_role} surface \
                     holds no publication"
                )
            })?;
            first_release_base(&config.registry, &live.source_registry(clone)?)
        }
    }
}

/// Plans a new registry's root commit as the base of its first release.
///
/// The clone's committed authoring name must be the registry's slash-free
/// alias (`andyl-experimental` for `andyl/experimental`) or its bare name
/// (`experimental`). A first release compares-and-swaps against nothing, so
/// it plans generation 0.
///
/// # Errors
/// Returns an error when the clone names a different registry.
pub(in crate::workflow::new) fn first_release_base(
    registry: &str,
    root: &RootRegistryBase,
) -> Result<RegistryBase> {
    let (owner, name) = registry
        .split_once('/')
        .with_context(|| format!("registry {registry} has no owner"))?;
    let alias = format!("{owner}-{name}");
    if root.name != alias && root.name != name {
        bail!(
            "the source registry clone is named {}, not {alias} or {name}; it does not \
             author {registry}",
            root.name
        );
    }
    Ok(RegistryBase {
        commit: root.commit.clone(),
        generation: 0,
    })
}

/// Returns the configured predecessor bundle's manifest envelope path.
pub(in crate::workflow) fn predecessor_manifest(config: &MaintainerConfig) -> Option<PathBuf> {
    config
        .predecessor_bundle
        .as_ref()
        .map(|bundle| bundle.join("release-manifest.json"))
}

/// Verifies the configured predecessor bundle offline and names it.
///
/// The bundle may be a retained qualification snapshot; it must verify
/// against the configuration's independent `trusted_keys` and belong to the
/// configured registry.
///
/// # Errors
/// Returns an error for an unreadable, unverifiable, or foreign bundle.
pub(super) fn predecessor(
    config: &MaintainerConfig,
) -> Result<Option<(QualificationPredecessor, PathBuf)>> {
    let Some(bundle) = &config.predecessor_bundle else {
        return Ok(None);
    };
    let captured = capture::bundle(bundle)?;
    let trusted = crate::verify::load_trusted_keys(&keys::trusted(config)?)?;
    let summary = aos_release_format::verify::verify_release(
        &captured.plan_bytes,
        &captured.manifest_bytes,
        &captured.files,
        &trusted,
    )
    .with_context(|| format!("verifying predecessor bundle {}", bundle.display()))?;
    let plan: aos_release_format::plan::ReleasePlan =
        canonical::from_slice(&captured.plan_bytes, "predecessor plan")?;
    if plan.registry != config.registry {
        bail!("predecessor bundle belongs to registry {}", plan.registry);
    }
    Ok(Some((
        QualificationPredecessor {
            registry: plan.registry,
            release_id: summary.release_id,
            manifest_digest: summary.manifest_digest,
        },
        bundle.join("release-manifest.json"),
    )))
}
