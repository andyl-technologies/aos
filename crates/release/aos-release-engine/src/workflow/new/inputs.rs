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

    /// Reads the registry base served by the primary surface (`staging` when
    /// configured, otherwise `production` for single-surface testing registries).
    ///
    /// Returns `None` only when the surface holds no publication of the
    /// registry at all, which is the precondition of a first release.
    async fn served_base(&self, config: &MaintainerConfig) -> Result<Option<RegistryBase>>;

    /// Reads the root commit of a first release's authoring clone.
    fn source_registry(&self, path: &Path) -> Result<RootRegistryBase>;

    /// Evaluates `systems.<variant>.config.system.build.unsignedImageAssembly`
    /// for one non-deferred Linux target without building it.
    fn unsigned_image_assembly(
        &self,
        variant: &str,
        platform: Platform,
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

    async fn served_base(&self, config: &MaintainerConfig) -> Result<Option<RegistryBase>> {
        let (base_role, surface) = match &config.surfaces.staging {
            Some(staging) => (SurfaceRole::Staging, staging),
            None => (SurfaceRole::Production, &config.surfaces.production),
        };
        match surface.kind {
            SurfaceKind::Static => {
                let planned = surface.planned(base_role);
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
                        format!("the {base_role} surface serves a registry HEAD without info/refs")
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
                .with_context(|| format!("authenticating to the {base_role} Hub"))?;
                let list = |state: &str| aos_hub_api::ListRegistryPublicationsRequest {
                    registry: config.registry.clone(),
                    state: state.to_owned(),
                    page_size: 1,
                    page_token: String::new(),
                };

                // Any publication, in any state, means the registry was
                // bootstrapped or a bootstrap is under way.
                let any = hub
                    .call_topology(
                        aos_hub_client::hub::hub_rpc::ListRegistryPublications,
                        &list(""),
                    )
                    .await?;
                if any.publications.is_empty() && any.next_page_token.is_empty() {
                    return Ok(None);
                }

                let ready = hub
                    .call_topology(
                        aos_hub_client::hub::hub_rpc::ListRegistryPublications,
                        &list("ready"),
                    )
                    .await?;
                let current = ready.publications.first().with_context(|| {
                    format!(
                        "the {base_role} Hub holds registry publications but none is ready; \
                         finish or retire the pending publication first"
                    )
                })?;
                Ok(Some(RegistryBase {
                    commit: current.default_commit.clone(),
                    generation: u64::try_from(current.ordinal).with_context(|| {
                        format!("{base_role} Hub publication ordinal is negative")
                    })?,
                }))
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
    ) -> Result<UnsignedImageAssembly> {
        // Evaluate with the same native-vs-cross split as `step plan` and
        // `step build` so the native platform retains the ordinary stdenv.
        let build_platform: String =
            serde_json::from_value(self.nix.eval_json("stdenv.buildPlatform.system")?)
                .context("decoding the native Nix build platform")?;
        let attribute = format!("systems.{variant}.config.system.build.unsignedImageAssembly");
        let derivation = if platform.as_str() == build_platform {
            self.nix.instantiate(&attribute)?
        } else {
            self.nix
                .instantiate_for_target(&attribute, platform.as_str())?
        };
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
                .unsigned_image_assembly(&variant, platform)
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

/// Derives the registry base: the primary surface's (`staging` when
/// configured, otherwise `production`), or a first release's root.
///
/// # Errors
/// Returns an error when the surface holds no publication without
/// `--first-release`, already holds one with it, or the first release's
/// authoring clone is unusable or names another registry.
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
    let served = live.served_base(config).await?;
    match (args.first_release, served) {
        (false, Some(base)) => Ok(base),
        (false, None) => bail!(
            "the {base_role} surface holds no publication of {}; plan the registry's first \
             release with --first-release --source-registry <clean authoring clone>",
            config.registry
        ),
        (true, Some(base)) => bail!(
            "--first-release requires a {base_role} surface without any publication, but it \
             serves {} at {} generation {}; plan an ordinary release instead",
            config.registry,
            base.commit,
            base.generation
        ),
        (true, None) => {
            let clone = args
                .source_registry
                .as_deref()
                .context("--first-release requires --source-registry")?;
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
