//! Request assembly from a configuration fixture with stubbed live lookups.

use std::path::Path;
use std::sync::Mutex;

use aos_image_finalizer::result::FinalizedImageKind;
use aos_release_format::plan::{ReleaseClass, SurfaceRole};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::signing::SignerRole;

use super::*;
use crate::workflow::testing::{ConfigFixture, config_fixture, contract};

/// Live lookups answered from fixtures, without Nix or network access.
struct StubLive {
    /// Base the staging surface serves; `None` before any publication.
    served: Option<RegistryBase>,
    /// Base the production surface serves; defaults to `served` when `None`.
    production_served: Option<Option<RegistryBase>>,
    /// Whether the staging surface already has at least one published release.
    has_releases: bool,
    /// Whether the production surface already has at least one published release.
    production_has_releases: Option<bool>,
    /// Optional error returned by `has_published_releases` for production (e.g. stale index).
    production_release_check_error: Option<&'static str>,
    /// Root commit returned by `source_registry`.
    clone_commit: &'static str,
    /// Authoring name committed in the first release's clone.
    clone_name: &'static str,
    /// Optional deferred platforms override injected into the contract fixture.
    deferred_platforms: Vec<Platform>,
    /// Recorded `(variant, platform, release_version)` tuples queried through `unsigned_image_assembly`.
    evaluated_images: Mutex<Vec<(String, Platform, String)>>,
}

impl StubLive {
    /// A staging surface serving [`BASE_COMMIT`] with existing published releases.
    fn serving() -> Self {
        Self {
            served: Some(RegistryBase {
                commit: BASE_COMMIT.to_owned(),
                generation: 0,
            }),
            production_served: None,
            has_releases: true,
            production_has_releases: None,
            production_release_check_error: None,
            clone_commit: ROOT_COMMIT,
            clone_name: "andyl-experimental",
            deferred_platforms: Vec::new(),
            evaluated_images: Mutex::new(Vec::new()),
        }
    }

    /// Both staging and production Hub surfaces bootstrapped at `generation`
    /// with zero published releases.
    fn bootstrapped_zero_releases(generation: u64, clone_commit: &'static str) -> Self {
        let base = RegistryBase {
            commit: BASE_COMMIT.to_owned(),
            generation,
        };
        Self {
            served: Some(base.clone()),
            production_served: Some(Some(base)),
            has_releases: false,
            production_has_releases: Some(false),
            production_release_check_error: None,
            clone_commit,
            clone_name: "andyl-experimental",
            deferred_platforms: Vec::new(),
            evaluated_images: Mutex::new(Vec::new()),
        }
    }

    /// A Hub staging surface serving [`BASE_COMMIT`] at `generation` with published releases.
    fn serving_hub_with_releases(generation: u64) -> Self {
        let base = RegistryBase {
            commit: BASE_COMMIT.to_owned(),
            generation,
        };
        Self {
            served: Some(base.clone()),
            production_served: Some(Some(base)),
            has_releases: true,
            production_has_releases: Some(true),
            production_release_check_error: None,
            clone_commit: BASE_COMMIT,
            clone_name: "andyl-experimental",
            deferred_platforms: Vec::new(),
            evaluated_images: Mutex::new(Vec::new()),
        }
    }

    /// A staging surface serving [`BASE_COMMIT`] with explicit deferred Linux platforms.
    fn serving_with_deferred(deferred_platforms: Vec<Platform>) -> Self {
        Self {
            deferred_platforms,
            ..Self::serving()
        }
    }

    /// A staging surface that holds no publication yet.
    fn empty(clone_name: &'static str) -> Self {
        Self {
            served: None,
            production_served: Some(None),
            has_releases: false,
            production_has_releases: Some(false),
            production_release_check_error: None,
            clone_commit: ROOT_COMMIT,
            clone_name,
            deferred_platforms: Vec::new(),
            evaluated_images: Mutex::new(Vec::new()),
        }
    }
}

const BASE_COMMIT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

const ROOT_COMMIT: &str = "2222222222222222222222222222222222222222222222222222222222222222";

#[async_trait(?Send)]
impl LiveState for StubLive {
    async fn contract(
        &self,
        _registry: &str,
        _tier: Option<aos_release_format::registry::RegistryTier>,
        output: &Path,
    ) -> Result<QualificationContract> {
        let mut contract = contract()?;
        if !self.deferred_platforms.is_empty() {
            contract.deferred_platforms = self.deferred_platforms.clone();
        }
        if !output.exists() {
            workdir::write_new_json(output, &contract)?;
        }
        Ok(contract)
    }

    async fn verify_surfaces(&self, _config: &MaintainerConfig) -> Result<()> {
        Ok(())
    }

    async fn served_base(
        &self,
        _config: &MaintainerConfig,
        role: SurfaceRole,
    ) -> Result<Option<RegistryBase>> {
        match role {
            SurfaceRole::Staging => Ok(self.served.clone()),
            SurfaceRole::Production => Ok(self
                .production_served
                .clone()
                .unwrap_or_else(|| self.served.clone())),
        }
    }

    async fn has_published_releases(
        &self,
        _config: &MaintainerConfig,
        role: SurfaceRole,
        _base_commit: &str,
    ) -> Result<bool> {
        match role {
            SurfaceRole::Staging => Ok(self.has_releases),
            SurfaceRole::Production => {
                if let Some(error) = self.production_release_check_error {
                    bail!("{error}");
                }
                Ok(self.production_has_releases.unwrap_or(self.has_releases))
            }
        }
    }

    fn source_registry(&self, path: &Path) -> Result<RootRegistryBase> {
        if !path.ends_with("source-registry") {
            bail!("unexpected source registry {}", path.display());
        }
        Ok(RootRegistryBase {
            commit: self.clone_commit.to_owned(),
            name: self.clone_name.to_owned(),
        })
    }

    fn unsigned_image_assembly(
        &self,
        variant: &str,
        platform: Platform,
        release_version: &str,
    ) -> Result<UnsignedImageAssembly> {
        if self.deferred_platforms.contains(&platform) {
            bail!("must not evaluate unsigned image assembly for deferred platform {platform}");
        }
        if let Ok(mut calls) = self.evaluated_images.lock() {
            calls.push((variant.to_owned(), platform, release_version.to_owned()));
        }
        let hash = match platform {
            Platform::X86_64Linux => "0123456789abcdfghijklmnpqrsvwxyz",
            Platform::Aarch64Linux => "zyxwvsrqpnmkljihgfdcban987654321",
            _ => bail!("non-Linux platform {platform}"),
        };
        Ok(UnsignedImageAssembly {
            derivation: format!("/nix/store/{hash}-{variant}-{platform}-unsigned.drv"),
            store_path: format!("/nix/store/{hash}-{variant}-{platform}-unsigned"),
        })
    }
}

fn args(fixture: &ConfigFixture, registry: &str) -> Result<ReleaseNewArgs> {
    let images = fixture.directory.path().join("images.json");
    if !images.exists() {
        std::fs::write(&images, b"[]")?;
    }
    Ok(ReleaseNewArgs {
        registry: registry.to_owned(),
        tier: None,
        hub: None,
        version: "2026.9.0-dev.20260929.1".to_owned(),
        release_id: None,
        branch_prefix: None,
        config: None,
        work: None,
        override_dir: None,
        first_release: false,
        source_registry: None,
        request_only: false,
        images: Some(images),
    })
}

/// Returns `args` for a first release from the fixture's authoring clone.
fn first_release_args(fixture: &ConfigFixture) -> Result<ReleaseNewArgs> {
    Ok(ReleaseNewArgs {
        first_release: true,
        source_registry: Some(fixture.directory.path().join("source-registry")),
        ..args(fixture, "andyl/experimental")?
    })
}

/// Returns the full error chain of a failed `prepare`.
async fn prepare_error(args: &ReleaseNewArgs, fixture: &ConfigFixture, live: &StubLive) -> String {
    match prepare(args, &fixture.path, &fixture.config, live).await {
        Ok(_) => panic!("prepare unexpectedly succeeded"),
        Err(error) => format!("{error:#}"),
    }
}

#[tokio::test]
async fn new_derives_the_request_from_configuration_and_contract() -> Result<()> {
    let fixture = config_fixture()?;
    let prepared = prepare(
        &args(&fixture, "andyl/experimental")?,
        &fixture.path,
        &fixture.config,
        &StubLive::serving(),
    )
    .await?;
    let request = &prepared.request;

    assert_eq!(request.release_id, "release-2026.9.0-dev.20260929.1");
    assert_eq!(request.release_class, ReleaseClass::Edge);
    assert_eq!(request.registry_base_commit, BASE_COMMIT);
    assert_eq!(request.registry_base_generation, 0);
    assert_eq!(request.source.source_tag, "release/2026.9.0-dev.20260929.1");
    assert_eq!(request.source.protected_branch, "master");
    assert_eq!(
        request.source.contributor_authorization_digest,
        Sha256Digest::of_bytes(b"{\"authorized\":true}\n")
    );

    // The testing tier carries edge only: both edge destinations, nothing else.
    let mut destinations: Vec<String> = request
        .destinations
        .iter()
        .map(|destination| format!("{}/{}", destination.surface, destination.channel))
        .collect();
    destinations.sort();
    assert_eq!(destinations, ["production/edge", "staging/edge"]);
    assert!(
        request
            .destinations
            .iter()
            .all(|destination| destination.effective.is_none())
    );

    assert_eq!(request.surfaces.len(), 2);
    assert_eq!(request.surfaces[0].role, SurfaceRole::Staging);
    assert_eq!(request.surfaces[1].identity, "cdn-2026-09");
    let evidence = request
        .signers
        .iter()
        .find(|signer| signer.role == SignerRole::ReleaseEvidence)
        .context("release-evidence signer")?;
    assert_eq!(evidence.threshold, 2);
    assert_eq!(request.retention.policy_id, "retention");
    assert_eq!(
        request.retention.policy_digest,
        Sha256Digest::of_bytes(b"# Retention\n")
    );
    assert_eq!(
        request.restricted_operator_policy_digest,
        Sha256Digest::of_bytes(b"# Operator policy\n")
    );
    assert_eq!(request.public_evidence_policy_digest, contract()?.digest()?);
    assert!(request.qualification_predecessor.is_none());
    assert!(request.change_scope.is_none());

    // The request and the authorization summary it binds are in the work directory.
    let work = &prepared.work;
    assert_eq!(
        work.root(),
        fixture
            .directory
            .path()
            .join("releases/release-2026.9.0-dev.20260929.1")
    );
    let written: ReleasePlanRequest =
        canonical::from_slice(&std::fs::read(work.request())?, "request")?;
    assert_eq!(&written, request);
    assert!(work.contributor_authorization().is_file());
    assert_eq!(prepared.index.registry, "andyl/experimental");

    let rows: Vec<&str> = prepared
        .summary
        .iter()
        .map(|(label, _)| label.as_str())
        .collect();
    assert!(rows.contains(&"Destination production/edge"));
    assert!(rows.contains(&"Predecessor"));
    assert!(prepared.summary.contains(&(
        "Surface staging".to_owned(),
        "hub https://aos.staging.example (staging-2026-09)".to_owned()
    )));
    assert!(prepared.summary.contains(&(
        "Destination production/edge".to_owned(),
        "profile build".to_owned()
    )));
    Ok(())
}

#[tokio::test]
async fn new_is_resumable_until_the_plan_is_frozen() -> Result<()> {
    let fixture = config_fixture()?;
    let first = prepare(
        &args(&fixture, "andyl/experimental")?,
        &fixture.path,
        &fixture.config,
        &StubLive::serving(),
    )
    .await?;
    let again = prepare(
        &args(&fixture, "andyl/experimental")?,
        &fixture.path,
        &fixture.config,
        &StubLive::serving(),
    )
    .await?;
    assert_eq!(first.request, again.request);

    std::fs::write(first.work.plan(), b"{}")?;
    assert!(
        prepare(
            &args(&fixture, "andyl/experimental")?,
            &fixture.path,
            &fixture.config,
            &StubLive::serving()
        )
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn new_refuses_another_registry() -> Result<()> {
    let fixture = config_fixture()?;
    assert!(
        prepare(
            &args(&fixture, "andyl/main")?,
            &fixture.path,
            &fixture.config,
            &StubLive::serving()
        )
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn first_release_plans_the_clone_root_on_an_empty_staging_surface() -> Result<()> {
    let fixture = config_fixture()?;
    let prepared = prepare(
        &first_release_args(&fixture)?,
        &fixture.path,
        &fixture.config,
        &StubLive::empty("andyl-experimental"),
    )
    .await?;
    let request = &prepared.request;

    assert!(request.first_release);
    assert_eq!(request.registry_base_commit, ROOT_COMMIT);
    assert_eq!(request.registry_base_generation, 0);

    // The flag is part of the reviewed request the work directory keeps.
    let bytes = std::fs::read(prepared.work.request())?;
    assert!(std::str::from_utf8(&bytes)?.contains("\"first_release\":true"));
    let written: ReleasePlanRequest = canonical::from_slice(&bytes, "request")?;
    assert_eq!(&written, request);

    let registry = prepared
        .summary
        .iter()
        .find(|(label, _)| label == "Registry")
        .map(|(_, value)| value.as_str())
        .context("registry summary row")?;
    assert!(registry.contains(ROOT_COMMIT));
    assert!(registry.contains("first release"));
    Ok(())
}

#[tokio::test]
async fn ordinary_requests_do_not_carry_the_first_release_flag() -> Result<()> {
    let fixture = config_fixture()?;
    let prepared = prepare(
        &args(&fixture, "andyl/experimental")?,
        &fixture.path,
        &fixture.config,
        &StubLive::serving(),
    )
    .await?;

    assert!(!prepared.request.first_release);
    let bytes = std::fs::read(prepared.work.request())?;
    assert!(!std::str::from_utf8(&bytes)?.contains("first_release"));
    Ok(())
}

#[tokio::test]
async fn first_release_refuses_a_surface_with_published_releases() -> Result<()> {
    let fixture = config_fixture()?;
    let error = prepare_error(
        &first_release_args(&fixture)?,
        &fixture,
        &StubLive::serving_hub_with_releases(3),
    )
    .await;

    assert!(error.contains("zero published releases"), "{error}");
    assert!(
        error.contains("ordinary release with a predecessor"),
        "{error}"
    );
    assert!(error.contains(BASE_COMMIT), "{error}");
    let request = fixture
        .directory
        .path()
        .join("releases/release-2026.9.0-dev.20260929.1/request.json");
    assert!(!request.exists());
    Ok(())
}

#[tokio::test]
async fn first_release_on_bootstrapped_zero_release_hub_succeeds_without_source_registry()
-> Result<()> {
    let fixture = config_fixture()?;
    let mut no_clone_args = args(&fixture, "andyl/experimental")?;
    no_clone_args.first_release = true;

    let prepared = prepare(
        &no_clone_args,
        &fixture.path,
        &fixture.config,
        &StubLive::bootstrapped_zero_releases(2, BASE_COMMIT),
    )
    .await?;
    let request = &prepared.request;

    assert!(request.first_release);
    assert_eq!(request.registry_base_commit, BASE_COMMIT);
    assert_eq!(request.registry_base_generation, 2);
    assert!(request.qualification_predecessor.is_none());

    let registry = prepared
        .summary
        .iter()
        .find(|(label, _)| label == "Registry")
        .map(|(_, value)| value.as_str())
        .context("registry summary row")?;
    assert!(
        registry.contains("first release on bootstrapped base"),
        "{registry}"
    );
    assert!(!registry.contains("bootstrap both surfaces"), "{registry}");

    // Supplying --source-registry with a matching root commit also succeeds.
    let matching_fixture = config_fixture()?;
    let prepared = prepare(
        &first_release_args(&matching_fixture)?,
        &matching_fixture.path,
        &matching_fixture.config,
        &StubLive::bootstrapped_zero_releases(1, BASE_COMMIT),
    )
    .await?;
    assert!(prepared.request.first_release);
    assert_eq!(prepared.request.registry_base_commit, BASE_COMMIT);
    assert_eq!(prepared.request.registry_base_generation, 1);

    // Supplying --source-registry whose root commit differs fails closed.
    let mismatch_fixture = config_fixture()?;
    let err = prepare_error(
        &first_release_args(&mismatch_fixture)?,
        &mismatch_fixture,
        &StubLive::bootstrapped_zero_releases(1, ROOT_COMMIT),
    )
    .await;
    assert!(err.contains("does not match"), "{err}");

    // A bootstrapped surface with generation 0 fails closed.
    let zero_gen_fixture = config_fixture()?;
    let err = prepare_error(
        &first_release_args(&zero_gen_fixture)?,
        &zero_gen_fixture,
        &StubLive::bootstrapped_zero_releases(0, BASE_COMMIT),
    )
    .await;
    assert!(err.contains("generation > 0"), "{err}");
    Ok(())
}

#[tokio::test]
async fn multi_surface_bootstrapped_first_release_validates_production_surface() -> Result<()> {
    // Unbootstrapped production surface fails closed even when staging is bootstrapped.
    let fixture = config_fixture()?;
    let mut no_clone = args(&fixture, "andyl/experimental")?;
    no_clone.first_release = true;
    let mut unbootstrapped_prod = StubLive::bootstrapped_zero_releases(1, BASE_COMMIT);
    unbootstrapped_prod.production_served = Some(None);
    let err = prepare_error(&no_clone, &fixture, &unbootstrapped_prod).await;
    assert!(
        err.contains("production surface holds no ready publication"),
        "{err}"
    );

    // Production serving a different base commit fails closed.
    let fixture = config_fixture()?;
    let mut no_clone = args(&fixture, "andyl/experimental")?;
    no_clone.first_release = true;
    let mut mismatched_prod = StubLive::bootstrapped_zero_releases(1, BASE_COMMIT);
    mismatched_prod.production_served = Some(Some(RegistryBase {
        commit: ROOT_COMMIT.to_owned(),
        generation: 1,
    }));
    let err = prepare_error(&no_clone, &fixture, &mismatched_prod).await;
    assert!(err.contains("production serves"), "{err}");
    assert!(err.contains(ROOT_COMMIT), "{err}");

    // Production already holding published releases fails closed.
    let fixture = config_fixture()?;
    let mut no_clone = args(&fixture, "andyl/experimental")?;
    no_clone.first_release = true;
    let mut prod_has_releases = StubLive::bootstrapped_zero_releases(1, BASE_COMMIT);
    prod_has_releases.production_has_releases = Some(true);
    let err = prepare_error(&no_clone, &fixture, &prod_has_releases).await;
    assert!(
        err.contains("production surface with zero published releases"),
        "{err}"
    );

    // Production with a stale/non-fresh index fails closed.
    let fixture = config_fixture()?;
    let mut no_clone = args(&fixture, "andyl/experimental")?;
    no_clone.first_release = true;
    let mut stale_prod_index = StubLive::bootstrapped_zero_releases(1, BASE_COMMIT);
    stale_prod_index.production_release_check_error =
        Some("registry index state is 'stale' (expected 'fresh')");
    let err = prepare_error(&no_clone, &fixture, &stale_prod_index).await;
    assert!(err.contains("stale"), "{err}");

    // Both staging and production bootstrapped at the same commit with zero releases succeeds.
    let fixture = config_fixture()?;
    let mut no_clone = args(&fixture, "andyl/experimental")?;
    no_clone.first_release = true;
    let prepared = prepare(
        &no_clone,
        &fixture.path,
        &fixture.config,
        &StubLive::bootstrapped_zero_releases(2, BASE_COMMIT),
    )
    .await?;
    assert!(prepared.request.first_release);
    assert_eq!(prepared.request.registry_base_commit, BASE_COMMIT);
    assert_eq!(prepared.request.registry_base_generation, 2);
    Ok(())
}

#[tokio::test]
async fn first_release_on_unbootstrapped_surface_still_requires_source_registry() -> Result<()> {
    let fixture = config_fixture()?;
    let mut no_clone = args(&fixture, "andyl/experimental")?;
    no_clone.first_release = true;

    let err = prepare_error(&no_clone, &fixture, &StubLive::empty("andyl-experimental")).await;
    assert!(err.contains("--source-registry"), "{err}");
    Ok(())
}

#[tokio::test]
async fn ordinary_release_refuses_an_unbootstrapped_staging_surface() -> Result<()> {
    let fixture = config_fixture()?;
    let error = prepare_error(
        &args(&fixture, "andyl/experimental")?,
        &fixture,
        &StubLive::empty("andyl-experimental"),
    )
    .await;

    assert!(
        error.contains("--first-release --source-registry"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn first_release_refuses_a_clone_of_another_registry() -> Result<()> {
    let fixture = config_fixture()?;
    let error = prepare_error(
        &first_release_args(&fixture)?,
        &fixture,
        &StubLive::empty("andyl-main"),
    )
    .await;

    assert!(
        error.contains("does not author andyl/experimental"),
        "{error}"
    );
    Ok(())
}

#[test]
fn first_release_base_accepts_the_alias_and_the_bare_name() -> Result<()> {
    let root = |name: &str| RootRegistryBase {
        commit: ROOT_COMMIT.to_owned(),
        name: name.to_owned(),
    };

    for name in ["andyl-experimental", "experimental"] {
        let base = first_release_base("andyl/experimental", &root(name))?;
        assert_eq!(base.commit, ROOT_COMMIT);
        assert_eq!(base.generation, 0);
    }
    for name in ["main", "andyl-main", "andyl", "andyl-experimental-v2"] {
        assert!(first_release_base("andyl/experimental", &root(name)).is_err());
    }
    assert!(first_release_base("andyl/main", &root("main")).is_ok());
    Ok(())
}

#[tokio::test]
async fn new_rejects_non_canonical_release_id_and_derives_canonical_default() -> Result<()> {
    let fixture = config_fixture()?;
    let mut bad = args(&fixture, "andyl/experimental")?;
    bad.release_id = Some("aos-2026.9.0-dev.20260929.1".to_owned());
    let err = prepare_error(&bad, &fixture, &StubLive::serving()).await;
    assert!(err.contains("canonical"), "{err}");

    let mut mismatched = args(&fixture, "andyl/experimental")?;
    mismatched.release_id = Some("release-2026.10.0".to_owned());
    let err = prepare_error(&mismatched, &fixture, &StubLive::serving()).await;
    assert!(err.contains("does not match canonical release id"), "{err}");

    let mut canonical = args(&fixture, "andyl/experimental")?;
    canonical.release_id = None;
    let prepared = prepare(
        &canonical,
        &fixture.path,
        &fixture.config,
        &StubLive::serving(),
    )
    .await?;
    assert_eq!(
        prepared.request.release_id,
        "release-2026.9.0-dev.20260929.1"
    );
    assert_eq!(
        prepared.request.source.source_tag,
        "release/2026.9.0-dev.20260929.1"
    );
    Ok(())
}

#[tokio::test]
async fn omitting_images_auto_derives_canonical_linux_image_matrix() -> Result<()> {
    let fixture = config_fixture()?;
    let live = StubLive::serving();
    let mut no_images = args(&fixture, "andyl/experimental")?;
    no_images.images = None;

    let prepared = prepare(&no_images, &fixture.path, &fixture.config, &live).await?;
    assert_eq!(prepared.request.images.len(), 1);
    let image = &prepared.request.images[0];
    assert_eq!(image.system_variant, "server");
    assert_eq!(image.platforms.len(), 2);

    for cell in &image.platforms {
        let MatrixCell::Artifact { artifact } = &cell.decision else {
            bail!("expected non-deferred Linux cell to be an Artifact");
        };
        assert_eq!(artifact.artifacts.len(), FinalizedImageKind::ALL.len());
        let logical = artifact
            .artifacts
            .iter()
            .find(|entry| entry.id.ends_with("/logical-disk"))
            .context("auto-derived cell lacks logical-disk")?;
        assert!(
            logical
                .derivation
                .as_deref()
                .is_some_and(|p| p.ends_with(".drv"))
        );
        assert_eq!(logical.output.as_deref(), Some("out"));
        assert!(logical.store_path.is_some());
        for other in artifact
            .artifacts
            .iter()
            .filter(|entry| !entry.id.ends_with("/logical-disk"))
        {
            assert!(other.derivation.is_none());
            assert!(other.output.is_none());
            assert!(other.store_path.is_none());
        }
    }

    let calls = live
        .evaluated_images
        .lock()
        .map_err(|_| anyhow::anyhow!("mutex poisoned"))?
        .clone();
    assert_eq!(
        calls,
        vec![
            (
                "server".to_owned(),
                Platform::X86_64Linux,
                "2026.9.0-dev.20260929.1".to_owned(),
            ),
            (
                "server".to_owned(),
                Platform::Aarch64Linux,
                "2026.9.0-dev.20260929.1".to_owned(),
            ),
        ]
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn live_unsigned_image_assembly_passes_release_version_argstr_to_nix() -> Result<()> {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    let bin_dir = dir.path().join("bin");
    let log_file = dir.path().join("nix-instantiate.log");
    std::fs::create_dir_all(&repo_root)?;
    std::fs::create_dir_all(&bin_dir)?;
    std::fs::write(repo_root.join("default.nix"), "{}\n")?;

    let x86_drv = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-image-x86.drv";
    let x86_out = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-image-x86";
    let arm_drv = "/nix/store/cccccccccccccccccccccccccccccccc-aos-image-arm.drv";
    let arm_out = "/nix/store/dddddddddddddddddddddddddddddddd-aos-image-arm";

    let instantiate_script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$*\" >> \"{}\"\n\
         case \"$*\" in\n\
           *stdenv.buildPlatform.system*) printf '\"x86_64-linux\"\\n' ;;\n\
           *crossSystem\\ aarch64-linux*) printf '%s\\n' \"{arm_drv}\" ;;\n\
           *unsignedImageAssembly*) printf '%s\\n' \"{x86_drv}\" ;;\n\
           *) exit 1 ;;\n\
         esac\n",
        log_file.display(),
    );
    let nix_script = format!(
        "#!/bin/sh\n\
         case \"$3\" in\n\
           \"{x86_drv}\") printf '{{\"{x86_drv}\":{{\"outputs\":{{\"out\":{{\"path\":\"{x86_out}\"}}}}}}}}\\n' ;;\n\
           \"{arm_drv}\") printf '{{\"{arm_drv}\":{{\"outputs\":{{\"out\":{{\"path\":\"{arm_out}\"}}}}}}}}\\n' ;;\n\
           *) exit 1 ;;\n\
         esac\n"
    );

    let fake_instantiate = bin_dir.join("nix-instantiate");
    let fake_nix = bin_dir.join("nix");
    std::fs::write(&fake_instantiate, instantiate_script)?;
    std::fs::write(&fake_nix, nix_script)?;
    std::fs::set_permissions(&fake_instantiate, std::fs::Permissions::from_mode(0o755))?;
    std::fs::set_permissions(&fake_nix, std::fs::Permissions::from_mode(0o755))?;

    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut combined_path = OsString::from(bin_dir.as_os_str());
    if !existing_path.is_empty() {
        combined_path.push(":");
        combined_path.push(existing_path);
    }
    let nix = NixRunner::for_root(&repo_root, 0, true)?
        .with_command_environment([(OsString::from("PATH"), combined_path)]);
    let printer = Printer::new(0, true, false);
    let live = Live {
        nix: &nix,
        printer: &printer,
    };

    let version = "2026.12.0-dev.20261231.1";
    let native =
        live.unsigned_image_assembly("aos-experimental", Platform::X86_64Linux, version)?;
    assert_eq!(native.derivation, x86_drv);
    assert_eq!(native.store_path, x86_out);

    let cross =
        live.unsigned_image_assembly("aos-experimental", Platform::Aarch64Linux, version)?;
    assert_eq!(cross.derivation, arm_drv);
    assert_eq!(cross.store_path, arm_out);

    let recorded = std::fs::read_to_string(&log_file)?;
    assert!(
        recorded.contains(
            "-A systems.aos-experimental.config.system.build.unsignedImageAssembly \
             --argstr releaseVersion 2026.12.0-dev.20261231.1"
        ),
        "native image evaluation must pass --argstr releaseVersion without crossSystem:\n{recorded}"
    );
    assert!(
        recorded.contains(
            "-A systems.aos-experimental.config.system.build.unsignedImageAssembly \
             --argstr crossSystem aarch64-linux \
             --argstr releaseVersion 2026.12.0-dev.20261231.1"
        ),
        "cross image evaluation must pass both --argstr crossSystem and --argstr releaseVersion:\n{recorded}"
    );
    Ok(())
}

#[tokio::test]
async fn omitting_images_respects_deferred_platforms_and_explicit_images_overrides() -> Result<()> {
    let fixture = config_fixture()?;
    let live = StubLive::serving_with_deferred(vec![Platform::Aarch64Linux]);
    let mut no_images = args(&fixture, "andyl/experimental")?;
    no_images.images = None;

    let prepared = prepare(&no_images, &fixture.path, &fixture.config, &live).await?;
    let image = &prepared.request.images[0];
    assert!(matches!(
        image.platforms[0].decision,
        MatrixCell::Artifact { .. }
    ));
    assert!(matches!(
        &image.platforms[1].decision,
        MatrixCell::NotApplicable { rule, .. } if rule == "platform-release-deferred/v1"
    ));

    // Explicit `--images` overrides auto-derivation without querying Nix.
    let explicit_fixture = config_fixture()?;
    let explicit_live = StubLive::serving();
    let explicit = prepare(
        &args(&explicit_fixture, "andyl/experimental")?,
        &explicit_fixture.path,
        &explicit_fixture.config,
        &explicit_live,
    )
    .await?;
    assert!(explicit.request.images.is_empty());
    assert!(
        explicit_live
            .evaluated_images
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn single_surface_testing_tier_plans_only_production_edge_and_supports_arbitrary_hub()
-> Result<()> {
    let mut fixture = config_fixture()?;
    fixture.config.surfaces.staging = None;
    fixture.config.surfaces.production.kind = aos_release_format::plan::SurfaceKind::Hub;
    fixture.config.surfaces.production.origin = "https://hub.example.org".to_owned();
    fixture.config.surfaces.production.readback_origin = None;
    fixture.config.surfaces.production.identity = "single-hub-v1".to_owned();
    fixture.config.validate()?;

    let prepared = prepare(
        &args(&fixture, "andyl/experimental")?,
        &fixture.path,
        &fixture.config,
        &StubLive::serving(),
    )
    .await?;
    let request = &prepared.request;
    assert_eq!(request.surfaces.len(), 1);
    assert_eq!(request.surfaces[0].role, SurfaceRole::Production);
    assert_eq!(request.surfaces[0].origin, "https://hub.example.org");
    assert_eq!(request.destinations.len(), 1);
    assert_eq!(request.destinations[0].surface, SurfaceRole::Production);
    assert_eq!(request.destinations[0].channel, "edge");
    assert_eq!(request.registry_tier, None);
    assert!(prepared.summary.contains(&(
        "Destination production/edge".to_owned(),
        "profile build".to_owned()
    )));

    // Self-hosted single-Hub config with explicit `--hub` and `--tier testing`
    // freezes the overridden Hub origin and `registry_tier = Some(Testing)`.
    let mut self_hosted = config_fixture()?;
    self_hosted.config.registry = "acme/experimental".to_owned();
    self_hosted.config.registry_tier = Some(aos_release_format::registry::RegistryTier::Testing);
    self_hosted.config.surfaces.staging = None;
    self_hosted.config.surfaces.production.kind = aos_release_format::plan::SurfaceKind::Hub;
    self_hosted.config.surfaces.production.origin = "https://hub.acme.internal".to_owned();
    self_hosted.config.surfaces.production.readback_origin = None;
    self_hosted.config.surfaces.production.identity = "acme-hub-v1".to_owned();
    self_hosted.config.validate()?;

    let mut hub_args = args(&self_hosted, "acme/experimental")?;
    hub_args.tier = Some("testing".to_owned());
    hub_args.hub = Some("https://hub-alt.acme.internal/".to_owned());
    let prepared = prepare(
        &hub_args,
        &self_hosted.path,
        &self_hosted.config,
        &StubLive::serving(),
    )
    .await?;
    assert_eq!(
        prepared.request.registry_tier,
        Some(aos_release_format::registry::RegistryTier::Testing)
    );
    assert_eq!(prepared.request.surfaces.len(), 1);
    assert_eq!(
        prepared.request.surfaces[0].origin,
        "https://hub-alt.acme.internal"
    );

    // Conflicting --tier fails closed.
    let mut bad_tier = args(&self_hosted, "acme/experimental")?;
    bad_tier.tier = Some("production".to_owned());
    let err = prepare_error(&bad_tier, &self_hosted, &StubLive::serving()).await;
    assert!(err.contains("conflicts with registry_tier"), "{err}");

    // --hub on a static production surface fails closed.
    let static_fixture = config_fixture()?;
    let mut static_hub_args = args(&static_fixture, "andyl/experimental")?;
    static_hub_args.hub = Some("https://hub.acme.internal".to_owned());
    let err = prepare_error(&static_hub_args, &static_fixture, &StubLive::serving()).await;
    assert!(err.contains("Hub production surface"), "{err}");
    Ok(())
}

#[tokio::test]
async fn hub_served_base_treats_failed_only_as_unbootstrapped_and_blocks_any_non_failed()
-> Result<()> {
    use aos_http::test_server::{TestHttpServer, TestResponse};
    use aos_hub_api::{ListRegistryPublicationsResponse, RegistryPublication};

    let empty = || TestResponse::json(200, &ListRegistryPublicationsResponse::default());
    let page = |items: &[(&str, i64, &str)], next_page_token: &str| {
        TestResponse::json(
            200,
            &ListRegistryPublicationsResponse {
                publications: items
                    .iter()
                    .map(|(state, ordinal, commit)| RegistryPublication {
                        publication_id: format!("pub-{state}-{ordinal}"),
                        ordinal: *ordinal,
                        default_commit: (*commit).to_owned(),
                        state: (*state).to_owned(),
                        ..Default::default()
                    })
                    .collect(),
                next_page_token: next_page_token.to_owned(),
            },
        )
    };

    // Multi-page failed-only inventory -> unbootstrapped (`Ok(None)`).
    let (server, captured) = TestHttpServer::serve_sequence(vec![
        empty()?,
        page(
            &[("failed", 3, BASE_COMMIT), ("failed", 2, BASE_COMMIT)],
            "tok-2",
        )?,
        page(&[("failed", 1, BASE_COMMIT)], "")?,
    ])
    .await?;
    let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;
    let base = hub_served_base(&hub, "andyl/experimental", SurfaceRole::Staging).await?;
    assert_eq!(base, None);
    let requests = captured.await?;
    assert_eq!(requests.len(), 3);
    let body0: serde_json::Value = serde_json::from_slice(&requests[0].body)?;
    let body1: serde_json::Value = serde_json::from_slice(&requests[1].body)?;
    let body2: serde_json::Value = serde_json::from_slice(&requests[2].body)?;
    assert_eq!(body0["state"], "ready");
    assert_eq!(body0["pageSize"], 1);
    assert_eq!(body1["pageSize"], 200);
    assert_eq!(body2["pageToken"], "tok-2");

    // Ready publication returns commit and ordinal immediately on the 1-RPC fast path.
    let (server, captured) =
        TestHttpServer::serve_sequence(vec![page(&[("ready", 2, BASE_COMMIT)], "")?]).await?;
    let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;
    let base = hub_served_base(&hub, "andyl/experimental", SurfaceRole::Staging).await?;
    assert_eq!(
        base,
        Some(RegistryBase {
            commit: BASE_COMMIT.to_owned(),
            generation: 2,
        })
    );
    let requests = captured.await?;
    assert_eq!(requests.len(), 1);
    let ready_body: serde_json::Value = serde_json::from_slice(&requests[0].body)?;
    assert_eq!(ready_body["registry"], "andyl/experimental");
    assert_eq!(ready_body["state"], "ready");
    assert_eq!(ready_body["pageSize"], 1);

    // Preparing, writing_pointers, retired, and unknown future states all fail closed.
    for (state, expected_fragment) in [
        ("preparing", "in-progress (preparing)"),
        ("writing_pointers", "in-progress (writing_pointers)"),
        ("retired", "retired"),
        ("verifying", "non-failed (verifying)"),
    ] {
        let (server, _captured) = TestHttpServer::serve_sequence(vec![
            empty()?,
            page(&[("failed", 2, BASE_COMMIT), (state, 1, BASE_COMMIT)], "")?,
        ])
        .await?;
        let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;
        let err = format!(
            "{:#}",
            hub_served_base(&hub, "andyl/experimental", SurfaceRole::Staging)
                .await
                .expect_err("non-failed publication must fail closed")
        );
        assert!(err.contains(expected_fragment), "{state}: {err}");
    }

    // Empty page with a continuation token fails closed.
    let (server, _captured) =
        TestHttpServer::serve_sequence(vec![empty()?, page(&[], "tok-stuck")?]).await?;
    let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;
    let err = format!(
        "{:#}",
        hub_served_base(&hub, "andyl/experimental", SurfaceRole::Staging)
            .await
            .expect_err("empty page with continuation token must fail closed")
    );
    assert!(err.contains("empty registry-publication page"), "{err}");

    // Repeating pagination token fails closed.
    let (server, _captured) = TestHttpServer::serve_sequence(vec![
        empty()?,
        page(&[("failed", 2, BASE_COMMIT)], "tok-loop")?,
        page(&[("failed", 1, BASE_COMMIT)], "tok-loop")?,
    ])
    .await?;
    let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;
    let err = format!(
        "{:#}",
        hub_served_base(&hub, "andyl/experimental", SurfaceRole::Staging)
            .await
            .expect_err("repeating page token must fail closed")
    );
    assert!(
        err.contains("repeated registry-publication pagination token"),
        "{err}"
    );
    Ok(())
}

#[tokio::test]
async fn hub_has_published_releases_requires_fresh_matching_index_and_checks_releases() -> Result<()>
{
    use aos_http::test_server::{TestHttpServer, TestResponse};
    use aos_hub_api::{GetRegistryResponse, ListReleasesResponse, Registry, Release};

    let registry_response = |index_state: &str, last_indexed_commit: &str| {
        TestResponse::json(
            200,
            &GetRegistryResponse {
                registry: Some(Registry {
                    slug: "andyl/experimental".to_owned(),
                    index_state: index_state.to_owned(),
                    last_indexed_commit: last_indexed_commit.to_owned(),
                    ..Default::default()
                }),
            },
        )
    };

    // Fresh index matching base_commit: empty ListReleases -> false, non-empty -> true.
    let (server, captured) = TestHttpServer::serve_sequence(vec![
        registry_response("fresh", BASE_COMMIT)?,
        TestResponse::json(200, &ListReleasesResponse::default())?,
        registry_response("fresh", BASE_COMMIT)?,
        TestResponse::json(
            200,
            &ListReleasesResponse {
                releases: vec![Release {
                    semver: "2026.9.0-dev.20260928.1".to_owned(),
                    tag_oid: "a".repeat(64),
                    commit_oid: "b".repeat(64),
                    signer: "signer-1".to_owned(),
                    tagged_at: 1_790_000_000,
                }],
                next_page_token: String::new(),
            },
        )?,
    ])
    .await?;
    let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;

    assert!(
        !hub_has_published_releases(
            &hub,
            "andyl/experimental",
            BASE_COMMIT,
            SurfaceRole::Staging
        )
        .await?
    );
    assert!(
        hub_has_published_releases(
            &hub,
            "andyl/experimental",
            BASE_COMMIT,
            SurfaceRole::Staging
        )
        .await?
    );

    let requests = captured.await?;
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests[0].target,
        "/aos.hub.v1.RegistryService/GetRegistry"
    );
    assert_eq!(
        requests[1].target,
        "/aos.hub.v1.RegistryService/ListReleases"
    );
    let get_body: serde_json::Value = serde_json::from_slice(&requests[0].body)?;
    let list_body: serde_json::Value = serde_json::from_slice(&requests[1].body)?;
    assert_eq!(get_body["slug"], "andyl/experimental");
    assert_eq!(list_body["slug"], "andyl/experimental");
    assert_eq!(list_body["pageSize"], 1);

    // Non-fresh index states fail closed before querying ListReleases.
    for state in ["empty", "pending", "indexing", "stale", "failed"] {
        let (server, captured) =
            TestHttpServer::serve_sequence(vec![registry_response(state, BASE_COMMIT)?]).await?;
        let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;
        let err = format!(
            "{:#}",
            hub_has_published_releases(
                &hub,
                "andyl/experimental",
                BASE_COMMIT,
                SurfaceRole::Staging
            )
            .await
            .expect_err("non-fresh index state must fail closed")
        );
        assert!(err.contains(state), "{err}");
        assert!(err.contains("expected 'fresh'"), "{err}");
        assert_eq!(captured.await?.len(), 1);
    }

    // Fresh index at a different commit fails closed before querying ListReleases.
    let (server, captured) =
        TestHttpServer::serve_sequence(vec![registry_response("fresh", ROOT_COMMIT)?]).await?;
    let hub = aos_hub_client::hub::HubClient::connect_anonymous(&server.base_url())?;
    let err = format!(
        "{:#}",
        hub_has_published_releases(
            &hub,
            "andyl/experimental",
            BASE_COMMIT,
            SurfaceRole::Staging
        )
        .await
        .expect_err("mismatched last_indexed_commit must fail closed")
    );
    assert!(err.contains("last_indexed_commit"), "{err}");
    assert!(err.contains(ROOT_COMMIT), "{err}");
    assert_eq!(captured.await?.len(), 1);
    Ok(())
}
