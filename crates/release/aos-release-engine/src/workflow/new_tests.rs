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
    /// Authoring name committed in the first release's clone.
    clone_name: &'static str,
    /// Optional deferred platforms override injected into the contract fixture.
    deferred_platforms: Vec<Platform>,
    /// Recorded `(variant, platform)` pairs queried through `unsigned_image_assembly`.
    evaluated_images: Mutex<Vec<(String, Platform)>>,
}

impl StubLive {
    /// A staging surface serving [`BASE_COMMIT`].
    fn serving() -> Self {
        Self {
            served: Some(RegistryBase {
                commit: BASE_COMMIT.to_owned(),
                generation: 0,
            }),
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

    async fn served_base(&self, _config: &MaintainerConfig) -> Result<Option<RegistryBase>> {
        Ok(self.served.clone())
    }

    fn source_registry(&self, path: &Path) -> Result<RootRegistryBase> {
        if !path.ends_with("source-registry") {
            bail!("unexpected source registry {}", path.display());
        }
        Ok(RootRegistryBase {
            commit: ROOT_COMMIT.to_owned(),
            name: self.clone_name.to_owned(),
        })
    }

    fn unsigned_image_assembly(
        &self,
        variant: &str,
        platform: Platform,
    ) -> Result<UnsignedImageAssembly> {
        if self.deferred_platforms.contains(&platform) {
            bail!("must not evaluate unsigned image assembly for deferred platform {platform}");
        }
        if let Ok(mut calls) = self.evaluated_images.lock() {
            calls.push((variant.to_owned(), platform));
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
async fn first_release_refuses_a_staging_surface_with_a_publication() -> Result<()> {
    let fixture = config_fixture()?;
    let error = prepare_error(
        &first_release_args(&fixture)?,
        &fixture,
        &StubLive::serving(),
    )
    .await;

    assert!(error.contains("without any publication"), "{error}");
    assert!(error.contains(BASE_COMMIT), "{error}");
    let request = fixture
        .directory
        .path()
        .join("releases/release-2026.9.0-dev.20260929.1/request.json");
    assert!(!request.exists());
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
            ("server".to_owned(), Platform::X86_64Linux),
            ("server".to_owned(), Platform::Aarch64Linux),
        ]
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
