//! Native end-to-end coverage for signed AOS container publication.
//!
//! This test crosses the real process, Connect, Distribution, filesystem
//! placement, signed APR release, Hub indexer, and production pull boundaries.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "support/cli_harness.rs"]
mod cli_harness;
#[path = "support/oci_hub_fixture.rs"]
mod oci_hub_fixture;
#[path = "../../../artifacts/aos-oci/tests/support/mod.rs"]
mod oci_support;
#[path = "support/registry_fixture.rs"]
mod registry_fixture;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use aos_hub_db::db::oci_blob_object_key;
use aos_hub_native::fetch::LocalFsFetch;
use aos_oci::{PullOptions, RegistryClient, RegistryReference};
use aos_oci_types::{
    CONTAINER_DSSE_SIGNATURE_NAMESPACE, CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
    CONTAINER_SIGNATURE_INPUT_SCHEMA, ContainerDsseEnvelope, ContainerDsseSignature,
    ContainerRelease, ContainerSignatureInput, ContainerSignatureInputEvidence, MediaType,
    RepositoryName, Sha256Digest, Tag, to_canonical_json,
};
use aos_registry_client::security::parse_signing_key;
use base64::Engine as _;
use cli_harness::{
    assert_failure_contains, git_output_bytes as git_output, path_str, run_apr, run_apr_output,
};
use oci_hub_fixture::{
    PublishRunSpec, RunningHub, assert_control_sequence, assert_hub_stage_target, assert_tag,
    publish_output, publish_signed_registry_surface, run_publish, spawn_hub,
};
use registry_fixture::extract_public_key;

const APR_REGISTRY: &str = "native-container-publication";
const RELEASE: &str = "1.0.0";
const TARGET_TAG: &str = "stable";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_apr_release_admits_and_publishes_the_staged_graph() -> Result<()> {
    let workspace = tempfile::tempdir()?;
    let home = workspace.path().join("home");
    fs::create_dir_all(&home)?;
    let (trust_key, key_path, authoring_registry) = create_authoring_registry(&home)?;
    let hub = spawn_hub(workspace.path(), &trust_key, TARGET_TAG).await?;

    let fixture = oci_support::fixture();
    let mut release = oci_support::add_signed_release_graph(&fixture);
    let signature_input = signature_input(&release);
    let envelope = signed_container_envelope(&signature_input, &key_path, &trust_key)?;
    oci_support::replace_signature_artifact(&fixture, &mut release, &envelope);
    let release_bytes = to_canonical_json(&release)?;
    let release_path = workspace.path().join("container-release.json");
    fs::write(&release_path, &release_bytes)?;
    let signature_input_path = workspace.path().join("signature-input.json");
    fs::write(&signature_input_path, to_canonical_json(&signature_input)?)?;

    assert_local_publication_rejections(
        &hub,
        workspace.path(),
        fixture.root(),
        &release,
        &signature_input,
    )
    .await?;

    // Bootstrap a real signed predecessor, then author an unpublished revision
    // on an ordinary branch. The local alias differs from the Hub namespace.
    run_apr(
        &home,
        &[
            "release",
            "0.9.0",
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(&key_path)?,
        ],
    )?;
    run_apr(
        &home,
        &[
            "channel",
            "init",
            TARGET_TAG,
            "0.9.0",
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(&key_path)?,
        ],
    )?;
    let upload_url = format!("{}{}", hub.origin, hub.registry.slug);
    assert_hub_stage_target(&hub, &upload_url, APR_REGISTRY).await?;
    publish_signed_registry_surface(
        &home,
        &authoring_registry,
        &hub,
        &workspace.path().join("bootstrap-surface"),
    )?;
    git_output(
        &authoring_registry,
        &["checkout", "-b", "dplecki/container-candidate"],
    )?;
    assert_apr_attachment_rejections(
        &home,
        &key_path,
        &release_path,
        &signature_input_path,
        &authoring_registry,
    )?;
    let preparation = run_apr_output(
        &home,
        &[
            "release",
            RELEASE,
            "--stage",
            "native-container",
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(&key_path)?,
            "--container-release",
            path_str(&release_path)?,
            "--container-signature-input",
            path_str(&signature_input_path)?,
            "--container-layout",
            path_str(fixture.root())?,
            "--upload-url",
            &upload_url,
            "--token",
            &hub.bearer,
        ],
    )?;
    assert!(
        !preparation.status.success(),
        "the second required OCI placement is still absent"
    );
    let store = aos_registry_authoring::registry::staging::LocalStageStore::open_read_only(
        &authoring_registry,
    )?;
    let prepared = store.show("native-container").with_context(|| {
        format!(
            "APR did not retain the prepared candidate:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&preparation.stdout),
            String::from_utf8_lossy(&preparation.stderr),
        )
    })?;
    assert_eq!(prepared.revision.registry, hub.registry.slug);
    assert_eq!(prepared.revision.release_id, RELEASE);
    assert_eq!(
        prepared.revision.source_branch,
        "dplecki/container-candidate"
    );
    let container = prepared
        .revision
        .container
        .as_ref()
        .context("prepared candidate lacks its complete OCI graph")?;
    let remote = aos_registry_authoring::registry::hub_stage::HubStageClient::connect(
        &hub.origin,
        &hub.registry.slug,
        Some(&hub.bearer),
    )
    .await?
    .show(&prepared.revision.id)
    .await
    .with_context(|| {
        format!(
            "Hub did not retain the admitted candidate after APR transfer:\n{}",
            String::from_utf8_lossy(&preparation.stderr)
        )
    })?;
    assert_eq!(remote.record.revision, prepared.revision);
    assert_eq!(
        remote.record.state,
        aos_registry_format::staging::StageState::Draft
    );
    assert!(!remote.publication_id.is_empty());
    assert_eq!(
        remote
            .missing_paths
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        container
            .descriptors
            .iter()
            .map(|descriptor| format!("oci/blobs/sha256/{}", descriptor.digest.encoded()))
            .collect::<std::collections::BTreeSet<_>>(),
        "only the required replica's OCI placements remain unverified"
    );
    for descriptor in &container.descriptors {
        let key = oci_blob_object_key(descriptor.digest);
        let bytes = fs::read(hub.surface.join(&key))?;
        assert_eq!(Sha256Digest::digest(&bytes), descriptor.digest);
        assert_eq!(bytes.len() as u64, descriptor.size);
        assert!(!hub.replica_surface.join(key).exists());
    }
    let stage_path = workspace.path().join("registry-stage.json");
    fs::write(&stage_path, serde_json::to_vec(&prepared)?)?;
    assert!(
        hub.db
            .list_releases(hub.registry.id)
            .await?
            .iter()
            .all(|release| release.semver != RELEASE)
    );

    let reference = format!("{}/aos:{TARGET_TAG}", hub.authority);
    let staged = run_publish(
        &hub,
        &PublishRunSpec {
            workspace: workspace.path(),
            layout: fixture.root(),
            release: &release_path,
            signature_input: &signature_input_path,
            reference: &reference,
            idempotency_key: "native-release-1",
            stage_only: true,
        },
    )?;
    assert_eq!(staged["schema"], "aos.container.cli/v1");
    assert_eq!(staged["operation"], "publish");
    assert_eq!(staged["state"], "staged");
    assert_eq!(staged["object_count"], 20);
    assert_eq!(staged["index_digest"], release.oci.index.digest.to_string());
    assert_eq!(staged["tag_updated"], false);
    assert_eq!(staged["verification"], "pending-control-plane-commit");
    assert!(hub.observations.lock().unwrap().is_empty());

    let repository_name = RepositoryName::parse("aos")?;
    let repository = hub
        .db
        .oci_repository(hub.registry.id, &repository_name)
        .await?
        .context("stage-only upload did not create the OCI repository")?;
    let roots = release_roots(&release);
    let graph = hub
        .db
        .oci_repository_closed_graph(repository.id, &roots)
        .await?;
    assert_eq!(graph.len(), 20, "complete staged release graph");
    for object in &graph {
        let path = hub
            .surface
            .join(oci_blob_object_key(object.descriptor.digest));
        let bytes =
            fs::read(&path).with_context(|| format!("reading staged object {}", path.display()))?;
        assert_eq!(Sha256Digest::digest(&bytes), object.descriptor.digest);
        assert_eq!(bytes.len() as u64, object.descriptor.size);

        let replica_path = hub
            .replica_surface
            .join(oci_blob_object_key(object.descriptor.digest));
        fs::create_dir_all(replica_path.parent().context("replica object parent")?)?;
        fs::write(&replica_path, &bytes)?;
        let evidence = hub
            .db
            .record_oci_uploaded_object(
                hub.registry.id,
                hub.replica_placement_id,
                object.descriptor.digest,
                object.descriptor.size,
                &format!("native-replica-{}", object.descriptor.digest.encoded()),
                aos_hub_model::clock::now_unix_secs(),
            )
            .await?;
        assert_eq!(evidence.placement_id, hub.replica_placement_id);
    }
    assert_tag(&hub.db, repository.id, TARGET_TAG, None).await?;

    run_apr(
        &home,
        &[
            "release",
            RELEASE,
            "--stage",
            "native-container",
            "--stage-revision",
            "1",
            "--resume",
            "--registry",
            APR_REGISTRY,
            "--upload-url",
            &upload_url,
            "--token",
            &hub.bearer,
        ],
    )?;
    let ready = store.show("native-container")?;
    assert_eq!(ready.state, aos_registry_format::staging::StageState::Ready);
    assert!(hub.db.oci_tags(repository.id, 10, None).await?.is_empty());
    run_apr(
        &home,
        &[
            "release",
            RELEASE,
            "--from-stage",
            "native-container",
            "--stage-revision",
            "1",
            "--registry",
            APR_REGISTRY,
            "--upload-url",
            &upload_url,
            "--token",
            &hub.bearer,
        ],
    )?;
    let finalized = store.show("native-container")?;
    assert_eq!(
        finalized.state,
        aos_registry_format::staging::StageState::Released
    );
    let version = hub
        .db
        .oci_manifest_for_repository(
            repository.id,
            &aos_oci_types::ManifestReference::Tag(Tag::parse(RELEASE)?),
        )
        .await?
        .context("staged release version tag is absent")?;
    assert_eq!(version.digest, release.oci.index.digest);
    run_apr(
        &home,
        &[
            "channel",
            "init",
            TARGET_TAG,
            RELEASE,
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(&key_path)?,
        ],
    )?;
    let committed_sidecar = git_output(
        &authoring_registry,
        &["show", "1.0.0:containers/v1/index.json"],
    )?;
    assert_eq!(committed_sidecar, release_bytes);

    publish_signed_registry_surface(
        &home,
        &authoring_registry,
        &hub,
        &workspace.path().join("channel-surface"),
    )?;
    let fetch = LocalFsFetch::new(&hub.surface)
        .with_image_snapshots(Arc::clone(&hub.image_snapshots))
        .with_image_snapshot_db(Arc::clone(&hub.db))
        .with_image_snapshot_indexing();
    aos_hub_native::indexer::index_and_record_from_placement(
        &hub.db,
        &fetch,
        &hub.registry,
        Some(hub.placement_id),
    )
    .await?;
    let sidecar_sha256 = Sha256Digest::digest(&committed_sidecar).encoded();
    assert!(
        hub.db
            .oci_signed_release_root_exists(
                hub.registry.id,
                repository.id,
                RELEASE,
                release.oci.index.digest,
                &sidecar_sha256,
            )
            .await?,
        "signed APR release did not admit the exact container root"
    );
    let channels = hub.db.list_channels(hub.registry.id).await?;
    let stable = channels
        .iter()
        .find(|channel| channel.name == TARGET_TAG)
        .context("indexed APR channel disappeared")?;
    assert_eq!(stable.frontier.as_deref(), Some(RELEASE));
    assert_eq!(stable.partitions.len(), 256);
    assert!(
        stable
            .partitions
            .iter()
            .all(|partition| partition.as_deref() == Some(RELEASE)),
        "signed APR channel did not converge all 256 partitions"
    );

    let published = run_publish(
        &hub,
        &PublishRunSpec {
            workspace: workspace.path(),
            layout: fixture.root(),
            release: &release_path,
            signature_input: &signature_input_path,
            reference: &reference,
            idempotency_key: "native-release-1",
            stage_only: false,
        },
    )?;
    assert_eq!(published["verification"], "verified");
    assert_eq!(
        published["verified_release_root"],
        release.oci.index.digest.to_string()
    );
    assert_eq!(published["target_tag"], TARGET_TAG);
    assert_eq!(published["source_kind"], "channel");
    assert_eq!(published["required_placement_count"], 2);
    assert!(
        published["topology_digest"]
            .as_str()
            .is_some_and(|value| { Sha256Digest::parse(value).is_ok() })
    );
    assert_control_sequence(&hub, None, release.oci.index.digest);
    assert_tag(
        &hub.db,
        repository.id,
        TARGET_TAG,
        Some(release.oci.index.digest),
    )
    .await?;

    let referrers = hub
        .db
        .oci_referrers(repository.id, release.oci.index.digest, None)
        .await?;
    assert_eq!(referrers.len(), 7);
    let mut artifact_types = referrers
        .iter()
        .filter_map(|descriptor| descriptor.artifact_type.as_ref())
        .map(|media_type| media_type.as_str())
        .collect::<Vec<_>>();
    artifact_types.sort();
    let mut expected_types = vec![
        MediaType::AosNixClosure.as_str(),
        MediaType::AosContainerStaticAbilities.as_str(),
        MediaType::SpdxJson.as_str(),
        MediaType::AosSourceClosure.as_str(),
        MediaType::AosLicenseReport.as_str(),
        MediaType::InTotoJson.as_str(),
        MediaType::DsseEnvelope.as_str(),
    ];
    expected_types.sort();
    assert_eq!(artifact_types, expected_types);

    hub.observations.lock().unwrap().clear();
    let retried = run_publish(
        &hub,
        &PublishRunSpec {
            workspace: workspace.path(),
            layout: fixture.root(),
            release: &release_path,
            signature_input: &signature_input_path,
            reference: &reference,
            idempotency_key: "native-release-1",
            stage_only: false,
        },
    )?;
    assert_eq!(retried["publication_id"], published["publication_id"]);
    assert_eq!(retried["resource_version"], published["resource_version"]);
    assert_eq!(
        retried["verified_release_root"],
        published["verified_release_root"]
    );
    assert_control_sequence(
        &hub,
        Some(release.oci.index.digest),
        release.oci.index.digest,
    );
    let tags = hub.db.oci_tags(repository.id, 10, None).await?;
    assert_eq!(tags.len(), 2);
    let stable_tag = tags
        .iter()
        .find(|tag| tag.name.as_str() == TARGET_TAG)
        .context("channel tag is absent")?;
    assert_eq!(stable_tag.digest, release.oci.index.digest);
    assert_eq!(stable_tag.source_kind, "channel");
    assert_eq!(
        stable_tag.resource_version, 1,
        "retry must not move the tag"
    );
    let version_tag = tags
        .iter()
        .find(|tag| tag.name.as_str() == RELEASE)
        .context("version tag is absent")?;
    assert_eq!(version_tag.digest, release.oci.index.digest);
    assert_eq!(version_tag.source_kind, "release");
    assert_eq!(version_tag.resource_version, 1);

    let pull_reference = RegistryReference::parse(&reference)?;
    let client = RegistryClient::new(&pull_reference, Some(&hub.origin), Some(hub.bearer.clone()))?;
    let pull_destination = workspace.path().join("pulled-layout");
    let pulled = client
        .pull(
            &pull_reference,
            &PullOptions::native(pull_destination.clone()),
        )
        .await?;
    assert_eq!(
        pulled.index_digest,
        Sha256Digest::digest(&fs::read(pull_destination.join("index.json"))?)
    );
    assert_eq!(pulled.manifest.digest, fixture.manifest_descriptor.digest);
    assert_eq!(pulled.layers, vec![fixture.layer_descriptor.clone()]);

    Ok(())
}

fn signature_input(release: &ContainerRelease) -> ContainerSignatureInput {
    ContainerSignatureInput {
        schema: CONTAINER_SIGNATURE_INPUT_SCHEMA.to_string(),
        identity: release.identity.clone(),
        oci: release.oci.clone(),
        nix: release.nix.clone(),
        evidence: ContainerSignatureInputEvidence {
            deployment: release.evidence.deployment.clone(),
            abilities: release.evidence.abilities.clone(),
            sbom: release.evidence.sbom.clone(),
            source: release.evidence.source.clone(),
            license: release.evidence.license.clone(),
            provenance: release.evidence.provenance.clone(),
        },
    }
}

fn signed_container_envelope(
    input: &ContainerSignatureInput,
    key_path: &Path,
    trust_key: &str,
) -> Result<Vec<u8>> {
    let payload = to_canonical_json(input)?;
    let (_, _, keyid) = parse_signing_key(trust_key)?;
    let mut envelope = ContainerDsseEnvelope {
        payload_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string(),
        payload: base64::engine::general_purpose::STANDARD.encode(payload),
        signatures: vec![ContainerDsseSignature {
            keyid,
            sig: base64::engine::general_purpose::STANDARD.encode(b"pending"),
        }],
    };
    let pae = envelope.pae()?;
    let armor = aos_registry_authoring::security::sign_payload_signature(
        key_path,
        CONTAINER_DSSE_SIGNATURE_NAMESPACE,
        &pae,
    )?;
    envelope.signatures[0].sig = base64::engine::general_purpose::STANDARD.encode(armor.as_bytes());
    to_canonical_json(&envelope).map_err(Into::into)
}

fn release_roots(release: &ContainerRelease) -> Vec<aos_oci_types::Descriptor> {
    let mut roots = vec![
        release.oci.index.clone(),
        release.nix.closure.clone(),
        release.evidence.sbom.clone(),
        release.evidence.source.clone(),
        release.evidence.license.clone(),
        release.evidence.provenance.clone(),
        release.evidence.signature.clone(),
    ];
    roots.extend(release.evidence.abilities.clone());
    roots.extend(release.evidence.deployment.clone());
    roots
}

async fn assert_local_publication_rejections(
    hub: &RunningHub,
    workspace: &Path,
    layout: &Path,
    release: &ContainerRelease,
    signature_input: &ContainerSignatureInput,
) -> Result<()> {
    let noncanonical = workspace.join("noncanonical-release.json");
    fs::write(&noncanonical, serde_json::to_vec_pretty(release)?)?;
    let ready_input = workspace.join("ready-signature-input.json");
    fs::write(&ready_input, to_canonical_json(signature_input)?)?;
    let reference = format!("{}/aos:{TARGET_TAG}", hub.authority);
    let rejected = publish_output(
        hub,
        &PublishRunSpec {
            workspace,
            layout,
            release: &noncanonical,
            signature_input: &ready_input,
            reference: &reference,
            idempotency_key: "reject-noncanonical",
            stage_only: true,
        },
    )?;
    assert_failure_contains(&rejected, "document must use canonical JSON");

    assert!(hub.observations.lock().unwrap().is_empty());
    assert!(
        hub.db
            .oci_repository(hub.registry.id, &RepositoryName::parse("aos")?)
            .await?
            .is_none(),
        "local validation failures must precede Distribution effects"
    );
    Ok(())
}

fn assert_apr_attachment_rejections(
    home: &Path,
    key_path: &Path,
    release_path: &Path,
    signature_input_path: &Path,
    registry: &Path,
) -> Result<()> {
    let missing_input = run_apr_output(
        home,
        &[
            "release",
            RELEASE,
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(key_path)?,
            "--container-release",
            path_str(release_path)?,
        ],
    )?;
    assert_failure_contains(
        &missing_input,
        "--container-release requires the paired --container-signature-input",
    );
    let missing_release = run_apr_output(
        home,
        &[
            "release",
            RELEASE,
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(key_path)?,
            "--container-signature-input",
            path_str(signature_input_path)?,
        ],
    )?;
    assert_failure_contains(
        &missing_release,
        "--container-signature-input requires the paired --container-release",
    );
    let wrong_release = run_apr_output(
        home,
        &[
            "release",
            "1.0.1",
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(key_path)?,
            "--container-release",
            path_str(release_path)?,
            "--container-signature-input",
            path_str(signature_input_path)?,
        ],
    )?;
    assert_failure_contains(&wrong_release, "does not match apr release semver '1.0.1'");
    let tag_probe = Command::new("git")
        .args(["rev-parse", "--verify", "refs/tags/1.0.1"])
        .current_dir(registry)
        .output()?;
    assert!(
        !tag_probe.status.success(),
        "rejected APR release created a tag"
    );
    Ok(())
}

fn create_authoring_registry(home: &Path) -> Result<(String, PathBuf, PathBuf)> {
    let generated = run_apr(
        home,
        &["keys", "generate", "initial", "--registry", APR_REGISTRY],
    )?;
    let trust_key = extract_public_key(&generated)?;
    let key_path = home.join(format!(".config/apm/keys/{APR_REGISTRY}-initial.key"));
    run_apr(
        home,
        &[
            "create",
            APR_REGISTRY,
            "--trust-key",
            &trust_key,
            "--key",
            path_str(&key_path)?,
        ],
    )?;
    let registry = home.join(".local/share/apm/registries").join(APR_REGISTRY);
    git_output(&registry, &["config", "user.name", "Registry Test"])?;
    git_output(&registry, &["config", "user.email", "registry@example.com"])?;
    let package = registry.join("packages/a/aos.toml");
    fs::create_dir_all(package.parent().context("package parent")?)?;
    fs::write(
        &package,
        r#"[package]
name = "aos"
description = "Native container publication fixture"
license = "Apache-2.0"
maintainer = "registry@example.com"

[[versions]]
version = "0.1.0"

"#,
    )?;
    run_apr(
        home,
        &[
            "commit",
            "packages/a/aos.toml",
            "--message",
            "publish aos package metadata",
            "--registry",
            APR_REGISTRY,
            "--key",
            path_str(&key_path)?,
        ],
    )?;
    Ok((trust_key, key_path, registry))
}
