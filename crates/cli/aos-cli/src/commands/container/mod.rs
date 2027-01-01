//! `aos container` - Nix-defined builds and daemon-free OCI artifact operations.
//!
//! Definition list/show/build create a [`NixRunner`] lazily. Local inspection,
//! archive conversion, registry pull, and registry push use `aos-oci` directly,
//! so they remain available in scratch containers and ordinary hosts without a
//! Nix daemon, Docker daemon, or AOS checkout.

mod definition;
mod inspect;
mod publish;
mod signature;
mod transfer;

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer, ProgressMode, TransferProgress};
use aos_oci::TransferEvent;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cli::ContainerCommand;

use self::definition::{ContainerBuildRequest, build, list, show};
use self::inspect::inspect;
use self::publish::{PublishInput, publish};
use self::signature::{finalize_signature, prepare_signature};
use self::transfer::{ContainerPullRequest, ContainerPushRequest, pull, push};

pub(super) const OUTPUT_SCHEMA: &str = "aos.container.cli/v1";

/// Resolves an explicit or `AOS_OCI_TOKEN` value with `AOS_REGISTRY_TOKEN` and
/// legacy `AOS_TOKEN` fallbacks.
fn resolve_token_with_legacy_fallback(token: Option<&str>) -> Option<String> {
    crate::commands::auth::resolve_env_token(token, Some("AOS_REGISTRY_TOKEN"))
}

/// Dispatches an `aos container` subcommand.
///
/// # Errors
///
/// Returns an error when Nix evaluation, OCI inspection, signing, archive
/// conversion, or registry transfer fails.
pub async fn run(command: &ContainerCommand, verbose: u8, printer: &Printer) -> Result<()> {
    match command {
        ContainerCommand::List => list(verbose, printer),
        ContainerCommand::Show { name } => show(name, verbose, printer),
        ContainerCommand::Build {
            name,
            platform,
            format,
            output,
            remote,
            view,
            token,
        } => {
            build(
                ContainerBuildRequest {
                    name,
                    platform: platform.as_deref(),
                    format: *format,
                    output: output.as_deref(),
                    remote: remote.as_deref(),
                    view,
                    token: token.as_deref(),
                    verbose,
                },
                printer,
            )
            .await
        }
        ContainerCommand::Inspect {
            target,
            platform,
            raw,
            hub,
            token,
        } => {
            let resolved_token = resolve_token_with_legacy_fallback(token.as_deref());
            inspect(
                target,
                platform.as_deref(),
                *raw,
                hub.as_deref(),
                resolved_token.as_deref(),
                verbose,
                printer,
            )
            .await
        }
        ContainerCommand::Pull {
            reference,
            platform,
            format,
            output,
            force,
            hub,
            token,
        } => {
            let resolved_token = resolve_token_with_legacy_fallback(token.as_deref());
            pull(
                ContainerPullRequest {
                    reference,
                    platform: platform.as_deref(),
                    format: *format,
                    output: output.as_deref(),
                    force: *force,
                    hub: hub.as_deref(),
                    token: resolved_token.as_deref(),
                },
                printer,
            )
            .await
        }
        ContainerCommand::Push {
            direct,
            source,
            reference,
            platform,
            mount_from,
            hub,
            token,
        } => {
            let resolved_token = resolve_token_with_legacy_fallback(token.as_deref());
            push(
                ContainerPushRequest {
                    source,
                    reference,
                    platform: platform.as_deref(),
                    mount_from,
                    hub: hub.as_deref(),
                    token: resolved_token.as_deref(),
                    direct,
                    verbose,
                },
                printer,
            )
            .await
        }
        ContainerCommand::PrepareSignature { inputs, output } => {
            prepare_signature(inputs, output, printer)
        }
        ContainerCommand::FinalizeSignature {
            inputs,
            signer,
            signature,
            output,
        } => finalize_signature(inputs, signer, signature, output, printer),
        ContainerCommand::Publish(args) => {
            let crate::cli::ContainerPublishArgs {
                direct,
                name,
                reference,
                release,
                release_layout,
                signature_input,
                registry,
                mount_from,
                expected_tag_resource_version,
                expected_tag_digest,
                idempotency_key,
                stage_only,
                registry_stage,
                registry_origin,
                registry_token,
                hub,
                token,
            } = args.as_ref();
            let resolved_idempotency_key = idempotency_key
                .clone()
                .unwrap_or_else(crate::commands::hub::mutation::new_idempotency_key);
            publish(
                PublishInput {
                    direct,
                    name,
                    reference,
                    release_path: release,
                    release_layout,
                    signature_input_path: signature_input,
                    registry,
                    mount_from,
                    expected_tag_resource_version: expected_tag_resource_version.as_deref(),
                    expected_tag_digest: expected_tag_digest.as_deref(),
                    idempotency_key: &resolved_idempotency_key,
                    stage_only: *stage_only,
                    registry_stage: registry_stage.as_deref(),
                    registry_origin: registry_origin.as_deref(),
                    registry_token: registry_token.as_deref(),
                    hub: hub.as_deref(),
                    token: token.as_deref(),
                },
                printer,
            )
            .await
        }
    }
}

pub(super) fn cancellation_on_signal(cancellation: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancellation.cancel();
        }
    })
}

pub(super) fn progress_reporter(
    printer: &Printer,
    action: &'static str,
) -> (
    Option<mpsc::UnboundedSender<TransferEvent>>,
    Option<JoinHandle<()>>,
) {
    if printer.mode() == OutputMode::Json
        || printer.mode() == OutputMode::Quiet
        || printer.progress_mode() == ProgressMode::Off
    {
        return (None, None);
    }
    let (sender, mut receiver) = mpsc::unbounded_channel();
    let printer = printer.clone();
    let reporter = tokio::spawn(async move {
        let mut progress = BTreeMap::<String, TransferProgress>::new();
        while let Some(event) = receiver.recv().await {
            match event {
                TransferEvent::Checking { .. } => {}
                TransferEvent::Downloading {
                    digest,
                    offset,
                    total,
                }
                | TransferEvent::Uploading {
                    digest,
                    offset,
                    total,
                } => {
                    let short = digest.get(..19).unwrap_or(&digest).to_string();
                    progress
                        .entry(digest)
                        .or_insert_with(|| printer.transfer(&format!("{action} {short}"), total))
                        .set_position(offset);
                }
                TransferEvent::Complete { digest, .. } => {
                    if let Some(progress) = progress.remove(&digest) {
                        progress.finish();
                    }
                }
            }
        }
    });
    (Some(sender), Some(reporter))
}

pub(super) async fn finish_reporter(reporter: Option<JoinHandle<()>>) -> Result<()> {
    if let Some(reporter) = reporter {
        reporter
            .await
            .context("OCI progress reporter task failed")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::definition::{build_attr, validate_definition_name};
    use super::publish::{HubPublicationAdapter, publication_registry_token, publish_verified};
    use super::transfer::{
        prepare_pull_output, same_http_origin, sibling_partial_layout, split_registry_namespace,
    };
    use super::*;
    use anyhow::bail;
    use aos_hub_client::HubClient;
    use aos_oci::{
        ArtifactFormat, PlatformSelector, RegistryReference, VerifiedPublicationCommit,
        VerifiedPublicationHook, VerifiedPublicationRequest, VerifiedPublicationResult,
        VerifiedPublicationSession,
    };
    use aos_oci_types::{
        Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, ContainerNixProvenance, ContainerOciRelease,
        ContainerReferrers, ContainerRelease, ContainerReleaseIdentity, Descriptor, MediaType,
        NixDefinitionIdentity, NixOutputIdentity, Platform, RepositoryName, Sha256Digest,
        definition_attribute_matches_image,
    };
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::extract::State;
    use axum::http::{Request, Response, StatusCode};
    use axum::routing::any;
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    #[test]
    fn destination_under_the_registry_slug_names_its_namespace() {
        let wire = RepositoryName::parse("acme/containers/tools/aos").unwrap();
        let (local, namespace) = split_registry_namespace(&wire, "acme/containers");
        assert_eq!(local.as_str(), "tools/aos");
        assert_eq!(namespace, Some("acme/containers"));

        // A bare slug or a different prefix is a registry-local name.
        let bare = RepositoryName::parse("acme/containers").unwrap();
        assert_eq!(
            split_registry_namespace(&bare, "acme/containers"),
            (bare.clone(), None)
        );
        let other = RepositoryName::parse("acme/containers-private/aos").unwrap();
        assert_eq!(
            split_registry_namespace(&other, "acme/containers"),
            (other.clone(), None)
        );
    }

    struct MockPublicationHook {
        calls: Mutex<Vec<&'static str>>,
        fail_commit: bool,
    }

    struct ConnectPublicationState {
        calls: Mutex<Vec<String>>,
    }

    impl MockPublicationHook {
        fn session(&self) -> VerifiedPublicationSession {
            VerifiedPublicationSession {
                publication_id: "publication-1".to_string(),
                resource_version: "2".to_string(),
                expires_at: 1_800_000_000,
                state: "preparing".to_string(),
                confirmation_hash: Sha256Digest::digest(b"confirmation"),
                topology_digest: Sha256Digest::digest(b"topology"),
                required_placement_count: 2,
                source_kind: "channel".to_string(),
            }
        }

        fn record(&self, call: &'static str) {
            self.calls.lock().expect("call log").push(call);
        }
    }

    impl VerifiedPublicationHook for MockPublicationHook {
        async fn begin(
            &self,
            _request: &VerifiedPublicationRequest,
            _cancellation: &CancellationToken,
        ) -> Result<VerifiedPublicationSession> {
            self.record("begin");
            Ok(self.session())
        }

        async fn get(
            &self,
            _publication_id: &str,
            _cancellation: &CancellationToken,
        ) -> Result<VerifiedPublicationSession> {
            self.record("get");
            Ok(self.session())
        }

        async fn commit(
            &self,
            _request: &VerifiedPublicationCommit,
            _cancellation: &CancellationToken,
        ) -> Result<VerifiedPublicationResult> {
            self.record("commit");
            if self.fail_commit {
                bail!("deliberate commit rejection");
            }
            let request = publication_request();
            Ok(VerifiedPublicationResult {
                publication_id: "publication-1".to_string(),
                resource_version: "3".to_string(),
                verified_release_root: request.release.oci.index.digest,
                root_index_digest: request.release.oci.index.digest,
                target_tag: request.target_tag,
                topology_digest: Sha256Digest::digest(b"topology"),
                required_placement_count: 2,
                source_kind: "channel".to_string(),
            })
        }

        async fn abort(
            &self,
            _publication_id: &str,
            _resource_version: &str,
            _idempotency_key: &str,
            _cancellation: &CancellationToken,
        ) -> Result<()> {
            self.record("abort");
            Ok(())
        }
    }

    #[test]
    fn exact_path_wins_and_missing_slash_values_are_definitions() {
        let directory = tempfile::tempdir().expect("temporary path");
        let local = directory.path().join("registry.example/aos:latest");
        fs::create_dir_all(&local).expect("path fixture");
        assert!(local.exists());
        assert!(RegistryReference::parse("aos").is_err());
        validate_definition_name("aos").expect("definition");
    }

    #[test]
    fn build_attributes_are_closed_platform_mappings() {
        assert_eq!(
            build_attr(
                "aos",
                &PlatformSelector::parse("linux/amd64").expect("platform"),
                ArtifactFormat::OciLayout,
            )
            .expect("attribute"),
            "containerImages.aos.platforms.x86_64-linux.ociLayout"
        );
        assert!(
            build_attr(
                "aos",
                &PlatformSelector::parse("linux/riscv64").expect("platform"),
                ArtifactFormat::OciLayout,
            )
            .is_err()
        );
    }

    #[test]
    fn publication_accepts_only_the_owning_system_container_attribute() {
        assert!(definition_attribute_matches_image(
            "containerImages.aos",
            "aos"
        ));
        assert!(definition_attribute_matches_image(
            "systems.server.build.containers.aos",
            "aos"
        ));
        assert!(definition_attribute_matches_image(
            "systems.aos-experimental.build.containers.aos",
            "aos"
        ));
        assert!(!definition_attribute_matches_image(
            "systems.server.build.containers.other",
            "aos"
        ));
        assert!(!definition_attribute_matches_image(
            "systems.nested.server.build.containers.aos",
            "aos"
        ));
    }

    #[test]
    fn credential_reuse_requires_the_exact_same_http_origin() {
        assert!(
            same_http_origin("https://hub.example", "https://hub.example/").expect("same origin")
        );
        assert!(
            !same_http_origin("https://oci.example", "https://hub.example")
                .expect("different host")
        );
        assert!(
            !same_http_origin("http://127.0.0.1:8080", "https://127.0.0.1:8080")
                .expect("different scheme on loopback")
        );
        assert!(
            same_http_origin("https://hub.example", "http://hub.example").is_err(),
            "plaintext non-loopback HTTP must be rejected"
        );
        assert!(
            !same_http_origin("https://hub.example:8443", "https://hub.example")
                .expect("different port")
        );
        assert_eq!(
            publication_registry_token(
                "https://hub.example",
                "https://hub.example/",
                None,
                None,
                "hub-secret",
            )
            .expect("same-origin credential"),
            "hub-secret"
        );
        assert!(
            publication_registry_token(
                "https://oci.example",
                "https://hub.example",
                None,
                None,
                "hub-secret",
            )
            .is_err()
        );
        assert_eq!(
            publication_registry_token(
                "https://oci.example",
                "https://hub.example",
                Some("https://oci.example/"),
                None,
                "hub-secret",
            )
            .expect("advertised OCI origin credential"),
            "hub-secret"
        );
        assert_eq!(
            publication_registry_token(
                "https://oci.example",
                "https://hub.example",
                None,
                Some("registry-secret"),
                "hub-secret",
            )
            .expect("explicit registry credential"),
            "registry-secret"
        );
    }

    #[test]
    fn partial_archive_path_is_hidden_and_sibling_scoped() {
        let partial = sibling_partial_layout(
            Path::new("output/aos.oci.tar"),
            &RegistryReference::parse("registry.example/aos:latest").expect("reference"),
            &PlatformSelector::parse("linux/amd64").expect("platform"),
        )
        .expect("partial");
        assert_eq!(partial.parent(), Some(Path::new("output")));
        let name = partial
            .file_name()
            .and_then(|name| name.to_str())
            .expect("name");
        assert!(name.starts_with(".aos.oci.tar.aos-oci-pull-"));
        assert_eq!(name.len(), ".aos.oci.tar.aos-oci-pull-".len() + 16);
    }

    #[test]
    fn force_validation_preserves_the_existing_artifact() {
        let directory = tempfile::tempdir().expect("output directory");
        let output = directory.path().join("image.oci");
        fs::create_dir(&output).expect("existing layout");
        let sentinel = output.join("keep-me");
        fs::write(&sentinel, b"original").expect("sentinel");

        prepare_pull_output(&output, ArtifactFormat::OciLayout, true)
            .expect("validate force destination");
        assert_eq!(
            fs::read(&sentinel).expect("preserved sentinel"),
            b"original"
        );
    }

    #[test]
    fn atomic_install_refuses_a_destination_identity_swap() {
        let directory = tempfile::tempdir().expect("output directory");
        let output = directory.path().join("image.oci");
        fs::create_dir(&output).expect("existing layout");
        let prepared =
            prepare_pull_output(&output, ArtifactFormat::OciLayout, true).expect("prepared output");

        let original = directory.path().join("original");
        fs::rename(&output, &original).expect("move original layout");
        fs::create_dir(&output).expect("racing replacement");
        fs::write(output.join("attacker"), b"preserve").expect("replacement marker");
        let staging = directory.path().join("staging");
        fs::create_dir(&staging).expect("staging layout");

        assert!(prepared.install(&staging).is_err());
        assert_eq!(
            fs::read(output.join("attacker")).expect("replacement preserved"),
            b"preserve"
        );
        assert!(staging.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn pull_output_rejects_even_broken_symlinks() {
        let directory = tempfile::tempdir().expect("output directory");
        let output = directory.path().join("image.oci");
        std::os::unix::fs::symlink("missing", &output).expect("broken output symlink");
        assert!(prepare_pull_output(&output, ArtifactFormat::OciLayout, true).is_err());
    }

    #[tokio::test]
    async fn verified_publication_uses_begin_get_and_commit_in_order() {
        let hook = MockPublicationHook {
            calls: Mutex::new(Vec::new()),
            fail_commit: false,
        };
        let request = publication_request();
        let result = publish_verified(&hook, &request, &CancellationToken::new())
            .await
            .expect("verified publication");
        assert_eq!(result.root_index_digest, request.release.oci.index.digest);
        assert_eq!(result.required_placement_count, 2);
        assert_eq!(result.source_kind, "channel");
        assert_eq!(
            *hook.calls.lock().expect("call log"),
            ["begin", "get", "commit"]
        );
    }

    #[tokio::test]
    async fn verified_publication_aborts_only_after_confirming_nonterminal_state() {
        let hook = MockPublicationHook {
            calls: Mutex::new(Vec::new()),
            fail_commit: true,
        };
        let error = publish_verified(&hook, &publication_request(), &CancellationToken::new())
            .await
            .expect_err("deliberate commit failure");
        assert!(error.to_string().contains("aborted"));
        assert_eq!(
            *hook.calls.lock().expect("call log"),
            ["begin", "get", "commit", "get", "abort"]
        );
    }

    #[tokio::test]
    async fn hub_adapter_uses_typed_connect_lifecycle_and_control_credential() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Connect listener");
        let origin = format!(
            "http://{}/",
            listener.local_addr().expect("listener address")
        );
        let state = Arc::new(ConnectPublicationState {
            calls: Mutex::new(Vec::new()),
        });
        let server_state = state.clone();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .fallback(any(connect_publication_response))
                    .with_state(server_state),
            )
            .await
            .expect("serve Connect fixture");
        });
        let adapter = HubPublicationAdapter {
            client: HubClient::connect_with_token(&origin, "control-secret").expect("Hub client"),
        };
        let request = publication_request();
        let result = publish_verified(&adapter, &request, &CancellationToken::new())
            .await
            .expect("Connect publication");
        assert_eq!(result.root_index_digest, request.release.oci.index.digest);
        assert_eq!(result.required_placement_count, 2);
        assert_eq!(result.source_kind, "channel");
        assert_eq!(
            *state.calls.lock().expect("Connect calls"),
            [
                "/aos.hub.v1.ContainerService/BeginContainerPublication",
                "/aos.hub.v1.ContainerService/GetContainerPublication",
                "/aos.hub.v1.ContainerService/CommitContainerPublication",
            ]
        );
        task.abort();
    }

    async fn connect_publication_response(
        State(state): State<Arc<ConnectPublicationState>>,
        request: Request<Body>,
    ) -> Response<Body> {
        assert_eq!(
            request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            Some("Bearer control-secret")
        );
        assert_eq!(
            request
                .headers()
                .get("connect-protocol-version")
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        let path = request.uri().path().to_string();
        let body = to_bytes(request.into_body(), 4 * 1024 * 1024)
            .await
            .expect("Connect request body");
        let body: Value = serde_json::from_slice(&body).expect("Connect request JSON");
        if path.ends_with("/BeginContainerPublication") {
            assert_eq!(body["registry"], "core");
            assert_eq!(body["repository"], "aos");
            assert_eq!(body["targetTag"], "stable");
            assert_eq!(body["targetKind"], "channel");
            assert_eq!(body["idempotencyKey"], "release-1");
            assert!(body["containerReleaseJson"].is_string());
        } else if path.ends_with("/CommitContainerPublication") {
            assert_eq!(body["expectedResourceVersion"], "2");
            assert_eq!(body["idempotencyKey"], "release-1:commit");
        }
        state
            .calls
            .lock()
            .expect("Connect calls")
            .push(path.clone());

        let ready = path.ends_with("/CommitContainerPublication");
        let root = publication_request().release.oci.index.digest.to_string();
        let response = json!({
            "publicationId": "publication-1",
            "registry": "core",
            "repository": "aos",
            "rootDigest": root,
            "catalogDigest": Sha256Digest::digest(b"catalog").to_string(),
            "state": if ready { "ready" } else { "preparing" },
            "targetTag": "stable",
            "resourceVersion": if ready { "3" } else { "2" },
            "expiresAt": "1800000000",
            "createdAt": "1700000000",
            "committedAt": if ready { "1700000001" } else { "0" },
            "confirmationHash": Sha256Digest::digest(b"confirmation").to_string(),
            "verifiedReleaseRoot": if ready { root } else { String::new() },
            "topologyDigest": Sha256Digest::digest(b"topology").to_string(),
            "requiredPlacementCount": "2",
            "sourceKind": "channel",
        });
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&response).expect("Connect response JSON"),
            ))
            .expect("Connect response")
    }

    fn publication_request() -> VerifiedPublicationRequest {
        VerifiedPublicationRequest {
            registry: "core".to_string(),
            repository: RepositoryName::parse("aos").expect("repository"),
            release: release_fixture(),
            target_tag: Some("stable".to_string()),
            target_kind: "channel".to_string(),
            expected_tag_version: None,
            expected_tag_digest: None,
            idempotency_key: "release-1".to_string(),
        }
    }

    fn release_fixture() -> ContainerRelease {
        let mut platform_manifest = descriptor(MediaType::OciImageManifest, "manifest");
        platform_manifest.platform = Some(Platform::linux_amd64());
        ContainerRelease {
            schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
            media_type: MediaType::AosContainerRelease,
            identity: ContainerReleaseIdentity {
                release: "1.0.0".to_string(),
                package: "aos".to_string(),
                package_version: "0.1.0".to_string(),
                image: "aos".to_string(),
            },
            oci: ContainerOciRelease {
                index: descriptor(MediaType::OciImageIndex, "index"),
                platform_manifests: vec![platform_manifest],
            },
            nix: ContainerNixProvenance {
                definition: NixDefinitionIdentity {
                    attribute: "containerImages.aos".to_string(),
                    derivation_path:
                        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container.drv".to_string(),
                },
                output: NixOutputIdentity {
                    name: "out".to_string(),
                    store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container"
                        .to_string(),
                },
                closure: evidence_descriptor(MediaType::AosNixClosure, "closure"),
            },
            evidence: ContainerReferrers {
                deployment: None,
                abilities: Some(evidence_descriptor(
                    MediaType::AosContainerStaticAbilities,
                    "abilities",
                )),
                sbom: evidence_descriptor(MediaType::SpdxJson, "sbom"),
                source: evidence_descriptor(MediaType::AosSourceClosure, "source"),
                license: evidence_descriptor(MediaType::AosLicenseReport, "license"),
                provenance: evidence_descriptor(MediaType::InTotoJson, "provenance"),
                signature: evidence_descriptor(MediaType::DsseEnvelope, "signature"),
            },
        }
    }

    fn evidence_descriptor(artifact_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            artifact_type: Some(artifact_type),
            ..descriptor(MediaType::OciImageManifest, label)
        }
    }

    fn descriptor(media_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            media_type,
            digest: Sha256Digest::digest(label.as_bytes()),
            size: label.len() as u64,
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        }
    }
}
