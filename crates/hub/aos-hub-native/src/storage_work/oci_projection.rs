//! Native client for authenticated storage-side OCI document projection.
//!
//! Sends a short-lived [`OciProjectionLookup`] challenge signed with the paired
//! [`StorageWorkKey`](aos_hub_db::storage_work::StorageWorkKey) to the Worker's
//! [`OCI_PROJECTION_PATH`] endpoint and verifies the signed
//! [`OciProjectionReply`](aos_hub_db::oci_projection::guard::OciProjectionReply)
//! before exposing parsed manifest, index, or image-config metadata to
//! `aos-hub-service`.

use anyhow::{Context as _, Result};
use aos_hub_db::hybrid_ingress::HybridOciManifestAdmission;
use aos_hub_db::oci_projection::guard::{
    MirrorGuardIssuer, OCI_PROJECTION_SIGNATURE_HEADER, OciProjectionLookup, VerifiedOciProjection,
    sign_oci_projection_lookup, verify_oci_projection_reply,
};
use aos_hub_db::oci_projection::{MAX_OCI_PROJECTION_BYTES, OciProjectionSource};
use aos_oci_types::Descriptor;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};

use super::{HybridSurfaceFetch, read_bounded_response};

const MANAGED_CLOCK_UNCERTAINTY_SECONDS: u64 = 5;
const MANAGED_CHALLENGE_TTL_SECONDS: u64 = 30;
const MANAGED_SCRIPT_VERSION: &str = "hybrid-managed-v1";

fn managed_projection_digest(domain: &[u8], deployment_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(deployment_id.as_bytes());
    hex::encode(hasher.finalize())
}

fn generate_challenge_nonce() -> String {
    let mut nonce = [0_u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    hex::encode(nonce)
}

async fn recheck_managed_placement(fetch: &HybridSurfaceFetch) -> Result<()> {
    let placement = fetch
        .db
        .surface_placement(fetch.placement.id)
        .await?
        .context("storage placement was removed during OCI projection")?;
    let binding = fetch
        .db
        .binding(fetch.binding.id)
        .await?
        .context("storage binding was removed during OCI projection")?;
    anyhow::ensure!(
        placement.resource_version == fetch.placement.resource_version
            && placement.binding_id == fetch.binding.id
            && placement.prefix == fetch.placement.prefix
            && binding.resource_version == fetch.binding.resource_version
            && binding.is_instance_default
            && binding.kind == "deployment_r2",
        "storage placement or binding changed during OCI projection"
    );
    Ok(())
}

/// Requests an authenticated storage-side OCI metadata projection from the
/// paired Hybrid Worker over Managed deployment R2.
///
/// # Errors
///
/// Returns an error if the binding is not Managed deployment R2, the challenge
/// cannot be signed, the Worker rejects the request, the reply fails
/// authentication or bounds checks, or the SQL placement changes mid-request.
pub(super) async fn project(
    fetch: &HybridSurfaceFetch,
    path: &str,
    descriptor: &Descriptor,
    admission: Option<&HybridOciManifestAdmission>,
) -> Result<Option<VerifiedOciProjection>> {
    anyhow::ensure!(
        fetch.binding.is_instance_default && fetch.binding.kind == "deployment_r2",
        "hybrid OCI document projection requires Managed deployment R2"
    );

    let now = u64::try_from(aos_hub_model::clock::now_unix_secs())
        .context("OCI projection clock is negative")?;
    let issued_at = now.saturating_sub(MANAGED_CLOCK_UNCERTAINTY_SECONDS);
    let expires_at = issued_at
        .checked_add(MANAGED_CHALLENGE_TTL_SECONDS)
        .context("OCI projection challenge deadline overflowed")?;

    let lookup = OciProjectionLookup {
        version: 1,
        deployment_id: fetch.work.deployment_id.clone(),
        protected_profile_digest: managed_projection_digest(
            b"aos.hub.oci-projection.managed-profile.v1\0",
            &fetch.work.deployment_id,
        ),
        source: OciProjectionSource::Managed,
        issuer: MirrorGuardIssuer {
            source_digest: managed_projection_digest(
                b"aos.hub.oci-projection.managed-issuer.v1\0",
                &fetch.work.deployment_id,
            ),
            script_version: MANAGED_SCRIPT_VERSION.to_owned(),
        },
        clock_uncertainty_seconds: MANAGED_CLOCK_UNCERTAINTY_SECONDS,
        key: aos_hub_model::keymap::r2_key(&fetch.placement.prefix, path),
        descriptor: descriptor.clone(),
        admission: admission.cloned(),
        nonce: generate_challenge_nonce(),
        issued_at,
        expires_at,
    };

    let signed = sign_oci_projection_lookup(&fetch.work.key, &lookup)?;

    let _permit = fetch
        .work
        .interactive_in_flight
        .acquire()
        .await
        .context("storage Worker interactive concurrency gate closed")?;
    let response = fetch
        .work
        .http
        .post(&fetch.work.oci_projection_endpoint)
        .header("content-type", "application/json")
        .header(OCI_PROJECTION_SIGNATURE_HEADER, signed.signature)
        .body(signed.body)
        .send()
        .await
        .context("requesting OCI document projection from storage Worker")?;

    if response.status() == reqwest::StatusCode::NOT_FOUND {
        recheck_managed_placement(fetch).await?;
        return Ok(None);
    }
    anyhow::ensure!(
        response.status() == reqwest::StatusCode::OK,
        "storage Worker rejected OCI document projection with HTTP {}",
        response.status()
    );

    let mut signatures = response
        .headers()
        .get_all(OCI_PROJECTION_SIGNATURE_HEADER)
        .iter();
    let signature = signatures
        .next()
        .context("storage Worker OCI projection reply is missing signature header")?
        .to_str()
        .context("storage Worker OCI projection signature header is not UTF-8")?
        .to_owned();
    anyhow::ensure!(
        signatures.next().is_none(),
        "storage Worker OCI projection reply has duplicate signature headers"
    );

    let body = read_bounded_response(response, MAX_OCI_PROJECTION_BYTES).await?;
    let verify_now = u64::try_from(aos_hub_model::clock::now_unix_secs())
        .context("OCI projection verification clock is negative")?;
    let latest_now = verify_now
        .checked_add(lookup.clock_uncertainty_seconds)
        .context("OCI projection verification clock overflowed")?;
    let verified =
        verify_oci_projection_reply(&fetch.work.key, &signature, &body, &lookup, latest_now)?;

    recheck_managed_placement(fetch).await?;
    Ok(Some(verified))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use aos_hub_db::db::{
        BindingRecord, Database, NewSurfacePlacementSpec, SurfacePlacementRecord, SurfaceTarget,
        UpdateSurfacePlacementSpec, oci_blob_object_key,
    };
    use aos_hub_db::hybrid_ingress::HybridOciManifestAdmission;
    use aos_hub_db::oci_projection::OciDocumentProjection;
    use aos_hub_db::oci_projection::guard::{
        OCI_PROJECTION_PATH, OCI_PROJECTION_SIGNATURE_HEADER, OciProjectionReply,
        sign_oci_projection_reply, verify_oci_projection_lookup,
    };
    use aos_hub_db::storage_work::{StorageObjectIdentity, StorageWorkKey};
    use aos_hub_service::fetch::SurfaceFetch as _;
    use aos_oci_types::{
        Annotations, Descriptor, ImageConfig, ImageIndex, ImageManifest, MediaType, Platform,
        RootFs, Sha256Digest, to_canonical_json,
    };
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::super::{HybridSurfaceFetch, RemoteStorageWorkClient};

    const WORK_KEY: &[u8] = b"oci-projection-test-key-with-thirty-two-bytes";
    const DEPLOYMENT_ID: &str = "deployment-oci-projection";

    #[derive(Clone, Copy)]
    enum ServerBehavior {
        Normal,
        TamperSignature,
        TamperDigestInStore,
    }

    async fn read_http_request(stream: TcpStream) -> (TcpStream, String, String, Vec<u8>) {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        assert!(reader.read_line(&mut request_line).await.unwrap() > 0);
        let mut length = None;
        let mut signature = None;

        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                } else if name.eq_ignore_ascii_case(OCI_PROJECTION_SIGNATURE_HEADER) {
                    signature = Some(value.trim().to_owned());
                }
            }
        }

        let mut body = vec![0_u8; length.unwrap()];
        reader.read_exact(&mut body).await.unwrap();
        (reader.into_inner(), request_line, signature.unwrap(), body)
    }

    async fn write_http_response(
        stream: &mut TcpStream,
        status: &str,
        signature: Option<&str>,
        body: &[u8],
    ) {
        let sig_line = signature.map_or_else(String::new, |sig| {
            format!("{OCI_PROJECTION_SIGNATURE_HEADER}: {sig}\r\n")
        });
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: private, no-store\r\n{sig_line}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
    }

    async fn spawn_mock_projection_server(
        objects: BTreeMap<String, Vec<u8>>,
        behavior: ServerBehavior,
        requests: usize,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let key = StorageWorkKey::new(WORK_KEY).unwrap();
            for _ in 0..requests {
                let (stream, _) = listener.accept().await.unwrap();
                let (mut stream, request_line, signature, body) = read_http_request(stream).await;
                assert!(
                    request_line.starts_with(&format!("POST {OCI_PROJECTION_PATH} ")),
                    "unexpected request line: {request_line}"
                );
                let now = u64::try_from(aos_hub_model::clock::now_unix_secs()).unwrap();
                let lookup =
                    verify_oci_projection_lookup(&key, &signature, &body, DEPLOYMENT_ID, now)
                        .unwrap();
                assert!(lookup.source.is_managed());

                let Some(mut stored) = objects.get(&lookup.key).cloned() else {
                    write_http_response(&mut stream, "404 Not Found", None, b"not found").await;
                    continue;
                };
                if matches!(behavior, ServerBehavior::TamperDigestInStore) {
                    stored[0] ^= 0xff;
                }
                if stored.len() as u64 != lookup.descriptor.size
                    || Sha256Digest::digest(&stored) != lookup.descriptor.digest
                {
                    write_http_response(
                        &mut stream,
                        "422 Unprocessable Entity",
                        None,
                        b"digest mismatch",
                    )
                    .await;
                    continue;
                }

                let projection =
                    OciDocumentProjection::from_stored_bytes(&lookup.descriptor, &stored).unwrap();
                let observed_now = u64::try_from(aos_hub_model::clock::now_unix_secs()).unwrap();
                let reply = OciProjectionReply {
                    request: lookup.clone(),
                    object: StorageObjectIdentity {
                        key: lookup.key.clone(),
                        size: stored.len() as u64,
                        etag: "\"mock-r2-etag\"".into(),
                        provider_version: Some("mock-r2-version-1".into()),
                    },
                    projection,
                    observed_at: observed_now + lookup.clock_uncertainty_seconds,
                };
                let signed = sign_oci_projection_reply(&key, &reply).unwrap();
                let wire_sig = match behavior {
                    ServerBehavior::TamperSignature => "0".repeat(64),
                    _ => signed.signature,
                };
                write_http_response(&mut stream, "200 OK", Some(&wire_sig), &signed.body).await;
            }
        });
        (addr, handle)
    }

    async fn managed_fetch_fixture(
        addr: std::net::SocketAddr,
    ) -> (
        Arc<Database>,
        SurfacePlacementRecord,
        BindingRecord,
        HybridSurfaceFetch,
    ) {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let registry = db
            .register_registry("oci-projection-registry", &[], false)
            .await
            .unwrap();
        let binding = db
            .ensure_instance_default_binding("deployment_r2", None, Some("REGISTRY_BUCKET"))
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "registry/main".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let placement = db
            .observe_surface_placement(
                placement.id,
                "ready",
                "complete",
                placement.resource_version,
            )
            .await
            .unwrap();
        let mut work =
            RemoteStorageWorkClient::new("https://worker.example", DEPLOYMENT_ID.into(), WORK_KEY)
                .unwrap();
        work.oci_projection_endpoint = format!("http://{addr}{OCI_PROJECTION_PATH}");
        let fetch = HybridSurfaceFetch {
            db: Arc::clone(&db),
            placement: placement.clone(),
            binding: binding.clone(),
            work: Arc::new(work),
            read_fence_cache: tokio::sync::Mutex::new(None),
        };
        (db, placement, binding, fetch)
    }

    fn make_descriptor(media_type: MediaType, bytes: &[u8]) -> Descriptor {
        Descriptor {
            media_type,
            digest: Sha256Digest::digest(bytes),
            size: bytes.len() as u64,
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        }
    }

    fn sample_admission(
        placement_prefix: &str,
        staging_object_key: &str,
        descriptor: &Descriptor,
    ) -> HybridOciManifestAdmission {
        HybridOciManifestAdmission {
            managed_effect: None,
            external: None,
            original_digest: "a".repeat(64),
            upload_id: "b".repeat(32),
            placement_prefix: placement_prefix.to_owned(),
            staging_object_key: staging_object_key.to_owned(),
            byte_size: descriptor.size,
            sha256: descriptor.digest.encoded().to_owned(),
        }
    }

    #[tokio::test]
    async fn hybrid_oci_document_projection_round_trips_manifest_index_config_and_404() {
        let layer_bytes = b"layer-content";
        let layer_desc = make_descriptor(MediaType::OciLayerTar, layer_bytes);

        let config = ImageConfig {
            architecture: "amd64".into(),
            os: "linux".into(),
            os_version: None,
            os_features: Vec::new(),
            variant: None,
            created: None,
            author: None,
            config: None,
            rootfs: RootFs {
                rootfs_type: aos_oci_types::RootFsType::Layers,
                diff_ids: vec![layer_desc.digest],
            },
            history: Vec::new(),
        };
        let config_bytes = to_canonical_json(&config).unwrap();
        let config_desc = make_descriptor(MediaType::OciImageConfig, &config_bytes);
        let config_path = oci_blob_object_key(config_desc.digest);

        let manifest = ImageManifest {
            schema_version: 2,
            media_type: Some(MediaType::OciImageManifest),
            artifact_type: None,
            config: config_desc.clone(),
            layers: vec![layer_desc],
            subject: None,
            annotations: Annotations::new(),
        };
        let manifest_bytes = to_canonical_json(&manifest).unwrap();
        let manifest_desc = make_descriptor(MediaType::OciImageManifest, &manifest_bytes);
        let manifest_staging = format!(
            "oci/uploads/{}/chunks/0-{}-{}",
            "b".repeat(32),
            "c".repeat(32),
            manifest_desc.digest.encoded()
        );

        let index = ImageIndex {
            schema_version: 2,
            media_type: Some(MediaType::OciImageIndex),
            artifact_type: None,
            manifests: vec![Descriptor {
                platform: Some(Platform::linux_amd64()),
                ..manifest_desc.clone()
            }],
            subject: None,
            annotations: Annotations::new(),
        };
        let index_bytes = to_canonical_json(&index).unwrap();
        let index_desc = make_descriptor(MediaType::OciImageIndex, &index_bytes);
        let index_path = oci_blob_object_key(index_desc.digest);

        let mut objects = BTreeMap::new();
        objects.insert(
            aos_hub_model::keymap::r2_key("registry/main", &manifest_staging),
            manifest_bytes.clone(),
        );
        objects.insert(
            aos_hub_model::keymap::r2_key("registry/main", &index_path),
            index_bytes.clone(),
        );
        objects.insert(
            aos_hub_model::keymap::r2_key("registry/main", &config_path),
            config_bytes.clone(),
        );

        let (addr, server) = spawn_mock_projection_server(objects, ServerBehavior::Normal, 4).await;
        let (_db, _placement, _binding, fetch) = managed_fetch_fixture(addr).await;
        let now = aos_hub_model::clock::now_unix_secs();

        // 1. ImageManifest with admission (managed_effect: None).
        let manifest_admission =
            sample_admission("registry/main", &manifest_staging, &manifest_desc);
        let manifest_proof = fetch
            .oci_document_projection(&manifest_staging, &manifest_desc, Some(&manifest_admission))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            manifest_proof.check(&manifest_desc, now).unwrap(),
            &OciDocumentProjection::Manifest(manifest)
        );
        assert_eq!(manifest_proof.object().etag, "\"mock-r2-etag\"");
        assert_eq!(
            manifest_proof.object().provider_version.as_deref(),
            Some("mock-r2-version-1")
        );

        // 2. ImageIndex with canonical path and admission.
        let index_staging = format!(
            "oci/uploads/{}/chunks/0-{}-{}",
            "b".repeat(32),
            "d".repeat(32),
            index_desc.digest.encoded()
        );
        let index_admission = sample_admission("registry/main", &index_staging, &index_desc);
        let index_proof = fetch
            .oci_document_projection(&index_path, &index_desc, Some(&index_admission))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            index_proof.check(&index_desc, now).unwrap(),
            &OciDocumentProjection::Index(index)
        );

        // 3. ImageConfig with admission: None.
        let config_proof = fetch
            .oci_document_projection(&config_path, &config_desc, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            config_proof.check(&config_desc, now).unwrap(),
            &OciDocumentProjection::Config(config)
        );

        // 4. Missing object returns Ok(None).
        let missing_path = oci_blob_object_key(Sha256Digest::digest(b"absent-object"));
        let missing_desc = make_descriptor(MediaType::OciImageConfig, b"absent-object");
        assert!(
            fetch
                .oci_document_projection(&missing_path, &missing_desc, None)
                .await
                .unwrap()
                .is_none()
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn hybrid_oci_document_projection_rejects_tampered_signature_and_digest_mismatch() {
        let config = ImageConfig {
            architecture: "amd64".into(),
            os: "linux".into(),
            os_version: None,
            os_features: Vec::new(),
            variant: None,
            created: None,
            author: None,
            config: None,
            rootfs: RootFs {
                rootfs_type: aos_oci_types::RootFsType::Layers,
                diff_ids: Vec::new(),
            },
            history: Vec::new(),
        };
        let config_bytes = to_canonical_json(&config).unwrap();
        let config_desc = make_descriptor(MediaType::OciImageConfig, &config_bytes);
        let config_path = oci_blob_object_key(config_desc.digest);

        let mut objects = BTreeMap::new();
        objects.insert(
            aos_hub_model::keymap::r2_key("registry/main", &config_path),
            config_bytes,
        );

        // Tampered reply signature must fail closed.
        let (addr, server) =
            spawn_mock_projection_server(objects.clone(), ServerBehavior::TamperSignature, 1).await;
        let (_db, _placement, _binding, fetch) = managed_fetch_fixture(addr).await;
        assert!(
            fetch
                .oci_document_projection(&config_path, &config_desc, None)
                .await
                .is_err()
        );
        server.await.unwrap();

        // Stored bytes mismatching descriptor digest must fail closed.
        let (addr, server) =
            spawn_mock_projection_server(objects.clone(), ServerBehavior::TamperDigestInStore, 1)
                .await;
        let (_db, _placement, _binding, fetch) = managed_fetch_fixture(addr).await;
        assert!(
            fetch
                .oci_document_projection(&config_path, &config_desc, None)
                .await
                .is_err()
        );
        server.await.unwrap();

        // Changed SQL placement version must fail closed even after a valid Worker reply.
        let (addr, server) = spawn_mock_projection_server(objects, ServerBehavior::Normal, 1).await;
        let (db, placement, _binding, fetch) = managed_fetch_fixture(addr).await;
        db.update_surface_placement(
            placement.id,
            &UpdateSurfacePlacementSpec {
                expected_version: placement.resource_version,
                desired_state: "active".into(),
                desired_read_enabled: true,
                read_order: 1,
            },
        )
        .await
        .unwrap();
        assert!(
            fetch
                .oci_document_projection(&config_path, &config_desc, None)
                .await
                .is_err()
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn hybrid_oci_document_projection_refuses_non_managed_binding() {
        let addr: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (_db, _placement, mut binding, mut fetch) = managed_fetch_fixture(addr).await;
        binding.is_instance_default = false;
        binding.kind = "s3".into();
        fetch.binding = binding;

        let config_bytes = b"{\"os\":\"linux\",\"architecture\":\"amd64\",\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[]}}";
        let config_desc = make_descriptor(MediaType::OciImageConfig, config_bytes);
        let config_path = oci_blob_object_key(config_desc.digest);

        let err = fetch
            .oci_document_projection(&config_path, &config_desc, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Managed deployment R2"), "{err:#}");
    }
}
