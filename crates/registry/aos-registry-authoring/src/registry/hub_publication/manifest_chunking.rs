//! Parent-publication binding and chunked Hub publication manifest registration.

use anyhow::{Context as _, Result};
use aos_hub_client::{
    DeltaPublicationError, HubClient, compute_publication_delta, hub_rpc as HubTopologyMethod,
    hub_types,
};

use super::inventory::MAX_PUBLICATION_OBJECTS;

/// Maximum serialized Connect unary request size accepted by Hub servers.
const MAX_DELTA_REQUEST_BYTES: usize = 8 * 1024 * 1024;

pub(super) async fn bind_publication_parent(
    client: &HubClient,
    request: &mut hub_types::BeginRegistryPublicationRequest,
) -> Result<()> {
    if !request.parent_publication_id.is_empty() {
        return Ok(());
    }
    let publications: hub_types::ListRegistryPublicationsResponse = client
        .call_topology(
            HubTopologyMethod::ListRegistryPublications,
            &hub_types::ListRegistryPublicationsRequest {
                registry: request.registry.clone(),
                state: "ready".into(),
                page_size: 100,
                page_token: String::new(),
            },
        )
        .await?;
    if let Some(existing) = publications
        .publications
        .iter()
        .find(|publication| publication.generation == request.generation)
    {
        request.parent_publication_id = existing.parent_publication_id.clone();
    } else if let Some(current) = publications.publications.first() {
        request.parent_publication_id = current.publication_id.clone();
    }
    Ok(())
}

/// Reserves a Hub publication using O(changed-objects) delta admission when a
/// committed `parent_publication_id` is present, falling back cleanly to
/// bounded chunked manifest upload for initial publications, oversized deltas,
/// or older Hub servers that do not implement `BeginDeltaRegistryPublication`.
///
/// # Errors
///
/// Returns an error for an empty or oversized manifest, inconsistent object
/// identities, a server-reported digest or precondition conflict, or a failed
/// Hub RPC.
pub async fn begin_registry_publication_delta_or_chunked(
    client: &HubClient,
    request: &hub_types::BeginRegistryPublicationRequest,
) -> Result<hub_types::RegistryPublication> {
    anyhow::ensure!(
        !request.objects.is_empty() && request.objects.len() <= MAX_PUBLICATION_OBJECTS,
        "publication manifest requires 1..={MAX_PUBLICATION_OBJECTS} objects"
    );

    if !request.parent_publication_id.is_empty()
        && let Some(publication) = try_begin_registry_publication_delta(client, request).await?
    {
        return Ok(publication);
    }

    begin_registry_publication_chunked(client, request).await
}

async fn try_begin_registry_publication_delta(
    client: &HubClient,
    request: &hub_types::BeginRegistryPublicationRequest,
) -> Result<Option<hub_types::RegistryPublication>> {
    let parent: hub_types::RegistryPublication = client
        .call_topology(
            HubTopologyMethod::GetRegistryPublication,
            &hub_types::GetRegistryPublicationRequest {
                publication_id: request.parent_publication_id.clone(),
            },
        )
        .await?;
    if parent.publication_id != request.parent_publication_id
        || parent.registry != request.registry
        || parent.state != "ready"
        || parent.objects.is_empty()
    {
        return Ok(None);
    }

    let expected_inventory_digest = publication_manifest_digest(&request.objects)?;
    let delta = compute_publication_delta(&parent.objects, &request.objects);
    let delta_request = hub_types::BeginDeltaRegistryPublicationRequest {
        registry: request.registry.clone(),
        generation: request.generation.clone(),
        refs_digest: request.refs_digest.clone(),
        default_commit: request.default_commit.clone(),
        parent_publication_id: request.parent_publication_id.clone(),
        idempotency_key: request.generation.clone(),
        expected_inventory_digest: expected_inventory_digest.clone(),
        added_or_updated_objects: delta.added_or_updated_objects,
        removed_paths: delta.removed_paths,
    };

    // If the delta request body exceeds the Hub unary request limit, fall back
    // to bounded 256-object manifest chunks.
    if serde_json::to_vec(&delta_request)?.len() > MAX_DELTA_REQUEST_BYTES {
        return Ok(None);
    }

    let reply = match client
        .begin_delta_registry_publication(&delta_request)
        .await
    {
        Ok(reply) => reply,
        Err(DeltaPublicationError::Unimplemented(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };

    let mut publication = reply
        .publication
        .context("Hub delta publication response omitted publication metadata")?;
    anyhow::ensure!(
        !publication.publication_id.is_empty()
            && publication.registry == request.registry
            && publication.generation == request.generation
            && publication.manifest_digest == expected_inventory_digest
            && publication.refs_digest == request.refs_digest
            && publication.default_commit == request.default_commit
            && publication.parent_publication_id == request.parent_publication_id
            && reply.total_object_count as usize == request.objects.len()
            && reply.reused_object_count as usize == delta.reused_object_count,
        "Hub delta publication response changed the declared publication metadata or object counts"
    );

    let target_by_path: std::collections::BTreeMap<
        &str,
        &hub_types::RegistryPublicationObjectInput,
    > = request
        .objects
        .iter()
        .map(|object| (object.path.as_str(), object))
        .collect();
    let parent_by_path: std::collections::BTreeMap<&str, &hub_types::RegistryPublicationObject> =
        parent
            .objects
            .iter()
            .map(|object| (object.path.as_str(), object))
            .collect();

    let mut upload_by_path =
        std::collections::BTreeMap::<String, hub_types::RegistryPublicationObject>::new();
    for object in reply.upload_objects {
        let expected = target_by_path
            .get(object.path.as_str())
            .copied()
            .context("Hub delta publication response introduced an undeclared upload object")?;
        anyhow::ensure!(
            object.object_id > 0
                && object.sha256 == expected.sha256
                && object.byte_size == expected.byte_size
                && object.kind == expected.kind
                && object.media_type == expected.media_type
                && upload_by_path.insert(object.path.clone(), object).is_none(),
            "Hub delta publication response returned an inconsistent upload object"
        );
    }

    let mut merged = Vec::with_capacity(request.objects.len());
    let mut seen_ids = std::collections::BTreeSet::new();
    for target in &request.objects {
        let entry = if let Some(upload_obj) = upload_by_path.remove(target.path.as_str()) {
            upload_obj
        } else {
            let parent_obj = parent_by_path
                .get(target.path.as_str())
                .copied()
                .context("Hub delta publication response omitted an unverified new object")?;
            anyhow::ensure!(
                parent_obj.object_id > 0
                    && parent_obj.sha256 == target.sha256
                    && parent_obj.byte_size == target.byte_size
                    && parent_obj.kind == target.kind
                    && parent_obj.media_type == target.media_type,
                "parent object mismatch for reused path '{}'",
                target.path
            );
            hub_types::RegistryPublicationObject {
                object_id: parent_obj.object_id,
                path: target.path.clone(),
                sha256: target.sha256.clone(),
                byte_size: target.byte_size,
                kind: target.kind.clone(),
                media_type: target.media_type.clone(),
                upload_url: String::new(),
                verified: true,
            }
        };
        anyhow::ensure!(
            seen_ids.insert(entry.object_id),
            "Hub delta publication response reused a duplicate object ID"
        );
        merged.push(entry);
    }
    anyhow::ensure!(
        upload_by_path.is_empty() && merged.len() == request.objects.len(),
        "Hub delta publication response inventory reconstruction mismatch"
    );
    publication.objects = merged;
    Ok(Some(publication))
}

/// Reserves a Hub publication through bounded manifest upload chunks.
///
/// # Errors
///
/// Returns an error for an empty or oversized manifest, inconsistent object
/// identities, or a failed Hub manifest-session request.
pub async fn begin_registry_publication_chunked(
    client: &HubClient,
    request: &hub_types::BeginRegistryPublicationRequest,
) -> Result<hub_types::RegistryPublication> {
    const MANIFEST_CHUNK_OBJECTS: usize = 256;

    let mut objects = request.objects.clone();
    objects.sort_by(|left, right| left.path.cmp(&right.path));
    anyhow::ensure!(
        !objects.is_empty() && objects.len() <= MAX_PUBLICATION_OBJECTS,
        "publication manifest requires 1..={MAX_PUBLICATION_OBJECTS} objects"
    );
    let manifest_digest = publication_manifest_digest(&objects)?;
    let mut session: hub_types::RegistryPublicationManifestSession = client
        .call_topology(
            HubTopologyMethod::BeginRegistryPublicationManifest,
            &hub_types::BeginRegistryPublicationManifestRequest {
                registry: request.registry.clone(),
                generation: request.generation.clone(),
                refs_digest: request.refs_digest.clone(),
                default_commit: request.default_commit.clone(),
                parent_publication_id: request.parent_publication_id.clone(),
                manifest_digest,
                object_count: u32::try_from(objects.len())?,
            },
        )
        .await?;
    anyhow::ensure!(
        usize::try_from(session.object_count)? == objects.len(),
        "Hub publication session changed the declared object count"
    );
    let admitted = usize::try_from(session.admitted_object_count)?;
    anyhow::ensure!(
        admitted <= objects.len(),
        "Hub publication session has an invalid continuation cursor"
    );

    for chunk in objects[admitted..].chunks(MANIFEST_CHUNK_OBJECTS) {
        let expected_count = session
            .admitted_object_count
            .checked_add(u32::try_from(chunk.len())?)
            .context("publication manifest progress overflowed")?;
        session = client
            .call_topology(
                HubTopologyMethod::AppendRegistryPublicationManifest,
                &hub_types::AppendRegistryPublicationManifestRequest {
                    publication_id: session.publication_id.clone(),
                    lease_token: session.lease_token.clone(),
                    chunk_index: session.next_chunk_index,
                    chunk_digest: publication_manifest_chunk_digest(chunk)?,
                    objects: chunk.to_vec(),
                },
            )
            .await?;
        anyhow::ensure!(
            session.admitted_object_count == expected_count,
            "Hub publication session did not advance by the appended chunk"
        );
    }
    anyhow::ensure!(
        session.admitted_object_count == session.object_count,
        "Hub publication session remains incomplete"
    );
    client
        .call_topology(
            HubTopologyMethod::SealRegistryPublicationManifest,
            &hub_types::SealRegistryPublicationManifestRequest {
                publication_id: session.publication_id,
                lease_token: session.lease_token,
            },
        )
        .await
}

pub(super) fn publication_manifest_digest(
    objects: &[hub_types::RegistryPublicationObjectInput],
) -> Result<String> {
    use sha2::{Digest as _, Sha256};

    let mut canonical = objects
        .iter()
        .map(|object| {
            (
                &object.path,
                &object.sha256,
                object.byte_size,
                &object.kind,
                &object.media_type,
            )
        })
        .collect::<Vec<_>>();
    canonical.sort();
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&canonical)?)
    ))
}

fn publication_manifest_chunk_digest(
    objects: &[hub_types::RegistryPublicationObjectInput],
) -> Result<String> {
    use sha2::{Digest as _, Sha256};

    let canonical = objects
        .iter()
        .map(|object| {
            (
                &object.path,
                &object.sha256,
                object.byte_size,
                &object.kind,
                &object.media_type,
            )
        })
        .collect::<Vec<_>>();
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&canonical)?)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_http::test_server::{TestHttpServer, TestResponse};
    use std::sync::{Arc, Mutex};

    fn sample_object_input(
        path: &str,
        kind: &str,
        byte_size: i64,
    ) -> hub_types::RegistryPublicationObjectInput {
        hub_types::RegistryPublicationObjectInput {
            path: path.to_string(),
            sha256: format!("{:064x}", path.len()),
            byte_size,
            kind: kind.to_string(),
            media_type: "application/octet-stream".to_string(),
        }
    }

    #[test]
    fn manifest_digest_is_order_independent_and_chunk_digest_is_order_sensitive() {
        let a = sample_object_input("a/file", "immutable", 10);
        let b = sample_object_input("b/file", "immutable", 20);
        let b_modified = sample_object_input("b/file", "immutable", 21);

        let d_ab = publication_manifest_digest(&[a.clone(), b.clone()]).expect("digest ab");
        let d_ba = publication_manifest_digest(&[b.clone(), a.clone()]).expect("digest ba");
        let d_mod = publication_manifest_digest(&[a.clone(), b_modified]).expect("digest modified");
        assert_eq!(d_ab, d_ba);
        assert_eq!(d_ab.len(), 64);
        assert_ne!(d_ab, d_mod);

        let c_ab = publication_manifest_chunk_digest(&[a.clone(), b.clone()]).expect("chunk ab");
        let c_ba = publication_manifest_chunk_digest(&[b, a]).expect("chunk ba");
        assert_eq!(c_ab.len(), 64);
        assert_ne!(c_ab, c_ba);
    }

    async fn spawn_connect_mock<F>(handler: F) -> TestHttpServer
    where
        F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        TestHttpServer::serve_handler(move |req| {
            let body = req.body_text();
            let (status, resp_body) = handler(&req.target, &body);
            TestResponse::status(status, "OK", resp_body)
                .with_header("Content-Type", "application/json")
        })
        .await
        .expect("bind mock")
    }

    #[tokio::test]
    async fn begin_registry_publication_chunked_splits_chunks_and_rejects_empty() {
        let chunks_seen: Arc<Mutex<Vec<(u32, usize, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let chunks_ref = Arc::clone(&chunks_seen);
        let admitted_state = Arc::new(Mutex::new(0_u32));
        let admitted_ref = Arc::clone(&admitted_state);

        let server = spawn_connect_mock(move |path, body| {
            if path.ends_with("/BeginRegistryPublicationManifest") {
                let req: serde_json::Value = serde_json::from_str(body).expect("begin json");
                let object_count = req["objectCount"].as_u64().expect("objectCount") as u32;
                let resp = serde_json::json!({
                    "publicationId": "pub-chunked",
                    "leaseToken": "lease-1",
                    "objectCount": object_count,
                    "admittedObjectCount": 0,
                    "nextChunkIndex": 0
                });
                (200, resp.to_string())
            } else if path.ends_with("/AppendRegistryPublicationManifest") {
                let req: serde_json::Value = serde_json::from_str(body).expect("append json");
                let chunk_index = req["chunkIndex"].as_u64().unwrap_or(0) as u32;
                let objects = req["objects"].as_array().expect("objects array");
                let chunk_digest = req["chunkDigest"].as_str().unwrap_or("").to_string();
                chunks_ref
                    .lock()
                    .expect("lock")
                    .push((chunk_index, objects.len(), chunk_digest));
                let mut admitted = admitted_ref.lock().expect("lock");
                *admitted += objects.len() as u32;
                let resp = serde_json::json!({
                    "publicationId": "pub-chunked",
                    "leaseToken": "lease-1",
                    "objectCount": 300,
                    "admittedObjectCount": *admitted,
                    "nextChunkIndex": chunk_index + 1
                });
                (200, resp.to_string())
            } else if path.ends_with("/SealRegistryPublicationManifest") {
                let resp = serde_json::json!({
                    "publicationId": "pub-chunked",
                    "registry": "acme/main",
                    "generation": "gen-1",
                    "refsDigest": "",
                    "defaultCommit": "",
                    "parentPublicationId": "",
                    "state": "draft",
                    "objects": []
                });
                (200, resp.to_string())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;

        let client = HubClient::connect_anonymous(&server.base_url()).expect("hub client");

        // Empty manifest is rejected before making any network call.
        let empty_req = hub_types::BeginRegistryPublicationRequest {
            registry: "acme/main".to_string(),
            generation: "gen-1".to_string(),
            refs_digest: String::new(),
            default_commit: String::new(),
            parent_publication_id: String::new(),
            objects: Vec::new(),
        };
        assert!(
            begin_registry_publication_chunked(&client, &empty_req)
                .await
                .is_err()
        );

        // 300 objects split cleanly into chunks of 256 and 44.
        let objects: Vec<_> = (0..300)
            .rev()
            .map(|i| sample_object_input(&format!("objects/{i:04}"), "immutable", 8))
            .collect();
        let req = hub_types::BeginRegistryPublicationRequest {
            objects,
            ..empty_req
        };
        let pub_resp = begin_registry_publication_chunked(&client, &req)
            .await
            .expect("chunked publication must succeed");
        assert_eq!(pub_resp.publication_id, "pub-chunked");

        let recorded = chunks_seen.lock().expect("lock").clone();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].0, 0);
        assert_eq!(recorded[0].1, 256);
        assert_eq!(recorded[0].2.len(), 64);
        assert_eq!(recorded[1].0, 1);
        assert_eq!(recorded[1].1, 44);
        assert_eq!(recorded[1].2.len(), 64);
    }

    #[tokio::test]
    async fn bind_publication_parent_preserves_existing_matches_generation_or_binds_latest() {
        let server = spawn_connect_mock(|path, _body| {
            if path.ends_with("/ListRegistryPublications") {
                let resp = serde_json::json!({
                    "publications": [
                        {
                            "publicationId": "pub-latest",
                            "registry": "acme/main",
                            "generation": "gen-2",
                            "refsDigest": "",
                            "defaultCommit": "",
                            "parentPublicationId": "pub-1",
                            "state": "ready",
                            "objects": []
                        },
                        {
                            "publicationId": "pub-1",
                            "registry": "acme/main",
                            "generation": "gen-1",
                            "refsDigest": "",
                            "defaultCommit": "",
                            "parentPublicationId": "pub-0",
                            "state": "ready",
                            "objects": []
                        }
                    ],
                    "nextPageToken": ""
                });
                (200, resp.to_string())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        let client = HubClient::connect_anonymous(&server.base_url()).expect("hub client");

        // Pre-populated parent_publication_id is preserved untouched.
        let mut explicit = hub_types::BeginRegistryPublicationRequest {
            registry: "acme/main".to_string(),
            generation: "gen-3".to_string(),
            refs_digest: String::new(),
            default_commit: String::new(),
            parent_publication_id: "pub-explicit".to_string(),
            objects: Vec::new(),
        };
        bind_publication_parent(&client, &mut explicit)
            .await
            .expect("explicit parent");
        assert_eq!(explicit.parent_publication_id, "pub-explicit");

        // Matching generation inherits that generation's original parent.
        let mut retry_gen = hub_types::BeginRegistryPublicationRequest {
            registry: "acme/main".to_string(),
            generation: "gen-1".to_string(),
            refs_digest: String::new(),
            default_commit: String::new(),
            parent_publication_id: String::new(),
            objects: Vec::new(),
        };
        bind_publication_parent(&client, &mut retry_gen)
            .await
            .expect("matching generation");
        assert_eq!(retry_gen.parent_publication_id, "pub-0");

        // New generation chains onto the latest ready publication.
        let mut next_gen = hub_types::BeginRegistryPublicationRequest {
            registry: "acme/main".to_string(),
            generation: "gen-3".to_string(),
            refs_digest: String::new(),
            default_commit: String::new(),
            parent_publication_id: String::new(),
            objects: Vec::new(),
        };
        bind_publication_parent(&client, &mut next_gen)
            .await
            .expect("new generation");
        assert_eq!(next_gen.parent_publication_id, "pub-latest");
    }

    #[tokio::test]
    async fn begin_delta_or_chunked_sends_only_delta_and_marks_reused_objects_verified() {
        let keep = sample_object_input("objects/aa/keep", "immutable", 10);
        let removed = sample_object_input("objects/bb/removed", "immutable", 20);
        let new_obj = sample_object_input("objects/cc/new", "immutable", 30);
        let head_v1 = sample_object_input("HEAD", "mutable_pointer", 23);
        let head_v2 = hub_types::RegistryPublicationObjectInput {
            sha256: "9".repeat(64),
            byte_size: 24,
            ..head_v1.clone()
        };

        let target_objects = vec![keep.clone(), new_obj.clone(), head_v2.clone()];
        let expected_digest = publication_manifest_digest(&target_objects).unwrap();
        let captured_delta: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let captured_ref = Arc::clone(&captured_delta);

        let keep_clone = keep.clone();
        let removed_clone = removed.clone();
        let head_v1_clone = head_v1.clone();
        let new_obj_clone = new_obj.clone();
        let head_v2_clone = head_v2.clone();
        let digest_clone = expected_digest.clone();

        let server = spawn_connect_mock(move |path, body| {
            if path.ends_with("/GetRegistryPublication") {
                let resp = serde_json::json!({
                    "publicationId": "pub-parent",
                    "registry": "acme/main",
                    "generation": "gen-1",
                    "state": "ready",
                    "objects": [
                        {
                            "objectId": "101",
                            "path": keep_clone.path,
                            "sha256": keep_clone.sha256,
                            "byteSize": keep_clone.byte_size.to_string(),
                            "kind": keep_clone.kind,
                            "mediaType": keep_clone.media_type,
                            "verified": true
                        },
                        {
                            "objectId": "102",
                            "path": removed_clone.path,
                            "sha256": removed_clone.sha256,
                            "byteSize": removed_clone.byte_size.to_string(),
                            "kind": removed_clone.kind,
                            "mediaType": removed_clone.media_type,
                            "verified": true
                        },
                        {
                            "objectId": "103",
                            "path": head_v1_clone.path,
                            "sha256": head_v1_clone.sha256,
                            "byteSize": head_v1_clone.byte_size.to_string(),
                            "kind": head_v1_clone.kind,
                            "mediaType": head_v1_clone.media_type,
                            "verified": true
                        }
                    ]
                });
                (200, resp.to_string())
            } else if path.ends_with("/BeginDeltaRegistryPublication") {
                let req_json: serde_json::Value = serde_json::from_str(body).unwrap();
                *captured_ref.lock().unwrap() = Some(req_json);
                let resp = serde_json::json!({
                    "publication": {
                        "publicationId": "pub-delta-2",
                        "registry": "acme/main",
                        "generation": "gen-2",
                        "manifestDigest": digest_clone,
                        "refsDigest": "r".repeat(64),
                        "defaultCommit": "c".repeat(64),
                        "parentPublicationId": "pub-parent",
                        "state": "preparing"
                    },
                    "reusedObjectCount": 1,
                    "totalObjectCount": 3,
                    "uploadObjects": [
                        {
                            "objectId": "201",
                            "path": new_obj_clone.path,
                            "sha256": new_obj_clone.sha256,
                            "byteSize": new_obj_clone.byte_size.to_string(),
                            "kind": new_obj_clone.kind,
                            "mediaType": new_obj_clone.media_type,
                            "uploadUrl": "https://hub.example/upload/201",
                            "verified": false
                        },
                        {
                            "objectId": "103",
                            "path": head_v2_clone.path,
                            "sha256": head_v2_clone.sha256,
                            "byteSize": head_v2_clone.byte_size.to_string(),
                            "kind": head_v2_clone.kind,
                            "mediaType": head_v2_clone.media_type,
                            "uploadUrl": "https://hub.example/upload/103",
                            "verified": false
                        }
                    ]
                });
                (200, resp.to_string())
            } else {
                panic!("unexpected RPC on delta path: {path}");
            }
        })
        .await;

        let client = HubClient::connect_anonymous(&server.base_url()).unwrap();
        let req = hub_types::BeginRegistryPublicationRequest {
            registry: "acme/main".into(),
            generation: "gen-2".into(),
            refs_digest: "r".repeat(64),
            default_commit: "c".repeat(64),
            parent_publication_id: "pub-parent".into(),
            objects: target_objects,
        };
        let pub_resp = begin_registry_publication_delta_or_chunked(&client, &req)
            .await
            .unwrap();
        assert_eq!(pub_resp.publication_id, "pub-delta-2");
        assert_eq!(pub_resp.objects.len(), 3);

        // Unchanged object is marked verified (skipped during upload); changed objects are unverified.
        let by_path: std::collections::BTreeMap<_, _> = pub_resp
            .objects
            .iter()
            .map(|o| (o.path.as_str(), o))
            .collect();
        assert!(by_path["objects/aa/keep"].verified);
        assert!(!by_path["objects/cc/new"].verified);
        assert!(!by_path["HEAD"].verified);

        let sent = captured_delta.lock().unwrap().clone().unwrap();
        assert_eq!(sent["addedOrUpdatedObjects"].as_array().unwrap().len(), 2);
        assert_eq!(
            sent["removedPaths"],
            serde_json::json!(["objects/bb/removed"])
        );
    }

    #[tokio::test]
    async fn begin_delta_or_chunked_falls_back_to_chunked_on_unimplemented() {
        let keep = sample_object_input("objects/aa/keep", "immutable", 10);
        let head = sample_object_input("HEAD", "mutable_pointer", 23);
        let methods_called: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let methods_ref = Arc::clone(&methods_called);
        let keep_clone = keep.clone();
        let head_clone = head.clone();

        let server = spawn_connect_mock(move |path, _body| {
            methods_ref
                .lock()
                .unwrap()
                .push(path.rsplit('/').next().unwrap_or(path).to_string());
            if path.ends_with("/GetRegistryPublication") {
                let resp = serde_json::json!({
                    "publicationId": "pub-parent",
                    "registry": "acme/main",
                    "generation": "gen-1",
                    "state": "ready",
                    "objects": [{
                        "objectId": "101",
                        "path": keep_clone.path,
                        "sha256": keep_clone.sha256,
                        "byteSize": keep_clone.byte_size.to_string(),
                        "kind": keep_clone.kind,
                        "mediaType": keep_clone.media_type,
                        "verified": true
                    }]
                });
                (200, resp.to_string())
            } else if path.ends_with("/BeginDeltaRegistryPublication") {
                (
                    501,
                    serde_json::json!({"code": "unimplemented", "message": "not implemented"})
                        .to_string(),
                )
            } else if path.ends_with("/BeginRegistryPublicationManifest") {
                (
                    200,
                    serde_json::json!({
                        "publicationId": "pub-fallback",
                        "leaseToken": "lease-fb",
                        "objectCount": 2,
                        "admittedObjectCount": 0,
                        "nextChunkIndex": 0
                    })
                    .to_string(),
                )
            } else if path.ends_with("/AppendRegistryPublicationManifest") {
                (
                    200,
                    serde_json::json!({
                        "publicationId": "pub-fallback",
                        "leaseToken": "lease-fb",
                        "objectCount": 2,
                        "admittedObjectCount": 2,
                        "nextChunkIndex": 1
                    })
                    .to_string(),
                )
            } else if path.ends_with("/SealRegistryPublicationManifest") {
                (
                    200,
                    serde_json::json!({
                        "publicationId": "pub-fallback",
                        "registry": "acme/main",
                        "generation": "gen-2",
                        "parentPublicationId": "pub-parent",
                        "state": "preparing",
                        "objects": [
                            {
                                "objectId": "101",
                                "path": keep_clone.path,
                                "sha256": keep_clone.sha256,
                                "byteSize": keep_clone.byte_size.to_string(),
                                "kind": keep_clone.kind,
                                "mediaType": keep_clone.media_type,
                                "verified": true
                            },
                            {
                                "objectId": "102",
                                "path": head_clone.path,
                                "sha256": head_clone.sha256,
                                "byteSize": head_clone.byte_size.to_string(),
                                "kind": head_clone.kind,
                                "mediaType": head_clone.media_type,
                                "verified": false
                            }
                        ]
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        })
        .await;

        let client = HubClient::connect_anonymous(&server.base_url()).unwrap();
        let req = hub_types::BeginRegistryPublicationRequest {
            registry: "acme/main".into(),
            generation: "gen-2".into(),
            refs_digest: "r".repeat(64),
            default_commit: "c".repeat(64),
            parent_publication_id: "pub-parent".into(),
            objects: vec![keep, head],
        };
        let pub_resp = begin_registry_publication_delta_or_chunked(&client, &req)
            .await
            .unwrap();
        assert_eq!(pub_resp.publication_id, "pub-fallback");
        assert_eq!(
            *methods_called.lock().unwrap(),
            vec![
                "GetRegistryPublication",
                "BeginDeltaRegistryPublication",
                "BeginRegistryPublicationManifest",
                "AppendRegistryPublicationManifest",
                "SealRegistryPublicationManifest",
            ]
        );
    }
}
