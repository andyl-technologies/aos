//! Parent-publication binding and chunked Hub publication manifest registration.

use anyhow::{Context as _, Result};
use aos_hub_client::{HubClient, hub_rpc as HubTopologyMethod, hub_types};

use super::inventory::MAX_PUBLICATION_OBJECTS;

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
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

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

    async fn spawn_connect_mock<F>(handler: F) -> String
    where
        F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0_u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]);
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let content_len: usize = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() - header_end < content_len {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]);
                    let (status, resp_body) = handler(&path, &body);
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        format!("http://{addr}")
    }

    #[tokio::test]
    async fn begin_registry_publication_chunked_splits_chunks_and_rejects_empty() {
        let chunks_seen: Arc<Mutex<Vec<(u32, usize, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let chunks_ref = Arc::clone(&chunks_seen);
        let admitted_state = Arc::new(Mutex::new(0_u32));
        let admitted_ref = Arc::clone(&admitted_state);

        let base = spawn_connect_mock(move |path, body| {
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

        let client = HubClient::connect_anonymous(&base).expect("hub client");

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
        let base = spawn_connect_mock(|path, _body| {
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
        let client = HubClient::connect_anonymous(&base).expect("hub client");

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
}
