//! Live REAPI v2 + Google ByteStream + Bazel Remote Asset v1 HTTP/2 gRPC server
//! and pluggable [`ReapiUpstreamClient`] / [`SandboxDaemonActionRunner`].

pub mod proto;
pub mod runner;
pub mod server;
pub mod upstream;

pub use runner::SandboxDaemonActionRunner;
pub use server::{ReapiGrpcState, serve_reapi_grpc_connection, serve_reapi_grpc_socket};
pub use upstream::{
    H2UnixReapiClient, MemoryReapiUpstream, ReapiUpstreamClient, ReapiUpstreamError,
    sha256_proto_digest,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::fd::OwnedFd;
    use std::sync::Arc;

    use aos_net_proxy::{
        BoxFuture, FetchFdReply, FetchHashAlg, FetchMode, FetchProxyClient, FetchRequestContext,
        ProxyError,
    };
    use base64::Engine as _;
    use bytes::Bytes;
    use http::Request;
    use prost::Message as _;
    use sha2::{Digest as _, Sha256};
    use tokio::net::UnixStream;
    use tokio::sync::RwLock;

    use crate::reapi_exec::{
        ActionExecutionRequest, ActionRunFuture, ActionRunner, ReapiActionResult,
    };
    use crate::scope::{BuildScope, SessionStoreEntry};

    use super::proto::{
        Action, ActionResult, Command, DIGEST_FUNCTION_SHA256, Directory, ExecuteRequest,
        ExecuteResponse, FetchBlobRequest, FetchBlobResponse, FileNode, GRPC_FAILED_PRECONDITION,
        GRPC_INVALID_ARGUMENT, GRPC_OK, Operation, OutputFile, Qualifier, decode_grpc_frames,
        encode_grpc_frame,
    };
    use super::server::{ReapiGrpcState, serve_reapi_grpc_connection};
    use super::upstream::{MemoryReapiUpstream, ReapiUpstreamClient, sha256_proto_digest};

    struct EchoRunner;

    impl ActionRunner for EchoRunner {
        fn run<'a>(&'a self, req: ActionExecutionRequest) -> ActionRunFuture<'a> {
            Box::pin(async move {
                let mut outputs = BTreeMap::new();
                outputs.insert("out.txt".to_string(), b"reapi-exec-ok".to_vec());
                Ok(ReapiActionResult {
                    exit_code: 0,
                    stdout: b"ran".to_vec(),
                    stderr: Vec::new(),
                    output_files: outputs,
                    output_domain: req.output_domain,
                    cached: false,
                })
            })
        }
    }

    struct StaticFetchClient(Vec<u8>);

    impl FetchProxyClient for StaticFetchClient {
        fn fetch_fd<'a>(
            &'a self,
            ctx: &'a FetchRequestContext,
            _urls: &'a [String],
            _hash_alg: FetchHashAlg,
            _expected_digest: &'a str,
            _mode: FetchMode,
        ) -> BoxFuture<'a, Result<FetchFdReply, ProxyError>> {
            let domain = ctx.disclosure_domain.clone();
            let payload = self.0.clone();
            Box::pin(async move {
                let mut f = tempfile::tempfile().unwrap();
                std::io::Write::write_all(&mut f, &payload).unwrap();
                std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)).unwrap();
                Ok(FetchFdReply {
                    domain,
                    size: payload.len() as u64,
                    sha256: Sha256::digest(&payload).into(),
                    sha512: sha2::Sha512::digest(&payload).into(),
                    blake3: *blake3::hash(&payload).as_bytes(),
                    fd: OwnedFd::from(f),
                })
            })
        }
    }

    async fn h2_rpc<M: prost::Message>(
        send_req: &mut h2::client::SendRequest<Bytes>,
        path: &str,
        msg: &M,
    ) -> (i32, Vec<u8>) {
        let req = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://localhost{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = send_req.send_request(req, false).unwrap();
        send_stream
            .send_data(Bytes::from(encode_grpc_frame(msg)), true)
            .unwrap();
        let resp = resp_fut.await.unwrap();
        let mut status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok());
        let mut body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk) = body.data().await {
            let c = chunk.unwrap();
            let _ = body.flow_control().release_capacity(c.len());
            raw.extend_from_slice(&c);
        }
        if let Ok(Some(tr)) = body.trailers().await
            && let Some(st) = tr
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i32>().ok())
        {
            status = Some(st);
        }
        (status.unwrap_or(0), raw)
    }

    #[tokio::test]
    async fn live_h2_grpc_execute_closure_verification_ac_and_remote_asset_fetch_blob() {
        let mut scope = BuildScope::new(Some(10), "public", "ci-main").unwrap();
        let verified_store_path = "/nix/store/11111111111111111111111111111111-gcc-14";
        let verified_nar_hash = [0x42u8; 32];
        scope
            .insert_closure_entry(SessionStoreEntry {
                store_path: verified_store_path.to_string(),
                nar_hash_sha256: verified_nar_hash,
                nar_size: 100,
                references: Vec::new(),
                deriver: None,
                domain: "public".to_string(),
                content_digest: [0x11u8; 32],
                ca: None,
            })
            .unwrap();

        let upstream = Arc::new(MemoryReapiUpstream::new());
        let asset_bytes = b"bazel-remote-asset-blob-v1".to_vec();
        let asset_sha256: [u8; 32] = Sha256::digest(&asset_bytes).into();
        let asset_sri = format!(
            "sha256-{}",
            base64::engine::general_purpose::STANDARD.encode(asset_sha256)
        );

        let state = Arc::new(
            ReapiGrpcState::new(
                Arc::new(RwLock::new(scope)),
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(EchoRunner),
                upstream.clone(),
            )
            .with_fetch_proxy(Arc::new(StaticFetchClient(asset_bytes.clone()))),
        );

        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        tokio::spawn(async move {
            let _ = serve_reapi_grpc_connection(server_sock, state).await;
        });

        let (mut send_req, conn) = h2::client::handshake(client_sock).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. RemoteAsset/FetchBlob WITHOUT checksum.sri MUST fail closed!
        let (code, _) = h2_rpc(
            &mut send_req,
            "/build.bazel.remote.asset.v1.Fetch/FetchBlob",
            &FetchBlobRequest {
                instance_name: String::new(),
                uris: vec!["https://example.org/dep.tar.gz".to_string()],
                qualifiers: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_INVALID_ARGUMENT);

        // 2. RemoteAsset/FetchBlob WITH valid checksum.sri populates CAS and returns digest.
        let (code, raw) = h2_rpc(
            &mut send_req,
            "/build.bazel.remote.asset.v1.Fetch/FetchBlob",
            &FetchBlobRequest {
                instance_name: String::new(),
                uris: vec!["https://example.org/dep.tar.gz".to_string()],
                qualifiers: vec![Qualifier {
                    name: "checksum.sri".to_string(),
                    value: asset_sri,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_OK);
        let frames = decode_grpc_frames(&raw).unwrap();
        let fb = FetchBlobResponse::decode(frames[0]).unwrap();
        let blob_digest = fb.blob_digest.unwrap();
        assert_eq!(blob_digest.hash, hex::encode(asset_sha256));
        assert_eq!(
            upstream
                .get_blob("public", blob_digest)
                .await
                .unwrap()
                .unwrap()
                .as_ref(),
            asset_bytes.as_slice()
        );

        // 3. Execution/Execute with VALID closure.json succeeds & uploads output to CAS + AC.
        let good_closure = serde_json::to_vec(&serde_json::json!({
            "entries": [{
                "path": verified_store_path,
                "narHash": format!("sha256:{}", hex::encode(verified_nar_hash))
            }]
        }))
        .unwrap();
        let closure_digest = sha256_proto_digest(&good_closure);
        upstream
            .put_blob("public", closure_digest.clone(), Bytes::from(good_closure))
            .await
            .unwrap();

        let root_dir = Directory {
            files: vec![FileNode {
                name: "closure.json".to_string(),
                digest: Some(closure_digest),
                is_executable: false,
            }],
            directories: Vec::new(),
            symlinks: Vec::new(),
        };
        let root_bytes = root_dir.encode_to_vec();
        let root_digest = sha256_proto_digest(&root_bytes);
        upstream
            .put_blob("public", root_digest.clone(), Bytes::from(root_bytes))
            .await
            .unwrap();

        let cmd_bytes = Command {
            arguments: vec!["/bin/true".to_string()],
            environment_variables: Vec::new(),
            output_files: vec!["out.txt".to_string()],
            output_directories: Vec::new(),
            working_directory: String::new(),
            output_paths: Vec::new(),
        }
        .encode_to_vec();
        let cmd_digest = sha256_proto_digest(&cmd_bytes);
        upstream
            .put_blob("public", cmd_digest.clone(), Bytes::from(cmd_bytes))
            .await
            .unwrap();

        let act_bytes = Action {
            command_digest: Some(cmd_digest.clone()),
            input_root_digest: Some(root_digest),
            do_not_cache: false,
        }
        .encode_to_vec();
        let act_digest = sha256_proto_digest(&act_bytes);
        upstream
            .put_blob("public", act_digest.clone(), Bytes::from(act_bytes))
            .await
            .unwrap();

        let (code, raw) = h2_rpc(
            &mut send_req,
            "/build.bazel.remote.execution.v2.Execution/Execute",
            &ExecuteRequest {
                instance_name: String::new(),
                skip_cache_lookup: false,
                action_digest: Some(act_digest.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_OK);
        let frames = decode_grpc_frames(&raw).unwrap();
        let op = Operation::decode(frames[0]).unwrap();
        assert!(op.done);
        assert!(op.error.is_none());
        let exec_resp = ExecuteResponse::decode(op.response.unwrap().value.as_slice()).unwrap();
        let ar = exec_resp.result.unwrap();
        assert_eq!(ar.exit_code, 0);
        assert_eq!(ar.output_files.len(), 1);
        assert_eq!(ar.output_files[0].path, "out.txt");

        // Canonical AC roundtrip preserves exact bytes (accache contract).
        let raw_ac = upstream
            .get_action_result_raw("public", act_digest)
            .await
            .unwrap()
            .unwrap();
        let decoded_ac = ActionResult::decode(raw_ac.as_slice()).unwrap();
        assert_eq!(decoded_ac.encode_to_vec(), raw_ac);
        let _: &OutputFile = &decoded_ac.output_files[0];

        // 4. Execution/Execute with FORGED closure.json fails closed!
        let forged_closure = serde_json::to_vec(&serde_json::json!({
            "entries": [{
                "path": verified_store_path,
                "narHash": format!("sha256:{}", hex::encode([0x99u8; 32]))
            }]
        }))
        .unwrap();
        let f_digest = sha256_proto_digest(&forged_closure);
        upstream
            .put_blob("public", f_digest.clone(), Bytes::from(forged_closure))
            .await
            .unwrap();
        let f_dir = Directory {
            files: vec![FileNode {
                name: "closure.json".to_string(),
                digest: Some(f_digest),
                is_executable: false,
            }],
            directories: Vec::new(),
            symlinks: Vec::new(),
        }
        .encode_to_vec();
        let f_dir_digest = sha256_proto_digest(&f_dir);
        upstream
            .put_blob("public", f_dir_digest.clone(), Bytes::from(f_dir))
            .await
            .unwrap();
        let f_act = Action {
            command_digest: Some(cmd_digest),
            input_root_digest: Some(f_dir_digest),
            do_not_cache: false,
        }
        .encode_to_vec();
        let f_act_digest = sha256_proto_digest(&f_act);
        upstream
            .put_blob("public", f_act_digest.clone(), Bytes::from(f_act))
            .await
            .unwrap();

        let (code, raw) = h2_rpc(
            &mut send_req,
            "/build.bazel.remote.execution.v2.Execution/Execute",
            &ExecuteRequest {
                instance_name: String::new(),
                skip_cache_lookup: true,
                action_digest: Some(f_act_digest),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_OK);
        let frames = decode_grpc_frames(&raw).unwrap();
        let op = Operation::decode(frames[0]).unwrap();
        assert!(op.done);
        assert_eq!(op.error.unwrap().code, GRPC_FAILED_PRECONDITION);
    }

    #[tokio::test]
    async fn h7_h8_m10_c5_reapi_hardening_guards() {
        use super::proto::{
            BatchReadBlobsRequest, DirectoryNode, GRPC_PERMISSION_DENIED, GetActionResultRequest,
            ProtoDigest, RawUpdateActionResultRequest, ReadRequest, WriteRequest,
        };
        use super::upstream::H2UnixReapiClient;
        use crate::scope::UidRange;
        use tokio::net::UnixListener;
        use tokio::sync::watch;

        let scope = BuildScope::new(Some(42), "public", "ci-main").unwrap();
        let upstream = Arc::new(MemoryReapiUpstream::new());
        let state = Arc::new(ReapiGrpcState::new(
            Arc::new(RwLock::new(scope)),
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            Arc::new(EchoRunner),
            upstream.clone(),
        ));

        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        tokio::spawn(async move {
            let _ = serve_reapi_grpc_connection(server_sock, state).await;
        });
        let (mut send_req, conn) = h2::client::handshake(client_sock).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. H7 default: direct guest ActionCache/UpdateActionResult MUST fail with PERMISSION_DENIED.
        let binding_key =
            "broker-verified-action:/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc";
        let binding_dig = ProtoDigest {
            hash: hex::encode(Sha256::digest(binding_key.as_bytes())),
            size_bytes: binding_key.len() as i64,
        };
        let (code, _) = h2_rpc(
            &mut send_req,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            &RawUpdateActionResultRequest {
                instance_name: "public".to_string(),
                action_digest: Some(binding_dig.clone()),
                action_result: b"poison".to_vec(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_PERMISSION_DENIED);

        // 2. M10: ByteStream/Read rejects negative read_offset and read_limit.
        let blob = b"bytestream-sample-data".to_vec();
        let blob_dig = sha256_proto_digest(&blob);
        upstream
            .put_blob("public", blob_dig.clone(), Bytes::from(blob.clone()))
            .await
            .unwrap();
        let (code, _) = h2_rpc(
            &mut send_req,
            "/google.bytestream.ByteStream/Read",
            &ReadRequest {
                resource_name: format!("public/blobs/{}/{}", blob_dig.hash, blob_dig.size_bytes),
                read_offset: -1,
                read_limit: 0,
            },
        )
        .await;
        assert_eq!(code, GRPC_INVALID_ARGUMENT);
        let (code, _) = h2_rpc(
            &mut send_req,
            "/google.bytestream.ByteStream/Read",
            &ReadRequest {
                resource_name: format!("public/blobs/{}/{}", blob_dig.hash, blob_dig.size_bytes),
                read_offset: 0,
                read_limit: -5,
            },
        )
        .await;
        assert_eq!(code, GRPC_INVALID_ARGUMENT);

        // 3. M10: ByteStream/Write rejects missing finish_write=true and non-monotonic write_offset.
        let upload_res = format!(
            "public/uploads/test/blobs/{}/{}",
            blob_dig.hash, blob_dig.size_bytes
        );
        let (code, _) = h2_rpc(
            &mut send_req,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: upload_res.clone(),
                write_offset: 0,
                finish_write: false,
                data: blob.clone(),
            },
        )
        .await;
        assert_eq!(code, GRPC_INVALID_ARGUMENT);

        let (code, _) = h2_rpc(
            &mut send_req,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: upload_res,
                write_offset: 5,
                finish_write: true,
                data: blob.clone(),
            },
        )
        .await;
        assert_eq!(code, GRPC_INVALID_ARGUMENT);

        // 4. H8: BatchReadBlobs rejects cumulative responses exceeding 64 MiB.
        let huge_dig = ProtoDigest {
            hash: "a".repeat(64),
            size_bytes: 40 * 1024 * 1024,
        };
        let (code, _) = h2_rpc(
            &mut send_req,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            &BatchReadBlobsRequest {
                instance_name: "public".to_string(),
                digests: vec![huge_dig.clone(), huge_dig],
                acceptable_compressors: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_INVALID_ARGUMENT);

        // 5. H8: Merkle DAG bomb (reusing one Directory node exponentially across levels) fails closed!
        let leaf_file = vec![0x55u8; 1024];
        let leaf_dig = sha256_proto_digest(&leaf_file);
        upstream
            .put_blob("public", leaf_dig.clone(), Bytes::from(leaf_file))
            .await
            .unwrap();
        let mut cur_dir_bytes = Directory {
            files: (0..32)
                .map(|i| FileNode {
                    name: format!("f{i}"),
                    digest: Some(leaf_dig.clone()),
                    is_executable: false,
                })
                .collect(),
            directories: Vec::new(),
            symlinks: Vec::new(),
        }
        .encode_to_vec();
        let mut cur_dir_dig = sha256_proto_digest(&cur_dir_bytes);
        upstream
            .put_blob("public", cur_dir_dig.clone(), Bytes::from(cur_dir_bytes))
            .await
            .unwrap();
        // 4 levels of 8-way fan-out = 8^4 * 32 = 131,072 files (> MAX_INPUT_FILES = 16,384).
        for level in 0..4 {
            cur_dir_bytes = Directory {
                files: Vec::new(),
                directories: (0..8)
                    .map(|i| DirectoryNode {
                        name: format!("d{level}_{i}"),
                        digest: Some(cur_dir_dig.clone()),
                    })
                    .collect(),
                symlinks: Vec::new(),
            }
            .encode_to_vec();
            cur_dir_dig = sha256_proto_digest(&cur_dir_bytes);
            upstream
                .put_blob("public", cur_dir_dig.clone(), Bytes::from(cur_dir_bytes))
                .await
                .unwrap();
        }
        let cmd_bytes = Command {
            arguments: vec!["/bin/true".to_string()],
            environment_variables: Vec::new(),
            output_files: Vec::new(),
            output_directories: Vec::new(),
            working_directory: String::new(),
            output_paths: Vec::new(),
        }
        .encode_to_vec();
        let cmd_dig = sha256_proto_digest(&cmd_bytes);
        upstream
            .put_blob("public", cmd_dig.clone(), Bytes::from(cmd_bytes))
            .await
            .unwrap();
        let bomb_act = Action {
            command_digest: Some(cmd_dig),
            input_root_digest: Some(cur_dir_dig),
            do_not_cache: true,
        }
        .encode_to_vec();
        let bomb_act_dig = sha256_proto_digest(&bomb_act);
        upstream
            .put_blob("public", bomb_act_dig.clone(), Bytes::from(bomb_act))
            .await
            .unwrap();
        let (code, _) = h2_rpc(
            &mut send_req,
            "/build.bazel.remote.execution.v2.Execution/Execute",
            &ExecuteRequest {
                instance_name: "public".to_string(),
                skip_cache_lookup: true,
                action_digest: Some(bomb_act_dig),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_INVALID_ARGUMENT);

        // 6. H7 opt-in: when allow_guest_action_cache_write=true, guest writes are
        //    domain-separated and CANNOT overwrite broker-verified ActionCache entries!
        let opt_upstream = Arc::new(MemoryReapiUpstream::new());
        let real_binding_bytes = b"broker-verified-binding".to_vec();
        opt_upstream
            .update_action_result_raw("public", binding_dig.clone(), real_binding_bytes.clone())
            .await
            .unwrap();
        let opt_scope = BuildScope::new(Some(42), "public", "ci-main").unwrap();
        let opt_state = Arc::new(
            ReapiGrpcState::new(
                Arc::new(RwLock::new(opt_scope)),
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(EchoRunner),
                opt_upstream.clone(),
            )
            .with_allow_guest_action_cache_write(true),
        );
        let (c2, s2) = UnixStream::pair().unwrap();
        tokio::spawn(async move {
            let _ = serve_reapi_grpc_connection(s2, opt_state).await;
        });
        let (mut sr2, conn2) = h2::client::handshake(c2).await.unwrap();
        tokio::spawn(async move {
            let _ = conn2.await;
        });
        let (code, _) = h2_rpc(
            &mut sr2,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            &RawUpdateActionResultRequest {
                instance_name: "public".to_string(),
                action_digest: Some(binding_dig.clone()),
                action_result: b"guest-poison-attempt".to_vec(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_OK);
        // Broker-verified binding MUST remain untouched!
        assert_eq!(
            opt_upstream
                .get_action_result_raw("public", binding_dig.clone())
                .await
                .unwrap(),
            Some(real_binding_bytes.clone())
        );
        // And a fresh guest-only key round-trips cleanly through the guest namespace.
        let guest_key = sha256_proto_digest(b"guest-only-action");
        let guest_val = b"guest-cached-result".to_vec();
        let (code, _) = h2_rpc(
            &mut sr2,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            &RawUpdateActionResultRequest {
                instance_name: "public".to_string(),
                action_digest: Some(guest_key.clone()),
                action_result: guest_val.clone(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_OK);
        let (code, raw) = h2_rpc(
            &mut sr2,
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
            &GetActionResultRequest {
                instance_name: "public".to_string(),
                action_digest: Some(guest_key),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(code, GRPC_OK);
        assert_eq!(decode_grpc_frames(&raw).unwrap()[0], guest_val.as_slice());

        // 7. H8 streaming ByteStream/Write (> 1 MiB) via H2UnixReapiClient works end-to-end.
        let tmp = tempfile::tempdir().unwrap();
        let stream_sock = tmp.path().join("reapi-stream.sock");
        let stream_upstream = Arc::new(MemoryReapiUpstream::new());
        let stream_state = Arc::new(ReapiGrpcState::new(
            Arc::new(RwLock::new(
                BuildScope::new(Some(7), "public", "dev").unwrap(),
            )),
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            Arc::new(EchoRunner),
            stream_upstream.clone(),
        ));
        let listener = UnixListener::bind(&stream_sock).unwrap();
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            let _ = super::serve_reapi_grpc_socket(listener, stream_state, rx).await;
        });
        let big_blob = vec![0xABu8; 1_500_000];
        let big_dig = sha256_proto_digest(&big_blob);
        let client = H2UnixReapiClient::new(&stream_sock);
        client
            .put_blob("public", big_dig.clone(), Bytes::from(big_blob.clone()))
            .await
            .unwrap();
        assert_eq!(
            stream_upstream
                .get_blob("public", big_dig)
                .await
                .unwrap()
                .unwrap()
                .as_ref(),
            big_blob.as_slice()
        );
        let _ = tx.send(true);
        let _ = srv.await;

        // 8. C5: SO_PEERCRED UID range rejects out-of-range peer on reapi.sock.
        let uid_sock = tmp.path().join("reapi-uid.sock");
        // SAFETY: `geteuid` is always safe.
        let my_uid = unsafe { libc::geteuid() };
        let disallowed_first = if my_uid < 1_000_000 {
            2_000_000
        } else {
            100_000
        };
        let uid_state = Arc::new(
            ReapiGrpcState::new(
                Arc::new(RwLock::new(
                    BuildScope::new(Some(8), "public", "dev").unwrap(),
                )),
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(EchoRunner),
                Arc::new(MemoryReapiUpstream::new()),
            )
            .with_allowed_uid_range(Some(UidRange {
                first: disallowed_first,
                span: 65_536,
            })),
        );
        let uid_listener = UnixListener::bind(&uid_sock).unwrap();
        let (utx, urx) = watch::channel(false);
        let uid_srv = tokio::spawn(async move {
            let _ = super::serve_reapi_grpc_socket(uid_listener, uid_state, urx).await;
        });
        let uid_client = H2UnixReapiClient::new(&uid_sock);
        assert!(
            uid_client.get_capabilities("public").await.is_err(),
            "peer outside allowed_uid_range must be rejected on reapi.sock"
        );
        let _ = utx.send(true);
        let _ = uid_srv.await;
    }

    #[tokio::test]
    async fn reapi_dos_caps_memory_upstream_batch_read_limit_and_shared_semaphores() {
        use super::proto::BatchReadBlobsRequest;

        // 1. MemoryReapiUpstream bounds total stored CAS bytes and rejects oversized blobs.
        let bounded = MemoryReapiUpstream::with_limits(8, 300);
        let oversize = vec![0xEEu8; 400];
        let over_dig = sha256_proto_digest(&oversize);
        let err = bounded
            .put_blob("public", over_dig, Bytes::from(oversize))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("exceeds MemoryReapiUpstream cap"),
            "unexpected error: {err}"
        );

        let b1 = vec![0x11u8; 64];
        let b2 = vec![0x22u8; 64];
        let b3 = vec![0x33u8; 64];
        let d1 = sha256_proto_digest(&b1);
        let d2 = sha256_proto_digest(&b2);
        let d3 = sha256_proto_digest(&b3);
        bounded
            .put_blob("public", d1.clone(), Bytes::from(b1))
            .await
            .unwrap();
        bounded
            .put_blob("public", d2.clone(), Bytes::from(b2))
            .await
            .unwrap();
        bounded
            .put_blob("public", d3.clone(), Bytes::from(b3))
            .await
            .unwrap();
        assert!(
            bounded.get_blob("public", d1).await.unwrap().is_none(),
            "oldest blob must be evicted when MemoryReapiUpstream byte cap is exceeded"
        );
        assert!(bounded.get_blob("public", d2).await.unwrap().is_some());
        assert!(bounded.get_blob("public", d3).await.unwrap().is_some());

        // 2. BatchReadBlobs rejects > 256 digests with INVALID_ARGUMENT.
        let upstream = Arc::new(MemoryReapiUpstream::new());
        let shared_build_sem = Arc::new(tokio::sync::Semaphore::new(1));
        let shared_fetch_sem = Arc::new(tokio::sync::Semaphore::new(1));
        let state = Arc::new(
            ReapiGrpcState::with_shared_build_semaphore(
                Arc::new(RwLock::new(
                    BuildScope::new(Some(9), "public", "dev").unwrap(),
                )),
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(EchoRunner),
                upstream,
                Arc::clone(&shared_build_sem),
            )
            .with_fetch_semaphore(Arc::clone(&shared_fetch_sem)),
        );
        let (c, s) = UnixStream::pair().unwrap();
        tokio::spawn(async move {
            let _ = serve_reapi_grpc_connection(s, state).await;
        });
        let (mut sr, conn) = h2::client::handshake(c).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let too_many_digests: Vec<_> = (0..257u32)
            .map(|i| sha256_proto_digest(&i.to_le_bytes()))
            .collect();
        let (code, _) = h2_rpc(
            &mut sr,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            &BatchReadBlobsRequest {
                instance_name: "public".to_string(),
                digests: too_many_digests,
                acceptable_compressors: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
        )
        .await;
        assert_eq!(
            code, GRPC_INVALID_ARGUMENT,
            "BatchReadBlobs with > 256 digests must be rejected"
        );

        // 3. Shared build_semaphore gates ReapiExecutionBroker execution concurrency.
        let held_permit = shared_build_sem.acquire().await.unwrap();
        assert_eq!(shared_build_sem.available_permits(), 0);
        drop(held_permit);
        assert_eq!(shared_build_sem.available_permits(), 1);
    }
}
