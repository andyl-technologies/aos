//! Unit tests for REAPI v2 service dispatch and RPC error handling.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use http::Request;
use prost::Message;
use tokio::net::UnixStream;

use crate::grpc::{GrpcCode, encode_frame};
use crate::proto::{
    Digest, ExecuteRequest, GetCapabilitiesRequest, ProtoError, ReadRequest, WaitExecutionRequest,
    WriteRequest,
};
use crate::store::{LocalStore, StoreError};

use super::{ReapiService, map_store_error};

async fn spawn_in_memory_service(
    enable_execution: bool,
) -> (
    tempfile::TempDir,
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = LocalStore::open(dir.path().to_path_buf(), None).expect("open store");
    let service = Arc::new(ReapiService::new(store, enable_execution, 1));
    let (client_io, server_io) = UnixStream::pair().expect("socketpair");

    let server_task = tokio::spawn(async move {
        let mut conn = match h2::server::handshake(server_io).await {
            Ok(conn) => conn,
            Err(_) => return,
        };
        while let Some(Ok((req, respond))) = conn.accept().await {
            let svc = Arc::clone(&service);
            tokio::spawn(async move {
                svc.handle_request(req, respond).await;
            });
        }
    });

    let (client, client_conn) = h2::client::handshake(client_io)
        .await
        .expect("client h2 handshake");
    tokio::spawn(async move {
        let _ = client_conn.await;
    });

    (dir, client, server_task)
}

async fn read_grpc_status(response_fut: h2::client::ResponseFuture) -> (i32, BytesMut) {
    let response = response_fut.await.expect("await response");
    if let Some(status) = response.headers().get("grpc-status") {
        let code = status.to_str().unwrap_or("2").parse::<i32>().unwrap_or(2);
        return (code, BytesMut::new());
    }
    let mut body = response.into_body();
    let mut buf = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("chunk");
        let _ = body.flow_control().release_capacity(chunk.len());
        buf.extend_from_slice(&chunk);
    }
    let trailers = body
        .trailers()
        .await
        .expect("trailers")
        .expect("some trailers");
    let code = trailers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(2);
    (code, buf)
}

async fn call_unary<Req: Message>(
    client: &mut h2::client::SendRequest<Bytes>,
    path: &str,
    req: &Req,
) -> i32 {
    let http_req = Request::builder()
        .method("POST")
        .uri(format!("http://localhost{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("build request");
    let (resp_fut, mut send) = client.send_request(http_req, false).expect("send");
    let frame = encode_frame(req).expect("encode");
    send.send_data(frame, true).expect("send data");
    read_grpc_status(resp_fut).await.0
}

#[test]
fn map_store_error_maps_all_variants_to_expected_grpc_codes() {
    let proto = map_store_error(StoreError::Proto(ProtoError::NegativeSize(-1)));
    assert_eq!(proto.code, GrpcCode::InvalidArgument);

    let mismatch = map_store_error(StoreError::DigestMismatch {
        expected_hash: "a".repeat(64),
        expected_size: 4,
        actual_hash: "b".repeat(64),
        actual_size: 4,
    });
    assert_eq!(mismatch.code, GrpcCode::InvalidArgument);

    let decode_err = Digest::decode(&[0xff_u8][..]).expect_err("invalid protobuf");
    let decode = map_store_error(StoreError::Decode(decode_err));
    assert_eq!(decode.code, GrpcCode::InvalidArgument);

    let io = map_store_error(StoreError::Io(std::io::Error::other("disk full")));
    assert_eq!(io.code, GrpcCode::Internal);
}

#[tokio::test]
async fn unknown_path_wait_execution_and_disabled_execute_return_expected_codes() {
    let (_dir, mut client, server_task) = spawn_in_memory_service(false).await;

    let unknown = call_unary(
        &mut client,
        "/example.UnknownService/Nope",
        &GetCapabilitiesRequest::default(),
    )
    .await;
    assert_eq!(unknown, GrpcCode::Unimplemented as i32);

    let wait = call_unary(
        &mut client,
        "/build.bazel.remote.execution.v2.Execution/WaitExecution",
        &WaitExecutionRequest {
            name: "op/1".to_owned(),
        },
    )
    .await;
    assert_eq!(wait, GrpcCode::NotFound as i32);

    let exec_disabled = call_unary(
        &mut client,
        "/build.bazel.remote.execution.v2.Execution/Execute",
        &ExecuteRequest::default(),
    )
    .await;
    assert_eq!(exec_disabled, GrpcCode::Unimplemented as i32);

    server_task.abort();
}

#[tokio::test]
async fn bytestream_write_error_cases_return_invalid_argument() {
    let (_dir, mut client, server_task) = spawn_in_memory_service(false).await;
    let payload = b"hello world";
    let digest = Digest::of_bytes(payload);
    let valid_resource = format!("uploads/u1/blobs/{}/{}", digest.hash, digest.size_bytes);

    // Missing resource_name on first WriteRequest.
    let code = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Write",
        &WriteRequest {
            resource_name: String::new(),
            write_offset: 0,
            finish_write: true,
            data: payload.to_vec(),
        },
    )
    .await;
    assert_eq!(code, GrpcCode::InvalidArgument as i32);

    // Non-contiguous write_offset.
    let code = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Write",
        &WriteRequest {
            resource_name: valid_resource.clone(),
            write_offset: 3,
            finish_write: true,
            data: payload.to_vec(),
        },
    )
    .await;
    assert_eq!(code, GrpcCode::InvalidArgument as i32);

    // Stream closed without finish_write=true.
    let code = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Write",
        &WriteRequest {
            resource_name: valid_resource.clone(),
            write_offset: 0,
            finish_write: false,
            data: payload.to_vec(),
        },
    )
    .await;
    assert_eq!(code, GrpcCode::InvalidArgument as i32);

    // Digest mismatch on finish.
    let code = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Write",
        &WriteRequest {
            resource_name: valid_resource,
            write_offset: 0,
            finish_write: true,
            data: b"wrong bytes".to_vec(),
        },
    )
    .await;
    assert_eq!(code, GrpcCode::InvalidArgument as i32);

    server_task.abort();
}

#[tokio::test]
async fn bytestream_read_error_cases_return_invalid_argument_and_not_found() {
    let (_dir, mut client, server_task) = spawn_in_memory_service(false).await;
    let payload = b"abcdef";
    let digest = Digest::of_bytes(payload);

    // Upload valid blob first so offset-past-EOF can be exercised.
    let write_code = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Write",
        &WriteRequest {
            resource_name: format!("uploads/u2/blobs/{}/{}", digest.hash, digest.size_bytes),
            write_offset: 0,
            finish_write: true,
            data: payload.to_vec(),
        },
    )
    .await;
    assert_eq!(write_code, GrpcCode::Ok as i32);

    // Malformed resource name.
    let bad_res = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Read",
        &ReadRequest {
            resource_name: "not-a-valid-resource".to_owned(),
            read_offset: 0,
            read_limit: 0,
        },
    )
    .await;
    assert_eq!(bad_res, GrpcCode::InvalidArgument as i32);

    // Negative read_offset / read_limit.
    let neg_offset = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Read",
        &ReadRequest {
            resource_name: format!("blobs/{}/{}", digest.hash, digest.size_bytes),
            read_offset: -1,
            read_limit: 0,
        },
    )
    .await;
    assert_eq!(neg_offset, GrpcCode::InvalidArgument as i32);

    // Missing blob returns NotFound.
    let missing = Digest::of_bytes(b"never-uploaded");
    let not_found = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Read",
        &ReadRequest {
            resource_name: format!("blobs/{}/{}", missing.hash, missing.size_bytes),
            read_offset: 0,
            read_limit: 0,
        },
    )
    .await;
    assert_eq!(not_found, GrpcCode::NotFound as i32);

    // read_offset past EOF returns InvalidArgument.
    let past_eof = call_unary(
        &mut client,
        "/google.bytestream.ByteStream/Read",
        &ReadRequest {
            resource_name: format!("blobs/{}/{}", digest.hash, digest.size_bytes),
            read_offset: digest.size_bytes + 1,
            read_limit: 0,
        },
    )
    .await;
    assert_eq!(past_eof, GrpcCode::InvalidArgument as i32);

    server_task.abort();
}
