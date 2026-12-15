//! Live Unix-socketpair integration tests for CBOR framing, `SCM_RIGHTS` fd
//! passing, and `SO_PEERCRED` UID enforcement.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::file_id;
use terrane_host_ipc::{
    CacheRequest, CacheResponse, IpcError, IpcErrorCode, MAX_IPC_FRAME, RecoveredEntry,
    SealerRequest, SealerResponse, peer_credentials, recv_cache_request, recv_cache_response,
    recv_sealer_request, recv_sealer_response, send_cache_request, send_cache_response, send_frame,
    send_sealer_request, send_sealer_response, verify_peer_uid,
};

#[test]
fn peercred_enforces_matching_uid_and_rejects_mismatch() {
    let (client, server) =
        UnixStream::pair().unwrap_or_else(|err| panic!("socketpair failed: {err}"));
    let creds = peer_credentials(server.as_fd())
        .unwrap_or_else(|err| panic!("peer_credentials failed: {err}"));

    let verified = verify_peer_uid(&server, creds.uid)
        .unwrap_or_else(|err| panic!("verify_peer_uid matching failed: {err}"));
    assert_eq!(verified.uid, creds.uid);

    let wrong_uid = creds.uid.wrapping_add(1);
    let err = verify_peer_uid(&server, wrong_uid);
    assert!(matches!(
        err,
        Err(IpcError::UnauthorizedPeerUid { expected, actual })
            if expected == wrong_uid && actual == creds.uid
    ));
    drop(client);
}

#[test]
fn sealer_ipc_round_trips_scm_rights_fd_and_all_verbs() {
    let (client, server) =
        UnixStream::pair().unwrap_or_else(|err| panic!("socketpair failed: {err}"));

    let payload = b"terrane-sealed-payload-bytes";
    let mut temp = tempfile::tempfile().unwrap_or_else(|err| panic!("tempfile: {err}"));
    temp.write_all(payload)
        .unwrap_or_else(|err| panic!("write temp: {err}"));
    temp.seek(SeekFrom::Start(0))
        .unwrap_or_else(|err| panic!("seek temp: {err}"));

    let claim_id = file_id(payload);
    let req = SealerRequest::Seal {
        claim_id,
        claim_len: payload.len() as u64,
    };

    send_sealer_request(client.as_fd(), &req, Some(temp.as_fd()))
        .unwrap_or_else(|err| panic!("send seal request: {err}"));
    let (decoded_req, received_fd) = recv_sealer_request(server.as_fd())
        .unwrap_or_else(|err| panic!("recv seal request: {err}"));
    assert_eq!(decoded_req, req);

    let mut received_file = File::from(received_fd.unwrap_or_else(|| panic!("expected fd")));
    let mut read_back = Vec::new();
    received_file
        .read_to_end(&mut read_back)
        .unwrap_or_else(|err| panic!("read passed fd: {err}"));
    assert_eq!(read_back, payload);

    let resp = SealerResponse::Sealed {
        verity_sha256: [0xAB; 32],
        allocated_bytes: 8192,
    };
    send_sealer_response(server.as_fd(), &resp)
        .unwrap_or_else(|err| panic!("send seal response: {err}"));
    let decoded_resp = recv_sealer_response(client.as_fd())
        .unwrap_or_else(|err| panic!("recv seal response: {err}"));
    assert_eq!(decoded_resp, resp);

    // SyncRecover + SyncRecoverPage + RenameToPending + UnlinkPending
    for verb in [
        SealerRequest::RenameToPending { id: claim_id },
        SealerRequest::UnlinkPending { id: claim_id },
        SealerRequest::SyncRecover { verify_full: true },
        SealerRequest::SyncRecoverPage {
            verify_full: false,
            cursor: None,
            limit: 1000,
        },
        SealerRequest::SyncRecoverPage {
            verify_full: true,
            cursor: Some("aa".repeat(32)),
            limit: 500,
        },
    ] {
        send_sealer_request(client.as_fd(), &verb, None)
            .unwrap_or_else(|err| panic!("send sealer verb: {err}"));
        let (got, fd) = recv_sealer_request(server.as_fd())
            .unwrap_or_else(|err| panic!("recv sealer verb: {err}"));
        assert_eq!(got, verb);
        assert!(fd.is_none());
    }

    let rec = SealerResponse::Recovered {
        entries: vec![RecoveredEntry {
            id: claim_id,
            size: payload.len() as u64,
            allocated_bytes: 4096,
        }],
    };
    send_sealer_response(server.as_fd(), &rec)
        .unwrap_or_else(|err| panic!("send recovered: {err}"));
    assert_eq!(
        recv_sealer_response(client.as_fd()).unwrap_or_else(|err| panic!("recv recovered: {err}")),
        rec
    );

    let rec_page = SealerResponse::RecoveredPage {
        entries: vec![RecoveredEntry {
            id: claim_id,
            size: payload.len() as u64,
            allocated_bytes: 4096,
        }],
        next_cursor: Some("bb".repeat(32)),
    };
    send_sealer_response(server.as_fd(), &rec_page)
        .unwrap_or_else(|err| panic!("send recovered page: {err}"));
    assert_eq!(
        recv_sealer_response(client.as_fd())
            .unwrap_or_else(|err| panic!("recv recovered page: {err}")),
        rec_page
    );
}

#[test]
fn cache_ipc_round_trips_all_verbs_and_open_sealed_fd() {
    let (client, server) =
        UnixStream::pair().unwrap_or_else(|err| panic!("socketpair failed: {err}"));

    let id = Digest::new([0x42; 32]);
    let requests = [
        CacheRequest::AcquireLease {
            keys: vec![id],
            ttl_secs: 60,
            delegate_uid: None,
        },
        CacheRequest::AcquireLease {
            keys: vec![id],
            ttl_secs: 60,
            delegate_uid: Some(424),
        },
        CacheRequest::ExtendLease {
            lease_id: 7,
            keys: vec![id, Digest::new([0x43; 32])],
        },
        CacheRequest::RenewLease {
            lease_id: 7,
            keys: vec![id],
            ttl_secs: Some(3600),
            replace_keys: true,
        },
        CacheRequest::RenewLease {
            lease_id: 7,
            keys: Vec::new(),
            ttl_secs: None,
            replace_keys: false,
        },
        CacheRequest::ReleaseLease { lease_id: 7 },
        CacheRequest::OpenSealed {
            lease_id: 7,
            file_id: id,
            content_ref: None,
        },
        CacheRequest::OpenSealed {
            lease_id: 7,
            file_id: id,
            content_ref: Some((ContentRef::Chunked(id), 4096)),
        },
        CacheRequest::CloseHandle { handle_id: 99 },
        CacheRequest::ReadRange {
            lease_id: 7,
            content_ref: ContentRef::Chunked(id),
            offset: 128,
            len: 512,
        },
        CacheRequest::MeasureVerity {
            lease_id: Some(7),
            file_id: id,
        },
        CacheRequest::MeasureVerity {
            lease_id: None,
            file_id: id,
        },
    ];

    for req in requests {
        send_cache_request(client.as_fd(), &req)
            .unwrap_or_else(|err| panic!("send cache req: {err}"));
        let got = recv_cache_request(server.as_fd())
            .unwrap_or_else(|err| panic!("recv cache req: {err}"));
        assert_eq!(got, req);
    }

    let mut temp = tempfile::tempfile().unwrap_or_else(|err| panic!("tempfile: {err}"));
    temp.write_all(b"immutable-sealed-content")
        .unwrap_or_else(|err| panic!("write: {err}"));
    temp.seek(SeekFrom::Start(0))
        .unwrap_or_else(|err| panic!("seek: {err}"));

    send_cache_response(
        server.as_fd(),
        &CacheResponse::SealedOpened { handle_id: 42 },
        Some(temp.as_fd()),
    )
    .unwrap_or_else(|err| panic!("send opened: {err}"));
    let (resp, fd) =
        recv_cache_response(client.as_fd()).unwrap_or_else(|err| panic!("recv opened: {err}"));
    assert_eq!(resp, CacheResponse::SealedOpened { handle_id: 42 });
    let mut f = File::from(fd.unwrap_or_else(|| panic!("expected opened fd")));
    let mut buf = String::new();
    f.read_to_string(&mut buf)
        .unwrap_or_else(|err| panic!("read fd: {err}"));
    assert_eq!(buf, "immutable-sealed-content");

    let err_resp = CacheResponse::Error {
        code: IpcErrorCode::PermissionDenied,
        message: "lease expired".to_owned(),
    };
    send_cache_response(server.as_fd(), &err_resp, None)
        .unwrap_or_else(|err| panic!("send error: {err}"));
    let (got_err, got_fd) =
        recv_cache_response(client.as_fd()).unwrap_or_else(|err| panic!("recv error: {err}"));
    assert_eq!(got_err, err_resp);
    assert!(got_fd.is_none());

    // Oversized frame is rejected before touching socket.
    let huge = vec![0u8; MAX_IPC_FRAME + 1];
    assert!(matches!(
        send_frame(client.as_fd(), &huge, None),
        Err(IpcError::InvalidFrameLength { .. })
    ));
}

#[test]
fn incremental_scm_rights_rejects_excess_fds_immediately() {
    use terrane_host_ipc::try_send_with_fd;

    let (client, server) =
        UnixStream::pair().unwrap_or_else(|err| panic!("socketpair failed: {err}"));

    let fd1 = tempfile::tempfile().unwrap_or_else(|err| panic!("tempfile 1: {err}"));
    let fd2 = tempfile::tempfile().unwrap_or_else(|err| panic!("tempfile 2: {err}"));

    // Send a 4-byte header claiming 16 bytes, attaching fd1 to the header and
    // fd2 to the first body chunk; recv_frame (max 1 fd) must reject as soon
    // as fd2 arrives without waiting for the remaining bytes.
    let header = 16u32.to_be_bytes();
    let _ = try_send_with_fd(client.as_fd(), &header, Some(fd1.as_fd()))
        .unwrap_or_else(|err| panic!("send header+fd1: {err}"));
    let _ = try_send_with_fd(client.as_fd(), &[0u8; 4], Some(fd2.as_fd()))
        .unwrap_or_else(|err| panic!("send chunk+fd2: {err}"));

    let err = terrane_host_ipc::recv_frame(server.as_fd());
    assert!(matches!(
        err,
        Err(IpcError::UnexpectedDescriptorCount {
            expected: 1,
            actual: 2
        })
    ));

    // Also test max_fds == 0 rejects on the very first header byte!
    let (client2, server2) =
        UnixStream::pair().unwrap_or_else(|err| panic!("socketpair2 failed: {err}"));
    let _ = try_send_with_fd(client2.as_fd(), &header, Some(fd1.as_fd()))
        .unwrap_or_else(|err| panic!("send header+fd1: {err}"));
    let err2 = recv_cache_request(server2.as_fd());
    assert!(matches!(
        err2,
        Err(IpcError::UnexpectedDescriptorCount {
            expected: 0,
            actual: 1
        })
    ));
}

#[test]
fn renew_cache_lease_round_trips_and_propagates_remote_errors() {
    use std::thread;
    use terrane_host_ipc::{LeaseRenewal, renew_cache_lease};

    let (client, server) =
        UnixStream::pair().unwrap_or_else(|err| panic!("socketpair failed: {err}"));
    let key = Digest::new([0x77; 32]);

    let srv = thread::spawn(move || {
        let req1 =
            recv_cache_request(server.as_fd()).unwrap_or_else(|e| panic!("recv renew 1: {e}"));
        assert_eq!(
            req1,
            CacheRequest::RenewLease {
                lease_id: 12,
                keys: vec![key],
                ttl_secs: Some(120),
                replace_keys: true,
            }
        );
        send_cache_response(
            server.as_fd(),
            &CacheResponse::LeaseRenewed {
                lease_id: 12,
                key_count: 1,
                expiry: 500,
            },
            None,
        )
        .unwrap_or_else(|e| panic!("send LeaseRenewed: {e}"));

        let req2 =
            recv_cache_request(server.as_fd()).unwrap_or_else(|e| panic!("recv renew 2: {e}"));
        assert_eq!(
            req2,
            CacheRequest::RenewLease {
                lease_id: 12,
                keys: Vec::new(),
                ttl_secs: Some(60),
                replace_keys: false,
            }
        );
        send_cache_response(
            server.as_fd(),
            &CacheResponse::Error {
                code: IpcErrorCode::PermissionDenied,
                message: "lease unauthorized".to_owned(),
            },
            None,
        )
        .unwrap_or_else(|e| panic!("send Error: {e}"));
    });

    let renewal = renew_cache_lease(client.as_fd(), 12, &[key], Some(120), true)
        .unwrap_or_else(|e| panic!("renew ok: {e}"));
    assert_eq!(
        renewal,
        LeaseRenewal {
            key_count: 1,
            expiry: 500,
        }
    );

    let err = match renew_cache_lease(client.as_fd(), 12, &[], Some(60), false) {
        Err(err) => err,
        Ok(other) => panic!("expected remote error, got {other:?}"),
    };
    assert!(matches!(
        err,
        IpcError::Remote {
            code: IpcErrorCode::PermissionDenied,
            ..
        }
    ));

    if let Err(err) = srv.join() {
        panic!("server thread panicked: {err:?}");
    }
}
