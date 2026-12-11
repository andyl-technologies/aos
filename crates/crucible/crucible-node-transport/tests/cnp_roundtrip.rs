//! End-to-end CNP/1 `SOCK_STREAM` Unix socket integration tests covering sync
//! and async endpoints, handshake & capability negotiation, multi-node routing,
//! bounded streaming blob transfer, `SO_PEERCRED` enforcement, and fail-closed
//! rejection of malformed or oversized frames.

use std::error::Error;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crucible_node_format::{
    CaptureCheckpointRequest, CaptureOwnerId, CnpEnvelope, CnpErrorCode, CnpPayload, ExactTiming,
    ExecutionOwnerId, Id, NodeId, PauseRequest, Position, RestoreCheckpointRequest,
    ShutdownRequest, StepRequest, U64, WorldActivationRequest, content_ref,
};
use crucible_node_transport::providers::{
    Gem5DmtcpBinaries, Gem5DmtcpConfig, Gem5DmtcpProvider, Gem5TargetProfile,
    LoopbackGem5DmtcpDriver,
};
use crucible_node_transport::{
    AsyncCnpClient, AsyncCnpServer, CnpClient, CnpRouter, CnpServer, PeerCredPolicy,
    TransportError, TransportLimits, read_frame_sync, write_frame_sync,
};

type TestResult = Result<(), Box<dyn Error>>;

fn make_router(dir: &Path) -> Result<(CnpRouter, NodeId), Box<dyn Error>> {
    let node_id = NodeId::new("node/router-0")?;
    let cfg = Gem5DmtcpConfig {
        node_id: node_id.clone(),
        execution_owner_id: ExecutionOwnerId::new("exec/router-0")?,
        capture_owner_id: CaptureOwnerId::new("capture/router-0")?,
        binaries: Gem5DmtcpBinaries::from_prefixes("/aos/bin/gem5.opt", "/aos/bin"),
        profile: Gem5TargetProfile::X86_64Se,
        checkpoint_dir: dir.join("ckpt"),
        coordinator_port: 7781,
        workload_binary: PathBuf::from("/aos/bin/workload"),
        script_path: None,
        workload_args: Vec::new(),
        timing: ExactTiming::baseline(1_000),
    };
    let provider = Gem5DmtcpProvider::new(cfg, LoopbackGem5DmtcpDriver::new())?;
    let mut router = CnpRouter::new("test-router", 1024 * 1024);
    router.register_single_node(Box::new(provider))?;
    Ok((router, node_id))
}

#[test]
fn sync_round_trip_lifecycle_and_bounded_blob_transfer() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (router, node_id) = make_router(dir.path())?;
    let sock = dir.path().join("cnp-sync.sock");
    let limits = TransportLimits {
        max_frame_bytes: 64 * 1024,
        max_blob_bytes: 128 * 1024,
        max_chunk_bytes: 1024,
    };
    let server = CnpServer::bind(&sock, limits, PeerCredPolicy::same_uid())?;
    let handle = server.spawn(Box::new(router))?;

    let mut client = CnpClient::connect(&sock, "sync-coord", limits, &PeerCredPolicy::same_uid())?;
    assert_eq!(client.negotiated_limits(), limits);
    assert_eq!(client.handshake().nodes.len(), 1);

    let act = client.activate_world(WorldActivationRequest {
        world_id: Id::new("world/sync")?,
        barrier_epoch: U64::new(1),
        node_id: node_id.clone(),
        initial_position: Position::ZERO,
        config_ref: None,
    })?;
    assert!(act.ready);

    let step = client.step(StepRequest {
        node_id: node_id.clone(),
        target_ceiling: Position::at_ps(20_000),
        max_quantum_ps: Some(U64::new(5_000)),
    })?;
    assert_eq!(step.reached.time_ps.get(), 20_000);

    let paused = client.pause(PauseRequest {
        node_id: node_id.clone(),
    })?;
    assert_eq!(paused.position.time_ps.get(), 20_000);

    let ckpt = client.capture_checkpoint(CaptureCheckpointRequest {
        node_id: node_id.clone(),
        checkpoint_id: Id::new("ckpt/1")?,
        include_blob: true,
    })?;
    assert_eq!(ckpt.position.time_ps.get(), 20_000);

    let restored = client.restore_checkpoint(RestoreCheckpointRequest {
        node_id: node_id.clone(),
        checkpoint_id: Id::new("ckpt/1")?,
        manifest_hash: ckpt.manifest_hash,
        blob: ckpt.blob,
    })?;
    assert_eq!(restored.restored_position.time_ps.get(), 20_000);

    let payload: Vec<u8> = (0u8..=255).cycle().take(5000).collect();
    let put_ref = client.put_blob(&payload, "application/octet-stream")?;
    assert_eq!(put_ref, content_ref(&payload, "application/octet-stream")?);
    let (get_ref, fetched) = client.get_blob(put_ref.hash.clone())?;
    assert_eq!(get_ref, put_ref);
    assert_eq!(fetched, payload);

    let huge = vec![0xAB; (limits.max_blob_bytes as usize) + 1];
    assert!(matches!(
        client.put_blob(&huge, "application/octet-stream"),
        Err(TransportError::BlobVerification { .. })
    ));

    let shutdown = client.shutdown(ShutdownRequest {
        node_id: None,
        reason: Some("done".to_owned()),
    })?;
    assert!(shutdown.clean);
    handle.stop();
    Ok(())
}

#[test]
fn fail_closed_on_pre_handshake_malformed_and_oversized_frames() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (router, node_id) = make_router(dir.path())?;
    let sock = dir.path().join("cnp-faults.sock");
    let limits = TransportLimits {
        max_frame_bytes: 512,
        max_blob_bytes: 4096,
        max_chunk_bytes: 256,
    };
    let server = CnpServer::bind(&sock, limits, PeerCredPolicy::same_uid())?;
    let handle = server.spawn(Box::new(router))?;

    let mut raw = UnixStream::connect(&sock)?;
    let premature = CnpEnvelope::new(
        1,
        CnpPayload::StepRequest(StepRequest {
            node_id,
            target_ceiling: Position::at_ps(1000),
            max_quantum_ps: None,
        }),
    );
    write_frame_sync(&mut raw, &premature, 512)?;
    let reply = read_frame_sync(&mut raw, 512)?;
    match reply.payload {
        CnpPayload::Error(err) => assert_eq!(err.code, CnpErrorCode::HandshakeRequired),
        other => panic!("expected HandshakeRequired, got {other:?}"),
    }
    drop(raw);

    let mut raw = UnixStream::connect(&sock)?;
    raw.write_all(&10_000u32.to_be_bytes())?;
    raw.flush()?;
    let reply = read_frame_sync(&mut raw, 512)?;
    match reply.payload {
        CnpPayload::Error(err) => assert_eq!(err.code, CnpErrorCode::LimitExceeded),
        other => panic!("expected LimitExceeded, got {other:?}"),
    }
    drop(raw);

    let mut raw = UnixStream::connect(&sock)?;
    let bad = b"{ \"not_canonical\" : true }";
    raw.write_all(&(bad.len() as u32).to_be_bytes())?;
    raw.write_all(bad)?;
    raw.flush()?;
    let reply = read_frame_sync(&mut raw, 512)?;
    match reply.payload {
        CnpPayload::Error(err) => assert_eq!(err.code, CnpErrorCode::ProtocolViolation),
        other => panic!("expected ProtocolViolation, got {other:?}"),
    }
    drop(raw);

    let impossible_uid = rustix::process::geteuid().as_raw().wrapping_add(12345);
    let denied = CnpClient::connect(
        &sock,
        "denied-client",
        limits,
        &PeerCredPolicy::allow_uids(vec![impossible_uid]),
    );
    assert!(matches!(
        denied,
        Err(TransportError::PeerCredentialRejected { .. })
    ));

    handle.stop();
    Ok(())
}

#[tokio::test]
async fn async_round_trip_lifecycle_and_blob_streaming() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (router, node_id) = make_router(dir.path())?;
    let sock = dir.path().join("cnp-async.sock");
    let limits = TransportLimits {
        max_frame_bytes: 64 * 1024,
        max_blob_bytes: 128 * 1024,
        max_chunk_bytes: 512,
    };
    let server = AsyncCnpServer::bind(&sock, limits, PeerCredPolicy::same_uid())?;
    let handle = server.spawn(Box::new(router));

    let mut client =
        AsyncCnpClient::connect(&sock, "async-coord", limits, &PeerCredPolicy::same_uid()).await?;
    let act = client
        .activate_world(WorldActivationRequest {
            world_id: Id::new("world/async")?,
            barrier_epoch: U64::new(1),
            node_id: node_id.clone(),
            initial_position: Position::ZERO,
            config_ref: None,
        })
        .await?;
    assert!(act.ready);

    let step = client
        .step(StepRequest {
            node_id: node_id.clone(),
            target_ceiling: Position::at_ps(40_000),
            max_quantum_ps: None,
        })
        .await?;
    assert_eq!(step.reached.time_ps.get(), 40_000);

    let payload = b"async-streamed-checkpoint-payload".repeat(64);
    let uploaded = client
        .put_blob(&payload, "application/octet-stream")
        .await?;
    let (downloaded_ref, downloaded) = client.get_blob(uploaded.hash.clone()).await?;
    assert_eq!(downloaded_ref, uploaded);
    assert_eq!(downloaded, payload);

    let shutdown = client
        .shutdown(ShutdownRequest {
            node_id: None,
            reason: None,
        })
        .await?;
    assert!(shutdown.clean);
    handle.stop().await;
    Ok(())
}

#[test]
fn server_observer_records_dispatched_envelopes_without_perturbing_peer_cred_or_wire_protocol()
-> TestResult {
    use std::sync::{Arc, Mutex, PoisonError};

    use crucible_node_transport::{CnpEnvelopeObservation, CnpEnvelopeObserver};

    struct RecordingObserver(Mutex<Vec<CnpEnvelopeObservation>>);
    impl CnpEnvelopeObserver for RecordingObserver {
        fn observe(&self, observation: CnpEnvelopeObservation) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(observation);
        }
    }

    let dir = tempfile::tempdir()?;
    let (router, node_id) = make_router(dir.path())?;
    let sock = dir.path().join("cnp-observed.sock");
    let limits = TransportLimits {
        max_frame_bytes: 64 * 1024,
        max_blob_bytes: 128 * 1024,
        max_chunk_bytes: 1024,
    };

    let observer = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let server = CnpServer::bind(&sock, limits, PeerCredPolicy::same_uid())?
        .with_observer(Arc::clone(&observer) as Arc<dyn CnpEnvelopeObserver>);
    let handle = server.spawn(Box::new(router))?;

    let mut client = CnpClient::connect(&sock, "obs-coord", limits, &PeerCredPolicy::same_uid())?;
    let act = client.activate_world(WorldActivationRequest {
        world_id: Id::new("world/obs")?,
        barrier_epoch: U64::new(1),
        node_id: node_id.clone(),
        initial_position: Position::ZERO,
        config_ref: None,
    })?;
    assert!(act.ready);

    let step = client.step(StepRequest {
        node_id,
        target_ceiling: Position::at_ps(5_000),
        max_quantum_ps: None,
    })?;
    assert_eq!(step.reached.time_ps.get(), 5_000);

    let put_ref = client.put_blob(b"observed-blob", "application/octet-stream")?;
    let (_, fetched) = client.get_blob(put_ref.hash)?;
    assert_eq!(fetched, b"observed-blob");

    let shutdown = client.shutdown(ShutdownRequest {
        node_id: None,
        reason: None,
    })?;
    assert!(shutdown.clean);
    handle.stop();

    let recorded = observer
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let methods: Vec<(&str, bool, bool)> = recorded
        .iter()
        .map(|ev| (ev.method, ev.peer_authorized, ev.accepted))
        .collect();
    assert_eq!(
        methods,
        vec![
            ("handshake", true, true),
            ("activate_world", true, true),
            ("step", true, true),
            ("blob_put", true, true),
            ("blob_get", true, true),
            ("shutdown", true, true),
        ]
    );
    assert!(recorded.iter().all(|ev| ev.session_id == "cnp-session-1"));

    // Server-side PeerCredPolicy rejection must still fail closed and emit
    // peer_authorized=false, accepted=false.
    let (router2, _) = make_router(dir.path())?;
    let denied_sock = dir.path().join("cnp-denied.sock");
    let denied_observer = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let impossible_uid = rustix::process::geteuid().as_raw().wrapping_add(54321);
    let denied_server = CnpServer::bind(
        &denied_sock,
        limits,
        PeerCredPolicy::allow_uids(vec![impossible_uid]),
    )?
    .with_observer(Arc::clone(&denied_observer) as Arc<dyn CnpEnvelopeObserver>);
    let denied_handle = denied_server.spawn(Box::new(router2))?;

    assert!(
        CnpClient::connect(
            &denied_sock,
            "rejected",
            limits,
            &PeerCredPolicy::same_uid()
        )
        .is_err()
    );
    denied_handle.stop();

    let denied_events = denied_observer
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(denied_events.len(), 1);
    assert_eq!(denied_events[0].method, "peer_cred");
    assert!(!denied_events[0].peer_authorized);
    assert!(!denied_events[0].accepted);
    Ok(())
}
