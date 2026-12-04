//! Unit and loopback CNP/1 lifecycle tests for `Gem5DmtcpProvider` and
//! `KvmQuantizedProvider`.

use std::error::Error;
use std::path::{Path, PathBuf};

use crucible_node_format::{
    CaptureCheckpointRequest, CaptureOwnerId, CnpErrorCode, ExactTiming, ExecutionOwnerId, Id,
    NodeId, PauseRequest, Position, QuantizedTiming, QuantumGridSpec, RestoreCheckpointRequest,
    ShutdownRequest, StepRequest, U64, WorldActivationRequest,
};
use crucible_node_transport::providers::{
    Gem5DmtcpBinaries, Gem5DmtcpConfig, Gem5DmtcpProvider, Gem5ProcessDriver, Gem5TargetProfile,
    KVM_CRUCIBLE_CLOCK_STAGE1_COVERAGE, KVM_CRUCIBLE_CLOCK_STAGE2_COVERAGE, KvmClockCapabilities,
    KvmControllerClockProbe, KvmQuantizedConfig, KvmQuantizedProvider, LoopbackGem5DmtcpDriver,
    RealGem5DmtcpDriver,
};
use crucible_node_transport::{
    CnpClient, CnpServer, CnpServiceHandler, PeerCredPolicy, TransportError, TransportLimits,
};

type TestResult = Result<(), Box<dyn Error>>;

struct StaticKvmProbe(Result<KvmClockCapabilities, String>);

impl KvmControllerClockProbe for StaticKvmProbe {
    fn probe(&self) -> Result<KvmClockCapabilities, TransportError> {
        match &self.0 {
            Ok(caps) => Ok(*caps),
            Err(msg) => Err(TransportError::Provider {
                reason: msg.clone(),
            }),
        }
    }
}

fn gem5_config(dir: &Path, profile: Gem5TargetProfile) -> Result<Gem5DmtcpConfig, Box<dyn Error>> {
    Ok(Gem5DmtcpConfig {
        node_id: NodeId::new("node/gem5-0")?,
        execution_owner_id: ExecutionOwnerId::new("exec/gem5-0")?,
        capture_owner_id: CaptureOwnerId::new("capture/gem5-0")?,
        binaries: Gem5DmtcpBinaries::from_prefixes("/aos/bin/gem5.opt", "/aos/bin"),
        profile,
        checkpoint_dir: dir.join("ckpt"),
        coordinator_port: 7779,
        workload_binary: PathBuf::from("/aos/share/workload.elf"),
        script_path: Some(PathBuf::from("/aos/share/gem5-se.py")),
        workload_args: vec!["--deterministic".to_owned()],
        timing: ExactTiming::baseline(1_000),
    })
}

fn kvm_config() -> Result<KvmQuantizedConfig, Box<dyn Error>> {
    Ok(KvmQuantizedConfig {
        node_id: NodeId::new("node/kvm-0")?,
        execution_owner_id: ExecutionOwnerId::new("exec/kvm-0")?,
        capture_owner_id: CaptureOwnerId::new("capture/kvm-0")?,
        timing: QuantizedTiming {
            grid: QuantumGridSpec {
                quantum_ps: U64::new(1_000_000),
                phase_ps: U64::ZERO,
            },
            stop_budget_ns: U64::new(500_000),
            clock_ratio_num: 1,
            clock_ratio_den: 1,
            admitted_nondeterminism: true,
        },
    })
}

#[test]
fn gem5_builds_argv_for_se_and_arm_pl011_boot_and_checks_binaries() -> TestResult {
    let dir = tempfile::tempdir()?;
    let se_cfg = gem5_config(dir.path(), Gem5TargetProfile::X86_64Se)?;
    let se_args = se_cfg.build_launch_args();
    assert!(se_args.contains(&"--cmd".to_owned()));
    assert!(se_args.contains(&"/aos/bin/gem5.opt".to_owned()));

    let arm_cfg = gem5_config(dir.path(), Gem5TargetProfile::ArmPl011Boot)?;
    let arm_args = arm_cfg.build_launch_args();
    assert!(arm_args.contains(&"--kernel".to_owned()));
    assert!(arm_args.contains(&"pl011".to_owned()));

    assert!(se_cfg.binaries.verify_present().is_err());
    Ok(())
}

#[test]
fn gem5_loopback_cnp_lifecycle_over_unix_socket() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = gem5_config(dir.path(), Gem5TargetProfile::AArch64Se)?;
    let node_id = cfg.node_id.clone();
    let provider = Gem5DmtcpProvider::new(cfg, LoopbackGem5DmtcpDriver::new())?;

    let sock = dir.path().join("gem5.sock");
    let server = CnpServer::bind(
        &sock,
        TransportLimits::default(),
        PeerCredPolicy::same_uid(),
    )?;
    let handle = server.spawn(Box::new(provider))?;

    let mut client = CnpClient::connect(
        handle.socket_path(),
        "test-coordinator",
        TransportLimits::default(),
        &PeerCredPolicy::same_uid(),
    )?;
    assert_eq!(client.handshake().provider_name, "crucible-gem5-dmtcp");

    let act = client.activate_world(WorldActivationRequest {
        world_id: Id::new("world/gem5")?,
        barrier_epoch: U64::new(1),
        node_id: node_id.clone(),
        initial_position: Position::ZERO,
        config_ref: None,
    })?;
    assert!(act.ready);

    let stepped = client.step(StepRequest {
        node_id: node_id.clone(),
        target_ceiling: Position::at_ps(50_000),
        max_quantum_ps: None,
    })?;
    assert_eq!(stepped.reached.time_ps.get(), 50_000);
    assert_eq!(stepped.steps_executed.get(), 50);

    let ckpt = client.capture_checkpoint(CaptureCheckpointRequest {
        node_id: node_id.clone(),
        checkpoint_id: Id::new("ckpt/boot-prefix")?,
        include_blob: true,
    })?;
    let blob_ref = ckpt.blob.clone().ok_or("expected checkpoint blob")?;
    let (fetched_ref, blob_bytes) = client.get_blob(blob_ref.hash.clone())?;
    assert_eq!(fetched_ref, blob_ref);
    assert!(blob_bytes.starts_with(b"gem5-dmtcp-loopback|"));

    let _ = client.step(StepRequest {
        node_id: node_id.clone(),
        target_ceiling: Position::at_ps(100_000),
        max_quantum_ps: None,
    })?;
    let restored = client.restore_checkpoint(RestoreCheckpointRequest {
        node_id: node_id.clone(),
        checkpoint_id: Id::new("ckpt/boot-prefix")?,
        manifest_hash: ckpt.manifest_hash,
        blob: Some(blob_ref),
    })?;
    assert_eq!(restored.restored_position.time_ps.get(), 50_000);

    let shutdown = client.shutdown(ShutdownRequest {
        node_id: None,
        reason: Some("test done".to_owned()),
    })?;
    assert!(shutdown.clean);
    handle.stop();
    Ok(())
}

#[test]
fn kvm_quantized_fails_closed_when_capability_absent_and_aligns_when_present() -> TestResult {
    let cfg = kvm_config()?;
    let node_id = cfg.node_id.clone();

    let mut unavailable = KvmQuantizedProvider::new(
        cfg.clone(),
        StaticKvmProbe(Err(
            "host kernel lacks KVM_CAP_CRUCIBLE_CLOCK_V1 (0xa025)".to_owned()
        )),
    )?;
    let failed = unavailable
        .activate_world(WorldActivationRequest {
            world_id: Id::new("world/kvm")?,
            barrier_epoch: U64::new(1),
            node_id: node_id.clone(),
            initial_position: Position::ZERO,
            config_ref: None,
        })
        .map_err(|err| err.message)?;
    assert!(!failed.ready);
    assert!(
        failed
            .diagnostic
            .as_deref()
            .is_some_and(|text| text.contains("KVM_CAP_CRUCIBLE_CLOCK_V1"))
    );
    let step_err = unavailable
        .step(StepRequest {
            node_id: node_id.clone(),
            target_ceiling: Position::at_ps(1_000_000),
            max_quantum_ps: None,
        })
        .err()
        .ok_or("expected InvalidState error")?;
    assert_eq!(step_err.code, CnpErrorCode::InvalidState);

    let mut available = KvmQuantizedProvider::new(
        cfg,
        StaticKvmProbe(Ok(KvmClockCapabilities {
            stage1_coverage: KVM_CRUCIBLE_CLOCK_STAGE1_COVERAGE,
            stage2_coverage: KVM_CRUCIBLE_CLOCK_STAGE2_COVERAGE,
        })),
    )?;
    let ready = available
        .activate_world(WorldActivationRequest {
            world_id: Id::new("world/kvm")?,
            barrier_epoch: U64::new(1),
            node_id: node_id.clone(),
            initial_position: Position::ZERO,
            config_ref: None,
        })
        .map_err(|err| err.message)?;
    assert!(ready.ready);

    let misaligned = available
        .step(StepRequest {
            node_id: node_id.clone(),
            target_ceiling: Position::at_ps(1_500_000),
            max_quantum_ps: None,
        })
        .err()
        .ok_or("expected TimingMismatch error")?;
    assert_eq!(misaligned.code, CnpErrorCode::TimingMismatch);

    let unimplemented = available
        .step(StepRequest {
            node_id: node_id.clone(),
            target_ceiling: Position::at_ps(3_000_000),
            max_quantum_ps: None,
        })
        .err()
        .ok_or("expected CapabilityUnavailable error for unimplemented KVM step driver")?;
    assert_eq!(unimplemented.code, CnpErrorCode::CapabilityUnavailable);
    assert_eq!(available.window_generation(), 0);

    let pause_err = available
        .pause(PauseRequest { node_id })
        .err()
        .ok_or("expected CapabilityUnavailable error for unimplemented KVM pause driver")?;
    assert_eq!(pause_err.code, CnpErrorCode::CapabilityUnavailable);
    Ok(())
}

#[test]
fn real_gem5_dmtcp_driver_fails_closed_for_unimplemented_operations() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = gem5_config(dir.path(), Gem5TargetProfile::X86_64Se)?;
    let mut driver = RealGem5DmtcpDriver::new();
    let ckpt_id = Id::new("ckpt/real-test")?;

    assert!(matches!(
        driver.advance_to(&cfg, 0, 10_000),
        Err(TransportError::CapabilityUnavailable { .. })
    ));
    assert!(matches!(
        driver.pause(&cfg, 0),
        Err(TransportError::CapabilityUnavailable { .. })
    ));
    assert!(matches!(
        driver.capture_checkpoint(&cfg, &ckpt_id, Position::ZERO),
        Err(TransportError::CapabilityUnavailable { .. })
    ));
    assert!(matches!(
        driver.restore_checkpoint(&cfg, &ckpt_id, b"unverified-bytes"),
        Err(TransportError::CapabilityUnavailable { .. })
    ));
    Ok(())
}
