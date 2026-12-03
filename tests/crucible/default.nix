{
  pkgs,
  lib,
  mkSystem,
  testing,
}: let
  campaignServiceBaseSystem = mkSystem {
    modules = [../../systems/server.nix];
    systemName = "campaign-service-module-contract";
  };
in rec {
  phase0 = {
    gates = rec {
      blockers = import ./phase0-blockers.nix {
        inherit pkgs;
        attrPath = "checks.crucible.phase0.gates.blockers";
        blockers = [
          (import ./phase0-bounded-scheduler-preemption.nix {inherit pkgs lib;})
          (import ./phase0-s2.nix {inherit pkgs lib;})
          (import ./phase0-s4.nix {inherit pkgs;})
          (import ./phase0-s11.nix {inherit pkgs lib;})
        ];
      };
    };

    boundedSchedulerPreemption = import ./phase0-bounded-scheduler-preemption.nix {inherit pkgs lib;};
    s2HltBusyPoll = import ./phase0-s2.nix {inherit pkgs lib;};
    s4ShmemVisibility = import ./phase0-s4.nix {inherit pkgs;};
    s5VirtualMemory = import ./phase0-s5.nix {inherit pkgs lib;};
    s6KaslrAslr = import ./phase0-s6.nix {inherit pkgs lib;};
    s10Aarch64Doorbell = import ./phase0-s10.nix {inherit pkgs lib;};
    aarch64S1S6 = import ./phase0-aarch64-s1-s6.nix {inherit pkgs lib;};
    s11MultiVcpuFingerprint = import ./phase0-s11.nix {inherit pkgs lib;};
    s12PreemptionDecision = import ./phase0-s12.nix {inherit pkgs lib;};
    s13RrSwitchQuantum = import ./phase0-s13.nix {inherit pkgs lib;};
    coverageOverhead = import ./phase0-coverage.nix {inherit pkgs lib;};
    futexStress = import ./phase0-futex-stress.nix {inherit pkgs;};
    lifecycle = import ./phase0-lifecycle.nix {inherit pkgs lib;};
    multiVmParallelism = import ./phase0-parallelism.nix {inherit pkgs;};
    searchTreeGrowth = import ./phase0-search-tree.nix {inherit pkgs;};
  };

  phase1 = {
    aosWorkspaceBuild = import ./phase1-aos-workspace-build.nix {inherit pkgs lib;};
    guestEntropyLaunch = import ./phase1-guest-entropy-launch.nix {inherit pkgs lib;};
    qmpCommand = import ./qmp-command.nix {inherit pkgs;};
    simAccel = import ./phase1-sim-accel.nix {inherit pkgs lib;};
    qemuBlockShmem = import ./phase1-qemu-block-shmem.nix {inherit pkgs lib;};
    qemu9pShmem = import ./phase1-qemu-9p-shmem.nix {inherit pkgs lib;};
    qemuDoorbellNoPatch = import ./phase1-qemu-doorbell-no-patch.nix {inherit pkgs lib;};
    qemuDiagnosticPatchesDevOnly = import ./phase1-qemu-diagnostic-patches-dev-only.nix {inherit pkgs lib;};
    qemuSimCorrectness = import ./phase1-qemu-sim-correctness.nix {inherit pkgs lib;};
    qemuSimBatchTcgExec = import ./phase1-qemu-sim-batch-tcg-exec.nix {inherit pkgs lib;};
    qemuTcgFastPaths = import ./phase1-qemu-tcg-fast-paths.nix {inherit pkgs;};
    qemuMutexWaiterCounters = import ./phase1-qemu-native-costs.nix {
      inherit pkgs;
      case = "mutex-waiter-counters";
    };
    qemuTcgPageCollection = import ./phase1-qemu-native-costs.nix {
      inherit pkgs;
      case = "tcg-page-collection";
    };
    qemuTcgCrossingMembership = import ./phase1-qemu-native-costs.nix {
      inherit pkgs;
      case = "tcg-crossing-membership";
    };
    qemuTscSourceIndex = import ./phase1-qemu-native-costs.nix {
      inherit pkgs;
      case = "tsc-source-index";
    };
    qemuSettlePrepark = import ./phase1-qemu-settle-prepark.nix {inherit pkgs;};
    qemuColdFaultPredicates = import ./phase1-qemu-cold-fault-predicates.nix {inherit pkgs;};
    qemuLazyMemoryIdentity = import ./phase1-qemu-lazy-memory-identity.nix {inherit pkgs;};
    qemuFaultRulePresence = import ./phase1-qemu-fault-rule-presence.nix {inherit pkgs;};
    qemuRrSimBarriers = import ./phase1-qemu-rr-sim-barriers.nix {inherit pkgs;};
    qemuAccelClassification = import ./phase1-qemu-accel-classification.nix {inherit pkgs;};

    gates = {
      licenseBoundary = import ./phase1-license-boundary.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase1.gates.licenseBoundary";
      };
    };
  };

  phase2 = {
    abiConformance = import ./phase2-abi-conformance.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.abiConformance";
    };
    shmemAbiConformance = import ./phase2-shmem-abi-conformance.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.shmemAbiConformance";
    };
    shmemGeneratedHeader = import ./phase2-shmem-generated-header.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.shmemGeneratedHeader";
    };
    pluginCoverage = import ./phase2-plugin-coverage.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.pluginCoverage";
    };
    pluginRuntimeInstall = import ./phase2-plugin-runtime-install.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.pluginRuntimeInstall";
    };
    protocolShutdownEscalation = import ./phase2-protocol-shutdown-escalation.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.protocolShutdownEscalation";
    };
    qemu9pSyncKick = import ./phase2-qemu-9p-sync-kick.nix {inherit pkgs lib;};
    qemuAarch64DetIpiAdapter = import ./phase2-qemu-aarch64-det-ipi-adapter.nix {inherit pkgs lib;};
    qemuCheckpointDeltaFlight = import ./phase2-qemu-checkpoint-delta-flight.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuCheckpointDeltaFlight";
    };
    qemuDeviceCompletionAdvance = import ./phase2-qemu-device-completion-advance.nix {inherit pkgs lib;};
    qemuExactPreemptionLive = import ./phase2-qemu-exact-preemption-live.nix {inherit pkgs;};
    qemuExactSnapshotRestore = import ./phase2-qemu-exact-snapshot-restore.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuExactSnapshotRestore";
    };
    qemuFingerprintProjectionManifest = import ./phase2-qemu-fingerprint-projection-manifest.nix {inherit pkgs lib;};
    qemuFingerprintStateDomains = import ./phase2-qemu-fingerprint-state-domains.nix {inherit pkgs lib;};
    qemuHardwareErrorFaults = import ./phase2-qemu-hardware-error-faults.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuHardwareErrorFaults";
    };
    qemuInstructionFaults = import ./phase2-qemu-instruction-faults.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuInstructionFaults";
    };
    qemuInterruptFaults = import ./phase2-qemu-interrupt-faults.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuInterruptFaults";
    };
    qemuLiveBlockRealization = import ./phase2-qemu-live-block-realization.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuLiveBlockRealization";
    };
    qemuLivePluginInstall = import ./phase2-qemu-live-plugin-install.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuLivePluginInstall";
    };
    qemuLiveWhiteboxDoorbell = import ./phase2-qemu-live-whitebox-doorbell.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuLiveWhiteboxDoorbell";
    };
    qemuMemoryAccess = import ./phase2-qemu-memory-access.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuMemoryAccess";
    };
    qemuFwCfgServiceDeadline = import ./phase2-qemu-memory-access.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuFwCfgServiceDeadline";
      focus = "x86_64-advanced-fwcfg-service-write";
    };
    qemuMemoryMutation = import ./phase2-qemu-memory-mutation.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuMemoryMutation";
    };
    qemuNodeLifecycle = import ./phase2-qemu-node-lifecycle.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuNodeLifecycle";
    };
    qemuPatchRegeneration = import ./phase2-qemu-patch-regeneration.nix {inherit pkgs lib;};
    qemuPauseIpiLive = import ./phase2-qemu-pause-ipi-live.nix {inherit pkgs lib;};
    qemuPreemptionInject = import ./phase2-qemu-preemption-inject.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuPreemptionInject";
    };
    qemuRegisterMutation = import ./phase2-qemu-register-mutation.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuRegisterMutation";
    };
    qemuRngDeliveryInert = import ./phase2-qemu-rng-delivery-inert.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuRngDeliveryInert";
    };
    qemuVcpuIntrospect = import ./phase2-qemu-vcpu-introspect.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuVcpuIntrospect";
    };
    qemuVcpuService = import ./phase2-qemu-vcpu-service.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuVcpuService";
    };
    qemuWhiteboxGuestWrite = import ./phase2-qemu-whitebox-guest-write.nix {inherit pkgs lib;};

    tcgPerformanceFixtures = import ./tcg-performance-fixtures.nix {inherit pkgs;};
    tcgPerformanceDeterminism = import ./tcg-performance.nix {inherit pkgs;};
    tcgLinuxBootPerformanceDeterminism = import ./tcg-linux-boot-performance.nix {inherit pkgs lib;};
    tcgProductionPerformanceDriver = import ./tcg-production-performance-driver.nix {inherit pkgs lib;};
    tcgLinuxSerialGuest = import ./tcg-linux-serial-guest.nix {inherit pkgs;};
    tcgLinuxSerialPerformanceDriver = import ./tcg-linux-serial-performance-driver.nix {inherit pkgs lib;};
    tcgFiniteRom = import ./tcg-finite-rom.nix {inherit pkgs;};
    tcgFiniteRomPerformanceDriver = import ./tcg-finite-rom-performance-driver.nix {inherit pkgs lib;};

    gates = {
      abiConformance = import ./phase2-abi-conformance.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase2.gates.abiConformance";
      };
      anyGuest = import ./phase2-any-guest.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase2.gates.anyGuest";
      };
      patchMicrotests = import ./phase2-patch-microtests.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase2.gates.patchMicrotests";
      };
      qemuInert = import ./phase2-qemu-inert.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase2.gates.qemuInert";
      };
      singleVmFingerprint = import ./phase1-production-fingerprint-sample.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase2.gates.singleVmFingerprint";
      };
    };
  };

  phase4 = {
    lazyFrontier = import ./phase4-lazy-frontier.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase4.lazyFrontier";
    };
    packagedCampaignVm = import ./phase4-packaged-campaign-vm.nix {inherit pkgs lib;};
    packagedCampaignChoiceVm = import ./phase4-packaged-campaign-choice-vm.nix {inherit pkgs lib;};
    packagedCampaignEnvoyNetworkVm = import ./phase4-packaged-campaign-envoy-network-vm.nix {inherit pkgs lib;};
    packagedCampaignLifecycleVm = import ./phase4-packaged-campaign-lifecycle-vm.nix {inherit pkgs lib;};
    packagedCampaignMaterializationVm = import ./phase4-packaged-campaign-materialization-vm.nix {inherit pkgs lib;};
    projectQuotaVm = import ./phase4-project-quota-vm.nix {inherit pkgs lib;};
    qemuHostOwnerVm = import ./phase4-qemu-host-owner-vm.nix {inherit pkgs lib;};
    singleGuestBootVm = import ./phase4-single-guest-boot-vm.nix {inherit pkgs lib;};
    singleGuestMaterializationVm = import ./phase4-single-guest-materialization-vm.nix {inherit pkgs lib;};
    twoNodeHttpVm = import ./phase4-two-node-http-vm.nix {inherit pkgs lib;};

    gates = {
      e2eDeterminism = import ./phase4-e2e-determinism.nix {
        inherit pkgs lib testing;
        attrPath = "checks.crucible.phase4.gates.e2eDeterminism";
      };
    };
  };

  phase5 = {
    campaignExactMaintenanceTransferVm = import ./phase5-campaign-exact-maintenance-transfer-vm.nix {inherit pkgs lib;};
    campaignPolicyTimeoutVm = import ./phase5-campaign-policy-timeout-vm.nix {inherit pkgs lib;};
    campaignStorageRecoveryVm = import ./phase5-campaign-storage-recovery-vm.nix {inherit pkgs lib;};
    campaignStoreComposition = import ./phase5-campaign-store-composition.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase5.campaignStoreComposition";
    };
    campaignStoreEquivalence = import ./phase5-campaign-store-equivalence.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase5.campaignStoreEquivalence";
    };
    cliHermeticDiscovery = import ./phase5-cli-hermetic-discovery.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase5.cliHermeticDiscovery";
    };
    cliReplayCheck = import ./phase5-cli-replay-check.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase5.cliReplayCheck";
    };
    cliSearchFuzzWorkflow = import ./phase5-cli-search-fuzz-workflow.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase5.cliSearchFuzzWorkflow";
    };
    cliSelftest = import ./phase5-cli-selftest.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase5.cliSelftest";
    };
  };

  phase6 = {
    qemuNativeSourceSet = import ./phase6-qemu-native-source-set.nix {
      inherit pkgs;
      attrPath = "checks.crucible.phase6.qemuNativeSourceSet";
    };
    qemuNativeSourceOwnership = import ./phase6-qemu-native-source-ownership.nix {
      inherit pkgs;
      attrPath = "checks.crucible.phase6.qemuNativeSourceOwnership";
    };
    qemuNativeWorkerRetirement = import ./phase6-qemu-native-worker-retirement.nix {
      inherit pkgs;
      attrPath = "checks.crucible.phase6.qemuNativeWorkerRetirement";
    };
    qemuReadOnlyBlockSource = import ./phase6-qemu-read-only-block-source.nix {
      inherit pkgs;
      attrPath = "checks.crucible.phase6.qemuReadOnlyBlockSource";
    };
    qemuHotForkReadiness = import ./phase6-qemu-hot-fork-readiness.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase6.qemuHotForkReadiness";
    };
    qemuHotForkChildVm = import ./phase6-qemu-hot-fork-child-vm.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase6.qemuHotForkChildVm";
    };
    qemuPatchLicenseLedger = import ./phase6-qemu-patch-license-ledger.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase6.qemuPatchLicenseLedger";
    };
  };

  phase7 = {
    debuggerPackage = import ./phase7-debugger-package.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase7.debuggerPackage";
    };
    debuggerLiveArchitectures = import ./phase7-debugger-live-architectures.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase7.debuggerLiveArchitectures";
    };
    qemuHotForkAtomicWorldVm = import ./phase7-qemu-hot-fork-atomic-world-vm.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase7.qemuHotForkAtomicWorldVm";
    };
    qemuHotForkEquivalenceVm = import ./phase7-qemu-hot-fork-equivalence-vm.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase7.qemuHotForkEquivalenceVm";
    };
    qemuFullUpstreamTestSuite = assert pkgs.qemu-crucible-full-test-suite.passthru.qemuBuildIdentity == pkgs.qemu-crucible.passthru.qemuBuildIdentity;
      pkgs.qemu-crucible-full-test-suite;
    qemuIo108Diagnostic = pkgs.callPackage ../../pkgs/emulation/qemu.nix {
      pname = "qemu-crucible";
      enablePlugins = true;
      applyCruciblePatch = true;
      testOnlyNonDistributable = true;
      fullUpstreamTestSuiteOnly = true;
      focusedUpstreamTest = "io-qcow2-108";
      qemuTestRunner = pkgs.qemu;
    };
    qemuConfiguredTestInventory = import ./phase7-qemu-configured-test-inventory.nix {inherit pkgs;};
    productionRustPluginFlight = import ./phase7-production-rust-plugin-flight.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase7.productionRustPluginFlight";
    };
    qemuRrControlBoundaryDeviceFlight = import ./phase7-qemu-rr-control-boundary-device-flight.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase7.qemuRrControlBoundaryDeviceFlight";
    };

    gates = {
      hotForkScaling = import ./phase7-qemu-hot-fork-scaling-vm.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase7.gates.hotForkScaling";
      };
      productionRustPluginFlight = phase7.productionRustPluginFlight;
    };
  };

  phase9 = {
    gates = rec {
      campaignServiceModuleContract = import ./phase9-campaign-service-module-contract.nix {
        inherit pkgs;
        baseSystem = campaignServiceBaseSystem;
      };
      campaignMidpointDebug = import ./phase9-campaign-midpoint-debug.nix {inherit pkgs lib;};
      campaignFindingExactVm = import ./phase9-campaign-finding-exact-vm.nix {inherit pkgs lib;};
      campaignFindingSignalVm = import ./phase9-campaign-finding-signal-vm.nix {inherit pkgs lib;};
      campaignFindingForkWriteVm = import ./phase9-campaign-finding-fork-write-vm.nix {inherit pkgs lib;};
      campaignEnvoyNetworkVm = import ./phase9-campaign-envoy-network-vm.nix {inherit pkgs lib;};
      campaignKnownFindingVm = import ./phase9-campaign-known-finding-vm.nix {inherit pkgs lib;};
      campaignMetadataMillion = import ./phase9-campaign-metadata-million.nix {
        inherit pkgs lib;
        attrPath = "checks.crucible.phase9.gates.campaignMetadataMillion";
      };
      campaignPerformance = import ./phase9-campaign-performance.nix {
        inherit pkgs;
        nativeScaling = phase7.gates.hotForkScaling;
        metadataMillion = campaignMetadataMillion;
        attrPath = "checks.crucible.phase9.gates.campaignPerformance";
      };
    };
  };
}
