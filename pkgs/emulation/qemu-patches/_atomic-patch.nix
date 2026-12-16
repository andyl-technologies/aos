# Authoritative descriptor for the atomic QEMU patch artifact. The underscore
# keeps package discovery from treating this data file as a package derivation.
{
  qemuVersion = "11.1.1";
  qemuSourceHash = "sha256-B5/7/4pxEbvIkCIQfLq/O7/WFNX8nXzGdZkRlqyhJII=";
  qemuSourceUrl = "https://download.qemu.org/qemu-11.1.1.tar.xz";

  file = "crucible-qemu-11.1.1.patch";
  sha256 = "0a1ec931e128deaa204da8d03d35c31a8b26e98ecf66c0ea923652cc6131d0a2";
  subject = "Integrate deterministic execution, slimmed targets, and incremental BLAKE3 fingerprinting";
  body = "Provide the atomic QEMU 11.1.1 Crucible integration commit for x86_64 and\naarch64 system emulation with versioned plugin and shared-memory ABI v31\nsettlement, deterministic counter-mode virtio-rng and global guest-random\nVMState, decoupled serial console transmission (sim-decoupled-tx), virtio-9p\nand APIC deferred-IPI VMState subsections, synchronous root virtio-blk\noperations and unified virtio ioeventfd/host_notifier bypass in sim mode,\nAArch64 RNDR clearing, aio_prepare ready_list and hot-fork operation UAF\nfixes, hot-fork graph-receipt filtering of external-shared shmem roots,\nO(1) pinned-metadata fast-path for authenticated large read-only hot-fork\nsources, adopt-child working-directory rebinding, RR control-wake,\nstandalone sim idle-warp continuation, non-aligned fault authorization-ceiling\nboundary tolerance, page-scoped instruction-fetch fault invalidation,\nmemory-service actor/host-dispatch/standalone-ticket fixes, monotonic sim\nclock preservation across volatile-preserving lifecycle resets with downtime,\nRR selection handoff past service-ineligible vCPUs, vCPU service grant\naccounting before publication and vmstop paths, ceiling-aware vCPU service\ndenied-window deferral across dispatch ceilings, legacy non-slash VMState\nsubsection compatibility (apic_sipi), no-bare-ceiling settled clock invariants,\nCrucible-quiesced pause preservation across system reset for paused-node Boot\nreactivation, zero-copy synchronous incremental 4 KiB BLAKE3 RAM\nfingerprinting, deterministic sim-mode SoftMMU TLB sizing, split x86\niTLB/dTLB, observer-invariant dirty tracking, logical TLB VMState\nmigration, schema v4 optional cgroup placement in hot-fork child process\ncontracts, 4 KiB max_transfer limits with defensive transfer chunking in\ncrucible-shmem, bdrv_co_flush registration on crucible-shmem to prevent\nshort-circuited host-timed flush completion bottom halves, child-side\nreinitialization of the hot-fork coordinator completion condvar to prevent\nsecond nested hot-fork deadlocks, and RR quantum-wake halt_cond/idle-wait\nwakeup plus pending-control-boundary preservation in wake_fd handling.";
  commit = "a6b6761600d5f0748411ba6f5feda01f42e3548c";
  tree = "0f8582a7a86df784e39a963fa48212288564775d";
  catalogName = "crucible-deterministic-qemu-integration";
  class = "F";
  capability = "one atomic, reconstructible QEMU 11.1.1 integration artifact provides the versioned Crucible plugin protocol, deterministic execution, exact checkpoint capture and restore, retained hot fork with asynchronous-worker quiescence, device fingerprints, and their build and test plumbing";

  branchRef = "dplecki/crucible-m3-qemu-determinism";
  branchModel = "single-atomic-final-state-integration-commit";
  bundle = ./crucible-qemu-11.1.1.bundle;
  bundleSha256 = "a2e83d57c6fdbf0371cd960dfbaa21454af79db1472fddeebc0ad2c59630db98";
  baseCommit = "1ed046750938db278a12dc55c6a7934d5fc68c14";
  baseTree = "c08cc386be14139bc835ab077baa0e72ef7ba7ef";
  deterministicAuthorName = "Dylan Plecki";
  deterministicAuthorEmail = "dylan@andyl.com";
  deterministicBaseDate = "2001-01-01T00:00:00Z";
  deterministicPatchDate = "2026-12-03T18:25:00-08:00";

  additionalCapabilities = [
    {
      catalogName = "rr-switch-quantum";
      carriedBy = "crucible-qemu-11.1.1.patch";
      class = "D";
      capability = "round-robin vCPU switch boundary pinned to node-icount";
    }
    {
      catalogName = "crucible-plugin-advance-barrier";
      carriedBy = "crucible-qemu-11.1.1.patch";
      class = "D";
      capability = "normal-mainloop barrier orders timer bottom halves before queued advance completion";
    }
    {
      catalogName = "crucible-plugin-device-wake";
      carriedBy = "crucible-qemu-11.1.1.patch";
      class = "D";
      capability = "event-driven device completion through the registered wake fd and normal main loop";
    }
    {
      catalogName = "crucible-net-direct-inject-api";
      carriedBy = "crucible-qemu-11.1.1.patch";
      class = "F";
      capability = "lossless RX direct-injection status API with no QEMU-private retention or stale private-queue backpressure latch";
    }
  ];
}
