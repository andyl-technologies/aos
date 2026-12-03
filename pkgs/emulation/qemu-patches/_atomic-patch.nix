# Authoritative descriptor for the atomic QEMU patch artifact. The underscore
# keeps package discovery from treating this data file as a package derivation.
{
  qemuVersion = "11.1.1";
  qemuSourceHash = "sha256-B5/7/4pxEbvIkCIQfLq/O7/WFNX8nXzGdZkRlqyhJII=";
  qemuSourceUrl = "https://download.qemu.org/qemu-11.1.1.tar.xz";

  file = "crucible-qemu-11.1.1.patch";
  sha256 = "776812779e005eba15487c836cc9a5193dfe61415e28802b02eb28317b1b6d1a";
  subject = "Integrate deterministic execution, slimmed targets, and incremental BLAKE3 fingerprinting";
  body = "Provide the atomic QEMU 11.1.1 Crucible integration commit for x86_64 and\naarch64 system emulation with versioned plugin and shared-memory ABI v31\nsettlement, deterministic counter-mode virtio-rng and global guest-random\nVMState, decoupled serial console transmission (sim-decoupled-tx), virtio-9p\nand APIC deferred-IPI VMState subsections, synchronous root virtio-blk\noperations and unified virtio ioeventfd/host_notifier bypass in sim mode,\nAArch64 RNDR clearing, aio_prepare ready_list and hot-fork operation UAF\nfixes, RR control-wake and no-bare-ceiling settled clock invariants, and\nzero-copy synchronous incremental 4 KiB BLAKE3 RAM fingerprinting.";
  commit = "05facb578881097f9f2ce5ca9e63fdc553aa3eaa";
  tree = "bc16a356ea34f94d1ba8eaf4bdba638ff1bee44b";
  catalogName = "crucible-deterministic-qemu-integration";
  class = "F";
  capability = "one atomic, reconstructible QEMU 11.1.1 integration artifact provides the versioned Crucible plugin protocol, deterministic execution, exact checkpoint capture and restore, retained hot fork with asynchronous-worker quiescence, device fingerprints, and their build and test plumbing";

  branchRef = "dplecki/crucible-m3-qemu-determinism";
  branchModel = "single-atomic-final-state-integration-commit";
  bundle = ./crucible-qemu-11.1.1.bundle;
  bundleSha256 = "412a2bea3f33ef8d28aeb6c19994d9b0e93338480d4cb59251000603735c37a6";
  baseCommit = "1ed046750938db278a12dc55c6a7934d5fc68c14";
  baseTree = "c08cc386be14139bc835ab077baa0e72ef7ba7ef";
  deterministicAuthorName = "Dylan Plecki";
  deterministicAuthorEmail = "dylan@andyl.com";
  deterministicBaseDate = "2001-01-01T00:00:00Z";
  deterministicPatchDate = "2026-12-02T23:24:05-08:00";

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
