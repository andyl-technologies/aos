# Opt-in Crucible KVM Controller-Clock Reference Patches (Stages 1–2)

This directory contains opt-in reference Linux 7.2.3 KVM kernel patches for the
Crucible quantized compute provider (`KvmQuantizedProvider` in
`crucible-node-transport`):

- `0001-kvm-crucible-controller-clock-stage1.patch`: introduces the out-of-tree
  `KVM_CAP_CRUCIBLE_CLOCK_V1 (0xa025)` capability, `struct kvm_crucible_clock`,
  per-VM controller-clock domain state, and x86 VMX/SVM `RDTSC`/`RDTSCP`
  capping and run-owner window accounting.
- `0002-kvm-crucible-controller-clock-stage2.patch`: introduces
  `KVM_CAP_CRUCIBLE_CLOCK_V2 (0xa026)`, projecting KVM pvclock updates and
  software LAPIC timer deadlines onto the bounded controller-clock window.

## Opt-in policy

These patches are **NOT enabled on the default AOS kernel build**
(`pkgs/kernel/linux.nix` and `pkgs/kernel/linux-crucible.nix`). Hosts running
unpatched kernels continue to boot unmodified; `KvmQuantizedProvider` probes
`/dev/kvm` via `KVM_CHECK_EXTENSION` and fails closed with an explicit
diagnostic whenever `KVM_CAP_CRUCIBLE_CLOCK_V1` or `KVM_CAP_CRUCIBLE_CLOCK_V2`
is absent.
