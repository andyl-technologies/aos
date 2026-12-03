# Crucible gate verification scope

Crucible separates fast in-process Rust unit tests (`checks.rust.crucible-*`) from live patched-QEMU determinism and performance checks (`checks.crucible.*` and `checks.fleet.crucible-*`). Unit tests and `SimDouble` fixtures exercise codec, state-machine, and error-handling logic; only live QEMU checks verify guest execution determinism.

## Live QEMU verification checks

- **`checks.crucible.phase2.gates.singleVmFingerprint`**: Runs the production Rust-plugin flight (`phase7.productionRustPluginFlight`) and QEMU fingerprint projection manifest check against packaged `qemu-crucible` and `libcrucible_qemu_plugin.so` under perturbed host scheduling.
- **`checks.fleet.crucible-e2e-determinism`** (`checks.crucible.phase4.gates.e2eDeterminism`): Runs the packaged `crucible` CLI, patched QEMU, and plugin under TCG across three host-pressure profiles on a three-VM fault scenario and verifies cross-profile byte-identical replay.
- **`checks.fleet.crucible-perf`**: Measures real packaged `crucible --backend qemu` batch throughput and exact checkpoint delta restore latency (`checks.crucible.phase2.qemuCheckpointDeltaFlight`).
- **`checks.crucible.phase1.gates.licenseBoundary`**, **`checks.crucible.phase2.gates.abiConformance`**, and **`checks.crucible.phase6.qemuPatchLicenseLedger`**: Enforce the Apache/GPL process boundary, versioned shmem/protocol ABIs, and QEMU patch license inventory.
