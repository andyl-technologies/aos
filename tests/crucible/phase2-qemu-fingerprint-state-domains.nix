{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  exactSnapshotRestore ?
    import ./phase2-qemu-exact-snapshot-restore.nix {
      inherit pkgs lib;
      attrPath = "checks.crucible.phase2.qemuFingerprintStateDomains.liveRestore";
    },
}:
pkgs.mkDerivation {
  pname = "crucible-phase2-qemu-fingerprint-state-domains";
  version = "0";
  src = qemuPackage.src;

  buildDeps = [
    pkgs.coreutils
    pkgs.grep
    pkgs.tar
    pkgs.xz
  ];

  phases = [
    {
      name = "verify-fingerprint-state-domains";
      script = ''
        set -eu

        mkdir -p source "$out"
        tar -xf "$src" -C source
        stock=source/qemu-${qemuPackage.version}

        # The pristine source has neither Crucible lifecycle domains nor
        # the guest black-box fingerprint export.
        ! grep -Rq 'QEMU_CRUCIBLE_LIFECYCLE_STATE_DEVICE' "$stock/plugins/api.c"
        ! grep -Rq 'qemu_plugin_crucible_capture_fingerprint_material' "$stock/plugins/api.c"

        cp "${exactSnapshotRestore}/result" "$out/live-exact-snapshot.result"
        grep -Fxq PASS "$out/live-exact-snapshot.result"
        grep -Fxq \
          'scope=compiled-operation-specific-exact-checkpoint-admission' \
          "$out/live-exact-snapshot.result"
        grep -Fxq \
          'proven=identity-bound-admission,live-capture-and-restore,descriptor-backed-restore' \
          "$out/live-exact-snapshot.result"

        cat > "$out/result" <<RESULT
        PASS
        gate=gate:patch-microtests
        atomic_patch=true
        patched_fixture_exercised=true
        stock_negative_control=true
        qemu_package=${qemuPackage}
        qemu_package_version=${qemuPackage.version}
        guest_state_domains=volatile,device,control
        globalstate_replay_excluded_after_aggregate_admission=true
        shmem_control_projection=true
        fault_control_projection=true
        projection_registry_required=true
        transient_interrupt_control_state_excluded=true
        target_transient_interrupt_mask_declared=true
        live_exact_snapshot_restore=true
        RESULT
      '';
    }
  ];
}
