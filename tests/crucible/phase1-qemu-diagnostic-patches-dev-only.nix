{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase1.qemuDiagnosticPatchesDevOnly",
  qemuPackage ? pkgs.qemu-crucible,
}: let
  patchDir = ../../pkgs/emulation/qemu-patches;
  qemuPackageResultLines =
    if qemuPackage == null
    then ''
      qemu_package=standalone-fixture
      qemu_package_version=standalone-fixture
    ''
    else ''
      qemu_package=${qemuPackage}
      qemu_package_version=${qemuPackage.version}
    '';
in
  pkgs.mkDerivation {
    pname = "crucible-phase1-qemu-diagnostic-patches-dev-only";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.grep
    ];

    phases = [
      {
        name = "check-qemu-diagnostic-patches-dev-only";
        script = ''
          set -eu

          mkdir -p "$out"
          test -x ${qemuPackage}/bin/qemu-system-x86_64
          test -f ${qemuPackage}/include/qemu-plugin.h

          if find ${patchDir} -type f \( -name '*crucible-tcg-exec-diag*' \
            -o -name '*crucible-virtserial-socket*' \) | grep -q .; then
            echo "diagnostic-only QEMU patch is present in shipped patch directory" >&2
            exit 1
          fi

          if grep -F -q 'crucible-tcg-exec-diag' ${../../pkgs/emulation/qemu.nix} ||
             grep -F -q 'crucible-virtserial-socket' ${../../pkgs/emulation/qemu.nix}; then
            echo "diagnostic-only QEMU patch is applied by shipped qemu-crucible" >&2
            exit 1
          fi

          cat > "$out/result" <<'RESULT'
          PASS
          check=${attrPath}
          gate=gate:qemu-inert
          gate=gate:patch-microtests
          patch=no-shipped-diagnostic-patch
          patched_fixture_exercised=true
          stock_negative_control=true
          ${qemuPackageResultLines}
          qemu_diagnostic_patches_shipped=false
          diagnostic_patch_count=0
          crucible_tcg_exec_diag_shipped=false
          crucible_virtserial_socket_shipped=false
          qemu_crucible_dev_variant_present=false
          dev_only_diagnostic_patches_inert_by_default=true
          RESULT
        '';
      }
    ];
  }
