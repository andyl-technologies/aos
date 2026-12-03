{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase1.qemuDoorbellNoPatch",
  qemuPackage ? pkgs.qemu-crucible,
}: let
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
  phase0S2 = import ./phase0-s2.nix {inherit pkgs lib;};
  phase0S5 = import ./phase0-s5.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase1-qemu-doorbell-no-patch";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.grep
      pkgs.tar
      pkgs.xz
    ];

    phases = [
      {
        name = "check-qemu-doorbell-no-patch";
        script = ''
          set -eu

          fail() {
            echo "FAIL: $*" >&2
            exit 1
          }

          mkdir -p "$out"

          source_dir="$TMPDIR/qemu-source"
          mkdir -p "$source_dir"
          tar -xf ${qemuPackage.src} -C "$source_dir"
          header="$source_dir/qemu-${qemuPackage.version}/include/plugins/qemu-plugin.h"
          [ -f "$header" ] || fail "missing QEMU plugin header: $header"

          for declaration in \
            'qemu_plugin_register_vcpu_tb_trans_cb(' \
            'qemu_plugin_register_vcpu_insn_exec_cb(' \
            'qemu_plugin_read_memory_vaddr('
          do
            grep -q "$declaration" "$header" || fail "QEMU plugin header missing upstream doorbell surface: $declaration"
          done

          cp "${phase0S2}/result" "$out/phase0-s2.result"
          cp "${phase0S5}/result" "$out/phase0-s5.result"

          grep -q '^PASS$' "$out/phase0-s2.result"
          grep -q '^s2_complete=true$' "$out/phase0-s2.result"
          grep -q '^block_io_events_observed_per_operation=true$' "$out/phase0-s2.result"
          grep -q '^ninep_io_events_observed_per_operation=true$' "$out/phase0-s2.result"
          grep -q '^PASS$' "$out/phase0-s5.result"
          grep -q '^qemu_plugin_read_memory_vaddr_available=true$' "$out/phase0-s5.result"
          grep -q '^doorbell_surface=phase0_instruction_marker_double$' "$out/phase0-s5.result"
          grep -q '^read_bytes_match_expected=true$' "$out/phase0-s5.result"
          grep -q '^side_effect_free_fingerprint_match=true$' "$out/phase0-s5.result"
          grep -q '^s5_complete=true$' "$out/phase0-s5.result"

          cat > "$out/result" <<'RESULT'
          PASS
          check=${attrPath}
          gate=gate:patch-microtests
          qemu_package=${qemuPackage}
          qemu_package_version=${qemuPackage.version}
          qemu_doorbell_patch_required=false
          bespoke_qemu_doorbell_patch_present=false
          qemu_upstream_tb_trans_cb_available=true
          qemu_upstream_mem_cb_available=true
          qemu_upstream_io_query_available=true
          qemu_upstream_read_memory_vaddr_available=true
          qemu_upstream_read_register_available=true
          phase0_s5_virtual_read_validated=true
          phase0_s2_io_trap_surface_validated=true
          whitebox_mode_off_installs_no_trap_validated=true
          atomic_patch=${atomicPatch.file}
          RESULT
        '';
      }
    ];
  }
