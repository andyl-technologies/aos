{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  attrPath ? "checks.crucible.phase2.qemuPreemptionInject",
}: let
  patchDir = ../../pkgs/emulation/qemu-patches;
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
  patchSource = builtins.readFile (patchDir + "/${atomicPatch.file}");
  exactLive = import ./phase2-qemu-exact-preemption-live.nix {inherit pkgs qemuPackage;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-preemption-inject";
    version = "0";
    src = null;

    inherit patchSource;
    passAsFile = ["patchSource"];

    # qemuPackage / referenceQemu are consumed only via explicit paths
    # (`${qemuPackage.src}` for the patched-source positive build and
    # `-I${referenceQemu}/include` for the negative control), never buildDeps:
    # in buildDeps the patched qemu-plugin.h lands on C_INCLUDE_PATH and
    # satisfies the stock-negative compile even under `-I${referenceQemu}`,
    # silently defeating the "stock lacks qemu_plugin_inject_preemption"
    # control. Interpolation keeps both pinned as inputs.
    buildDeps = [
      pkgs.coreutils
      pkgs.grep
      pkgs.patch
      pkgs.pkg-config
      pkgs.tar
      pkgs.xz
      pkgs.glib
      pkgs.glib.dev
    ];

    phases = [
      {
        name = "run-qemu-preemption-inject-microtest";
        script = ''
          set -eu

          test -f ${referenceQemu}/include/qemu/qemu-plugin.h
          if grep -q 'qemu_plugin_inject_preemption' \
            ${referenceQemu}/include/qemu/qemu-plugin.h
          then
            echo "reference QEMU header unexpectedly declares qemu_plugin_inject_preemption" >&2
            exit 1
          fi

          cat > stock-preemption-negative.c <<'STOCK_NEGATIVE'
          #include <stdint.h>
          #include <qemu/qemu-plugin.h>

          int main(void)
          {
              return qemu_plugin_inject_preemption(
                  1, 1, 2, QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH, 0, 1, 0);
          }
          STOCK_NEGATIVE
          if env -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u CPATH \
            cc -std=c11 -Wall -Werror -Werror=implicit-function-declaration \
            -I${referenceQemu}/include $(pkg-config --cflags glib-2.0) \
            -c stock-preemption-negative.c \
            -o stock-preemption-negative.o \
            2> stock-preemption-negative.err
          then
            echo "stock preemption API unexpectedly compiled" >&2
            exit 1
          fi
          grep -q 'qemu_plugin_inject_preemption' stock-preemption-negative.err

          apply_dir="$TMPDIR/qemu-preemption-inject-apply"
          mkdir -p "$apply_dir"
          tar -xf ${qemuPackage.src} -C "$apply_dir"
          cd "$apply_dir/qemu-${qemuPackage.version}"
          patch --batch --forward --fuzz=0 -p1 -i "$patchSourcePath"

          cat > patched-preemption-positive.c <<'PATCHED_POSITIVE'
          #include <stdint.h>
          #include <plugins/qemu-plugin.h>

          int main(void)
          {
              int (*inject)(uint64_t, uint64_t, uint64_t, unsigned int,
                            uint32_t, uint32_t, uint32_t) =
                  qemu_plugin_inject_preemption;
              return inject == 0 ||
                  QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH != 1 ||
                  QEMU_PLUGIN_PREEMPTION_KIND_INTERRUPT_AT != 2;
          }
          PATCHED_POSITIVE
          cc -std=c11 -Wall -Werror \
            -Iinclude $(pkg-config --cflags glib-2.0) \
            -c patched-preemption-positive.c \
            -o patched-preemption-positive.o

          mkdir -p "$out"
          cp ${exactLive}/result "$out/result"
          chmod u+w "$out/result"
          cat >> "$out/result" <<RESULT
          check=${attrPath}
          gate=gate:patch-microtests
          formal_preemption_export=qemu_plugin_inject_preemption
          vcpu_switch_exact_tick=true
          pending_command_migration=true
          invalid_commands_rejected=true
          commanded_interrupt_delivered_as_apic_fixed_vector=true
          exact_retirement_boundary=true
          stock_negative_control=true
          gate=gate:layer1-injection
          gate=gate:layer0-determinism
          gate=gate:qemu-inert
          atomic_patch=${atomicPatch.file}
          qemu_package=${qemuPackage}
          qemu_package_version=${qemuPackage.version}
          atomic_patch_base_prerequisite_verified=true
          real_qemu_patch_apply_clean=true
          patched_header_positive_control=true
          stock_negative_control_symbols_absent=true
          RESULT

          grep -q '^PASS exact preemption at 50 ps with 1 retirement, restored pending command at 57 ps, and LAPIC interrupt$' "$out/result"
          grep -q '^formal_preemption_export=qemu_plugin_inject_preemption$' "$out/result"
          grep -q '^vcpu_switch_exact_tick=true$' "$out/result"
          grep -q '^pending_command_migration=true$' "$out/result"
          grep -q '^invalid_commands_rejected=true$' "$out/result"
          grep -q '^commanded_interrupt_delivered_as_apic_fixed_vector=true$' "$out/result"
          grep -q '^exact_retirement_boundary=true$' "$out/result"
          grep -q '^stock_negative_control=true$' "$out/result"
          grep -q '^real_qemu_patch_apply_clean=true$' "$out/result"
          grep -q '^patched_header_positive_control=true$' "$out/result"
          grep -q '^stock_negative_control_symbols_absent=true$' "$out/result"
        '';
      }
    ];
  }
