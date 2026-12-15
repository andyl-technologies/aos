{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  attrPath ? "checks.crucible.phase2.qemuClockFaults",
}: let
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;

  # The stock negative control is referenced by path below; keeping it out of
  # buildDeps prevents its public plugin header from shadowing qemuPackage.
  runtimeInputs = [
    pkgs.binutils
    pkgs.coreutils
    pkgs.glib
    pkgs.glib.dev
    pkgs.grep
    pkgs.llvm
    pkgs.pkg-config
    qemuPackage
  ];

  fixtureFiles = [
    "phase2-qemu-clock-manifest.c"
    "phase2-qemu-clock-guest.S"
    "phase2-qemu-clock-guest-aarch64.S"
    "phase2-qemu-fault-guest.ld"
    "phase2-qemu-fault-guest-aarch64.ld"
    "phase2-qemu-fault-event-envelope.h"
    "phase2-qemu-fault-manifest-bindings.h"
    "phase2-qemu-live-fault-hardware-cases.txt"
  ];

  fixtureSource = builtins.path {
    path = ./.;
    name = "crucible-clock-fault-fixtures";
    filter = path: type:
      (type == "directory" && path == toString ./.)
      || builtins.elem (builtins.baseNameOf path) fixtureFiles;
  };

  executorPhases = [
    {
      name = "build-live-probe";
      script = ''
        set -eu
        "$CC" -shared -fPIC -Wall -Wextra -Werror \
          -I${qemuPackage}/include/qemu \
          -I${qemuPackage}/include \
          -I${fixtureSource} \
          $(pkg-config --cflags glib-2.0) \
          ${fixtureSource}/phase2-qemu-clock-manifest.c \
          -o crucible-clock-manifest.so \
          $(pkg-config --libs glib-2.0)
        as --32 \
          ${fixtureSource}/phase2-qemu-clock-guest.S \
          -o clock-guest-x86.o
        ld -m elf_i386 -T ${fixtureSource}/phase2-qemu-fault-guest.ld \
          clock-guest-x86.o -o clock-guest-x86.elf
        ${pkgs.llvm}/bin/clang --target=aarch64-none-elf \
          -c ${fixtureSource}/phase2-qemu-clock-guest-aarch64.S \
          -o clock-guest-aarch64.o
        ${pkgs.llvm}/bin/ld.lld \
          -T ${fixtureSource}/phase2-qemu-fault-guest-aarch64.ld \
          clock-guest-aarch64.o \
          -o clock-guest-aarch64.elf
      '';
    }
    {
      name = "run-live-clock-mutations";
      script = ''
        set -eu
        mkdir -p logs

        grep '^clock-' ${fixtureSource}/phase2-qemu-live-fault-hardware-cases.txt \
          > clock-cases.txt
        test "$(wc -l < clock-cases.txt)" -eq 14

        run_case() {
          architecture="$1"
          architecture_id="$2"
          qemu_binary="$3"
          machine_args="$4"
          guest="$5"
          case_name="$6"
          log="logs/$architecture-$case_name.log"
          set +e
          timeout 30 "$qemu_binary" \
            $machine_args \
            -accel sim \
            -icount shift=0,align=off,sleep=off,rr_switch_quantum=256 \
            -nographic \
            -no-reboot \
            -serial none \
            -monitor none \
            -kernel "$guest" \
            -plugin "$PWD/crucible-clock-manifest.so,architecture=$architecture_id,case=$case_name" \
            > "$log" 2>&1
          status=$?
          set -e
          cat "$log"
          test "$status" -eq 0
          grep -Fq \
            "CRUCIBLE_CLOCK_FAULT_LIVE_PASS architecture=$architecture_id case=$case_name" \
            "$log"
          ! grep -Fq CRUCIBLE_CLOCK_FAULT_LIVE_FAIL "$log"
        }

        while IFS= read -r case_name; do
          run_case x86_64 2 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            '-machine pc -cpu max -m 64M -smp 1' \
            clock-guest-x86.elf "$case_name"
          run_case aarch64 3 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            '-machine virt,gic-version=3 -cpu max -m 64M -smp 2' \
            clock-guest-aarch64.elf "$case_name"
        done < clock-cases.txt

        set +e
        timeout 5 ${referenceQemu}/bin/qemu-system-x86_64 \
          -machine pc -cpu max -m 64M \
          -accel tcg \
          -icount shift=0 \
          -smp 1 \
          -nographic \
          -no-reboot \
          -serial none \
          -monitor none \
          -kernel clock-guest-x86.elf \
          -plugin "$PWD/crucible-clock-manifest.so,architecture=2,case=clock-offset-clamp-fire" \
          > logs/stock.log 2>&1
        stock_status=$?
        set -e
        cat logs/stock.log
        test "$stock_status" -ne 0
        test "$stock_status" -ne 124
        ! grep -q CRUCIBLE_CLOCK_FAULT_LIVE_PASS logs/stock.log
        ! nm -D --defined-only \
          ${referenceQemu}/bin/qemu-system-x86_64 \
          | grep -q qemu_plugin_crucible_fault_clock_manifest

        mkdir -p "$out"
        cp -R logs "$out/"
        cp clock-cases.txt "$out/clock-cases.txt"
        {
          printf 'PASS\n'
          printf 'gate=gate:patch-microtests\n'
          printf 'atomic_patch=%s\n' '${atomicPatch.file}'
          printf 'patched_fixture_exercised=true\n'
          printf 'stock_negative_control=true\n'
          printf 'qemu_package=%s\n' '${qemuPackage}'
          printf 'qemu_package_version=%s\n' '${qemuPackage.version}'
          printf 'attr_path=%s\n' '${attrPath}'
          printf 'backend=actual-patched-and-stock-qemu\n'
          printf 'architectures=x86_64,aarch64\n'
          printf 'clock_cases=14\n'
          printf 'clock_cases_manifest=phase2-qemu-live-fault-hardware-cases.txt\n'
          printf 'production_effect_row=clock.transform|offset-drift-jump-freeze-jitter-wander|gate:patch-microtests|actual-patched-qemu|CRUCCIM2+CRUCCRE2\n'
          printf 'production_effect_row=clock.source_state|degraded-healthy-failed-stop-read-error-fallback-slew|gate:patch-microtests|actual-patched-qemu|CRUCCSE2+CRUCCRE2\n'
        } > "$out/result"
      '';
    }
  ];
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-clock-faults";
    version = "0";
    src = null;
    buildDeps = runtimeInputs;
    phases = executorPhases;
  }
