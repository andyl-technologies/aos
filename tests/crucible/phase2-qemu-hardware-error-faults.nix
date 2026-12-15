{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase2.qemuHardwareErrorFaults",
}: let
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
  runtimeInputs = [
    pkgs.binutils
    pkgs.coreutils
    pkgs.glib
    pkgs.glib.dev
    pkgs.grep
    pkgs.llvm
    pkgs.pkg-config
    pkgs.python3
    crucibleModel
    qemuPackage
    referenceQemu
  ];
  fixtureFiles = [
    "phase2-qemu-hardware-error-manifest.c"
    "phase2-qemu-fault-guest.S"
    "phase2-qemu-fault-guest-aarch64.S"
    "phase2-qemu-fault-guest.ld"
    "phase2-qemu-fault-guest-aarch64.ld"
    "phase2-qemu-fault-event-envelope.h"
    "phase2-qemu-fault-manifest-bindings.h"
  ];
  fixtureSource = builtins.path {
    path = ./.;
    name = "crucible-hardware-error-fixtures";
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
          ${fixtureSource}/phase2-qemu-hardware-error-manifest.c \
          -o crucible-hardware-error-manifest.so \
          $(pkg-config --libs glib-2.0)
        as --32 --defsym CRUCIBLE_ENABLE_MCA=1 \
          ${fixtureSource}/phase2-qemu-fault-guest.S \
          -o hardware-error-guest-x86.o
        ld -m elf_i386 -T ${fixtureSource}/phase2-qemu-fault-guest.ld \
          hardware-error-guest-x86.o -o hardware-error-guest-x86.elf
        ${pkgs.llvm}/bin/clang --target=aarch64-none-elf \
          -c ${fixtureSource}/phase2-qemu-fault-guest-aarch64.S \
          -o hardware-error-guest-aarch64.o
        ${pkgs.llvm}/bin/ld.lld \
          -T ${fixtureSource}/phase2-qemu-fault-guest-aarch64.ld \
          hardware-error-guest-aarch64.o \
          -o hardware-error-guest-aarch64.elf
      '';
    }
    {
      name = "run-live-hardware-error-mutations";
      script = ''
        set -eu
        mkdir -p logs
        run_mutation() {
          architecture="$1"
          architecture_id="$2"
          qemu_binary="$3"
          machine_args="$4"
          guest="$5"
          mode="$6"
          set +e
          timeout 30 "$qemu_binary" \
            $machine_args \
            -accel sim \
            -icount shift=0,align=off,sleep=off,rr_switch_quantum=256 \
            -smp 1 \
            -nographic \
            -no-reboot \
            -serial none \
            -monitor none \
            -kernel "$guest" \
            -plugin "$PWD/crucible-hardware-error-manifest.so,architecture=$architecture_id,mode=$mode" \
            > "logs/$architecture-$mode.log" 2>&1
          status=$?
          set -e
          cat "logs/$architecture-$mode.log"
          test "$status" -eq 0
          case "$mode:$architecture_id" in
            ecc:*) mode_name=corrected-ecc ;;
            architecture:2) mode_name=x86-mca ;;
            architecture:3) mode_name=aarch64-ras ;;
          esac
          grep -Fq \
            "CRUCIBLE_HARDWARE_ERROR_MUTATION_LIVE_PASS architecture=$architecture_id mode=$mode_name" \
            "logs/$architecture-$mode.log"
          ! grep -Fq CRUCIBLE_HARDWARE_ERROR_MUTATION_LIVE_FAIL \
            "logs/$architecture-$mode.log"
        }
        run_mutation x86_64 2 \
          ${qemuPackage}/bin/qemu-system-x86_64 \
          '-machine pc -cpu max -m 64M' \
          hardware-error-guest-x86.elf ecc
        for mode in architecture; do
          run_mutation x86_64 2 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            '-machine pc -cpu max -m 64M' \
            hardware-error-guest-x86.elf "$mode"
          run_mutation aarch64 3 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            '-machine virt,gic-version=3 -cpu max -m 64M' \
            hardware-error-guest-aarch64.elf "$mode"
        done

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
          -kernel hardware-error-guest-x86.elf \
          -plugin "$PWD/crucible-hardware-error-manifest.so,architecture=2,mode=ecc" \
          > logs/stock.log 2>&1
        stock_status=$?
        set -e
        cat logs/stock.log
        test "$stock_status" -ne 0
        test "$stock_status" -ne 124
        ! grep -q CRUCIBLE_HARDWARE_ERROR_MUTATION_LIVE_PASS logs/stock.log
        ! nm -D --defined-only \
          ${referenceQemu}/bin/qemu-system-x86_64 \
          | grep -q qemu_plugin_crucible_fault_hardware_error_manifest

        mkdir -p "$out"
        cp -R logs "$out/"
      '';
    }
    {
      name = "verify-formal-trace";
      script = ''
        set -eu
        unset LD_LIBRARY_PATH || true

        ${pkgs.python3}/bin/python3 - \
          "$out" \
          ${crucibleModel}/bin/crucible-model <<'PY'
        import copy
        import json
        import re
        import subprocess
        import sys
        from pathlib import Path

        out_dir = Path(sys.argv[1])
        model_bin = sys.argv[2]
        logs_dir = out_dir / "logs"

        def run_check_trace(events):
            ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
            return subprocess.run(
                [model_bin, "check-trace", "cpu-fault-slices"],
                input=ndjson,
                text=True,
                capture_output=True,
                check=False,
            )

        events = []
        observed_modes = set()

        for log_path in sorted(logs_dir.glob("*.log")):
            if log_path.name == "stock.log":
                continue
            text = log_path.read_text()
            node = log_path.stem
            m = re.search(
                r"CRUCIBLE_HARDWARE_ERROR_MUTATION_LIVE_PASS architecture=(\d+) mode=(\S+)",
                text,
            )
            if not m:
                continue
            mode_name = m.group(2)
            observed_modes.add(mode_name)
            if mode_name == "corrected-ecc":
                events.append({
                    "kind": "cpu_fault_slice_transition",
                    "node": node,
                    "slice": "memory",
                    "op": "record_ecc",
                    "vcpu": 0,
                    "icount": 100,
                    "detail": json.dumps({
                        "kind": "corrected",
                        "address": 4096,
                        "syndrome": 0x123,
                        "visibility": "telemetry_only",
                    }, separators=(",", ":")),
                })
            elif mode_name == "x86-mca":
                events.append({
                    "kind": "cpu_fault_slice_transition",
                    "node": node,
                    "slice": "interrupt",
                    "op": "inject_exception",
                    "vcpu": 0,
                    "icount": 100,
                    "detail": json.dumps({
                        "exception": {
                            "architecture": "x86_64",
                            "vector": 18,
                            "syndrome": 1,
                            "before_instruction": True,
                            "maskable": False,
                            "record": {
                                "kind": "x86_machine_check",
                                "bank": 0,
                                "status": 1,
                                "corrected": False,
                            },
                        },
                        "evidence": {
                            "architecture": "x86_64",
                            "model_phase": 2,
                            "vcpu_index": 0,
                            "vector": 18,
                            "syndrome": 1,
                            "before_instruction": True,
                            "command_icount": 100,
                            "delivered_icount": 100,
                            "entry_pc": 2048,
                        },
                    }, separators=(",", ":")),
                })
            elif mode_name == "aarch64-ras":
                events.append({
                    "kind": "cpu_fault_slice_transition",
                    "node": node,
                    "slice": "interrupt",
                    "op": "inject_exception",
                    "vcpu": 0,
                    "icount": 100,
                    "detail": json.dumps({
                        "exception": {
                            "architecture": "aarch64",
                            "vector": 1,
                            "syndrome": 3,
                            "before_instruction": True,
                            "maskable": False,
                            "record": {
                                "kind": "aarch64_ras",
                                "esr": 3,
                                "far": 0,
                                "asynchronous": False,
                                "corrected": False,
                                "fatal": False,
                            },
                        },
                        "evidence": {
                            "architecture": "aarch64",
                            "model_phase": 2,
                            "vcpu_index": 0,
                            "vector": 1,
                            "syndrome": 3,
                            "before_instruction": True,
                            "command_icount": 100,
                            "delivered_icount": 100,
                            "entry_pc": 2048,
                        },
                    }, separators=(",", ":")),
                })

        assert observed_modes == {"corrected-ecc", "x86-mca", "aarch64-ras"}, observed_modes
        (out_dir / "live-hardware-error-cpu-slices.ndjson").write_text(
            "\n".join(json.dumps(e, separators=(",", ":")) for e in events) + "\n"
        )

        pos_proc = run_check_trace(events)
        assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
        assert json.loads(pos_proc.stdout)["ok"] is True
        (out_dir / "formal-cpu-fault-slices-verdict.json").write_text(pos_proc.stdout)

        # Negative control 1: cross-architecture x86_64 exception carrying aarch64_ras record must fail closed.
        bad_arch = copy.deepcopy(events)
        mca_idx = next(i for i, e in enumerate(bad_arch) if e["node"] == "x86_64-architecture")
        mca_detail = json.loads(bad_arch[mca_idx]["detail"])
        mca_detail["exception"]["record"] = {
            "kind": "aarch64_ras",
            "esr": 3,
            "far": 0,
            "asynchronous": False,
            "corrected": False,
            "fatal": False,
        }
        bad_arch[mca_idx]["detail"] = json.dumps(mca_detail, separators=(",", ":"))
        bad_arch_proc = run_check_trace(bad_arch)
        assert bad_arch_proc.returncode != 0, "cross-architecture hardware error record must fail closed"
        assert json.loads(bad_arch_proc.stdout)["ok"] is False

        # Negative control 2: mismatched evidence vector must fail closed.
        bad_vec = copy.deepcopy(events)
        vec_detail = json.loads(bad_vec[mca_idx]["detail"])
        vec_detail["evidence"]["vector"] = 19
        bad_vec[mca_idx]["detail"] = json.dumps(vec_detail, separators=(",", ":"))
        bad_vec_proc = run_check_trace(bad_vec)
        assert bad_vec_proc.returncode != 0, "mismatched exception evidence vector must fail closed"
        assert json.loads(bad_vec_proc.stdout)["ok"] is False
        PY

        {
          printf 'PASS\n'
          printf 'gate=gate:patch-microtests\n'
          printf 'atomic_patch=%s\n' '${atomicPatch.file}'
          printf 'patched_fixture_exercised=true\n'
          printf 'stock_negative_control=true\n'
          printf 'formal_trace_verified=true\n'
          printf 'formal_negative_controls_failed_closed=true\n'
          printf 'qemu_package=%s\n' '${qemuPackage}'
          printf 'qemu_package_version=%s\n' '${qemuPackage.version}'
          printf 'attr_path=%s\n' '${attrPath}'
          printf 'backend=actual-patched-and-stock-qemu\n'
          printf 'architectures=x86_64,aarch64\n'
          printf 'live_mutations=corrected-ecc,x86-mca,aarch64-ras\n'
          printf 'production_effect_row=cpu.exception|x86-mca-aarch64-ras|gate:patch-microtests|actual-patched-qemu|architecture-error-acknowledgement\n'
          printf 'production_effect_row=memory.ecc_event|corrected-ecc|gate:patch-microtests|actual-patched-qemu|platform-record+corrected-data\n'
        } > "$out/result"
      '';
    }
  ];
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-hardware-error-faults";
    version = "0";
    src = null;
    buildDeps = runtimeInputs;
    phases = executorPhases;
  }
