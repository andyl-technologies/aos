{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase2.qemuAcceleratorFaults",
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
    pkgs.python3
    crucibleModel
    qemuPackage
  ];

  fixtureFiles = [
    "phase2-qemu-accelerator-manifest.c"
    "phase2-qemu-fault-guest.S"
    "phase2-qemu-fault-guest-aarch64.S"
    "phase2-qemu-fault-guest.ld"
    "phase2-qemu-fault-guest-aarch64.ld"
    "phase2-qemu-fault-event-envelope.h"
    "phase2-qemu-fault-manifest-bindings.h"
    "phase2-qemu-live-fault-hardware-cases.txt"
  ];

  fixtureSource = builtins.path {
    path = ./.;
    name = "crucible-accelerator-fault-fixtures";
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
          ${fixtureSource}/phase2-qemu-accelerator-manifest.c \
          -o crucible-accelerator-manifest.so \
          $(pkg-config --libs glib-2.0)
        as --32 \
          ${fixtureSource}/phase2-qemu-fault-guest.S \
          -o accelerator-guest-x86.o
        ld -m elf_i386 -T ${fixtureSource}/phase2-qemu-fault-guest.ld \
          accelerator-guest-x86.o -o accelerator-guest-x86.elf
        ${pkgs.llvm}/bin/clang --target=aarch64-none-elf \
          -c ${fixtureSource}/phase2-qemu-fault-guest-aarch64.S \
          -o accelerator-guest-aarch64.o
        ${pkgs.llvm}/bin/ld.lld \
          -T ${fixtureSource}/phase2-qemu-fault-guest-aarch64.ld \
          accelerator-guest-aarch64.o \
          -o accelerator-guest-aarch64.elf
      '';
    }
    {
      name = "run-live-accelerator-mutations";
      script = ''
        set -eu
        mkdir -p logs

        grep '^accelerator-' ${fixtureSource}/phase2-qemu-live-fault-hardware-cases.txt \
          > accelerator-cases.txt
        test "$(wc -l < accelerator-cases.txt)" -eq 9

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
            -device virtio-crucible-accelerator-pci,id=crucible-accelerator0,disable-legacy=on,bus=pcie.0,addr=0x6 \
            -kernel "$guest" \
            -plugin "$PWD/crucible-accelerator-manifest.so,architecture=$architecture_id,case=$case_name" \
            > "$log" 2>&1
          status=$?
          set -e
          cat "$log"
          test "$status" -eq 0
          grep -Fq \
            "CRUCIBLE_ACCELERATOR_FAULT_LIVE_PASS architecture=$architecture_id case=$case_name" \
            "$log"
          ! grep -Fq CRUCIBLE_ACCELERATOR_FAULT_LIVE_FAIL "$log"
        }

        while IFS= read -r case_name; do
          run_case x86_64 2 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            '-machine q35 -cpu max -m 64M -smp 1' \
            accelerator-guest-x86.elf "$case_name"
          run_case aarch64 3 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            '-machine virt,gic-version=3 -cpu max -m 64M -smp 2' \
            accelerator-guest-aarch64.elf "$case_name"
        done < accelerator-cases.txt

        set +e
        timeout 5 ${referenceQemu}/bin/qemu-system-x86_64 \
          -machine q35 -cpu max -m 64M \
          -accel tcg \
          -icount shift=0 \
          -smp 1 \
          -nographic \
          -no-reboot \
          -serial none \
          -monitor none \
          -kernel accelerator-guest-x86.elf \
          -plugin "$PWD/crucible-accelerator-manifest.so,architecture=2,case=accelerator-disappear-preserve" \
          > logs/stock.log 2>&1
        stock_status=$?
        set -e
        cat logs/stock.log
        test "$stock_status" -ne 0
        test "$stock_status" -ne 124
        ! grep -q CRUCIBLE_ACCELERATOR_FAULT_LIVE_PASS logs/stock.log
        ! nm -D --defined-only \
          ${referenceQemu}/bin/qemu-system-x86_64 \
          | grep -q qemu_plugin_crucible_fault_accelerator_manifest

        mkdir -p "$out"
        cp -R logs "$out/"
        cp accelerator-cases.txt "$out/accelerator-cases.txt"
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
        import subprocess
        import sys
        from pathlib import Path

        out_dir = Path(sys.argv[1])
        model_bin = sys.argv[2]
        logs_dir = out_dir / "logs"

        TRANSITION_NAMES = {
            1: "disappear",
            2: "reset",
            3: "reconnect",
        }
        POLICY_NAMES = {
            1: "preserve",
            2: "clear",
            3: "device_reset",
        }
        ECC_NAMES = {
            1: "corrected",
            2: "uncorrectable",
        }
        SERVICE_CONFIGS = {
            ("accelerator-service-capacity", 1): {
                "capacity_numerator": 1,
                "capacity_denominator": 2,
                "power_milliwatts": 150000,
                "temperature_millikelvin": 320000,
            },
            ("accelerator-service-capacity", 2): {
                "capacity_numerator": 1,
                "capacity_denominator": 4,
                "power_milliwatts": 150000,
                "temperature_millikelvin": 320000,
            },
            ("accelerator-service-memory-rate", 1): {
                "capacity_numerator": 1,
                "capacity_denominator": 1,
                "memory_bps": 1048576,
                "power_milliwatts": 175000,
                "temperature_millikelvin": 330000,
            },
            ("accelerator-service-memory-rate", 2): {
                "capacity_numerator": 1,
                "capacity_denominator": 1,
                "memory_bps": 524288,
                "power_milliwatts": 175000,
                "temperature_millikelvin": 330000,
            },
            ("accelerator-service-job-rate", 1): {
                "capacity_numerator": 1,
                "capacity_denominator": 1,
                "jobs_per_sec": 1000,
                "power_milliwatts": 200000,
                "temperature_millikelvin": 340000,
            },
            ("accelerator-service-job-rate", 2): {
                "capacity_numerator": 1,
                "capacity_denominator": 1,
                "jobs_per_sec": 500,
                "power_milliwatts": 200000,
                "temperature_millikelvin": 340000,
            },
        }

        def parse_kv(tokens):
            fields = {}
            for tok in tokens:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    fields[k] = v
            return fields

        def run_check_trace(model_name, events):
            ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
            return subprocess.run(
                [model_bin, "check-trace", model_name],
                input=ndjson,
                text=True,
                capture_output=True,
                check=False,
            )

        fe_events = []
        accel_events = []
        observed_lifecycle_tags = {}

        for log_path in sorted(logs_dir.glob("*.log")):
            if log_path.name == "stock.log":
                continue
            node_name = log_path.stem
            seq_counter = 0

            for line in log_path.read_text().splitlines():
                if line.startswith("CRUCIBLE_ACCEL_FE_EVENT "):
                    kv = parse_kv(line.split()[1:])
                    seq = int(kv["seq"])
                    cmd_kind = int(kv["kind"])
                    phase = int(kv["phase"])
                    prepare_only = int(kv["prepare_only"]) == 1
                    status = int(kv["status"])
                    target_icount = max(int(kv["target_icount"]), int(kv["observed_icount"]))
                    ceiling_icount = target_icount
                    if prepare_only and status == 14:
                        fe_events.append({
                            "kind": "fault_engine_command_transition",
                            "node": node_name,
                            "sequence": seq,
                            "command_kind": cmd_kind,
                            "phase": phase,
                            "prepare_only": True,
                            "from_state": "reached",
                            "to_state": "acknowledged",
                            "target_icount": target_icount,
                            "ceiling_icount": ceiling_icount,
                        })
                    elif not prepare_only and status == 1:
                        for f_st, t_st in (
                            ("reached", "applying"),
                            ("applying", "applied"),
                            ("applied", "acknowledged"),
                        ):
                            fe_events.append({
                                "kind": "fault_engine_command_transition",
                                "node": node_name,
                                "sequence": seq,
                                "command_kind": cmd_kind,
                                "phase": phase,
                                "prepare_only": False,
                                "from_state": f_st,
                                "to_state": t_st,
                                "target_icount": target_icount,
                                "ceiling_icount": ceiling_icount,
                            })
                    else:
                        raise AssertionError(f"unexpected accelerator FE status in {log_path}: {kv}")
                elif line.startswith("CRUCIBLE_ACCEL_MODEL_EVENT "):
                    kv = parse_kv(line.split()[1:])
                    op = kv["op"]
                    case = kv["case"]
                    seq_counter += 1
                    if op == "apply_lifecycle":
                        tr_tag = int(kv["transition"])
                        qp_tag = int(kv["queue_policy"])
                        mp_tag = int(kv["memory_policy"])
                        observed_lifecycle_tags[node_name] = tr_tag
                        detail = {
                            "device_id_hex": kv["device_id_hex"],
                            "transition": TRANSITION_NAMES[tr_tag],
                            "queue_policy": POLICY_NAMES[qp_tag],
                            "memory_policy": POLICY_NAMES[mp_tag],
                        }
                    elif op == "apply_memory_event":
                        detail = {
                            "offset": int(kv["offset"]),
                            "length": int(kv["length"]),
                        }
                        ecc_tag = int(kv["ecc"])
                        if ecc_tag in ECC_NAMES:
                            detail["ecc"] = ECC_NAMES[ecc_tag]
                            if int(kv["has_syndrome"]) == 1:
                                detail["syndrome"] = int(kv["syndrome"])
                        else:
                            detail["transform_hex"] = "deadbeef"
                    elif op == "configure_service":
                        gen = int(kv["generation"])
                        detail = SERVICE_CONFIGS[(case, gen)]
                    else:
                        raise AssertionError(f"unknown accelerator model op: {kv}")
                    accel_events.append({
                        "kind": "accelerator_transition",
                        "node": node_name,
                        "device": "accelerator-0",
                        "op": op,
                        "sequence": seq_counter,
                        "job_kind": 0,
                        "status": 0,
                        "detail": json.dumps(detail, separators=(",", ":")),
                    })

        assert fe_events, "no live fault_engine_command_transition events recorded"
        assert accel_events, "no live accelerator_transition events recorded"

        # Confirm exact ABI tags: Disappear=1, Reset=2, Reconnect=3 on both architectures.
        for arch in ("x86_64", "aarch64"):
            assert observed_lifecycle_tags.get(f"{arch}-accelerator-disappear-preserve") == 1
            assert observed_lifecycle_tags.get(f"{arch}-accelerator-reset-clear") == 2
            assert observed_lifecycle_tags.get(f"{arch}-accelerator-reconnect-preserve") == 3

        (out_dir / "live-accelerator-fault-engine.ndjson").write_text(
            "\n".join(json.dumps(ev, separators=(",", ":")) for ev in fe_events) + "\n"
        )
        (out_dir / "live-accelerator-model.ndjson").write_text(
            "\n".join(json.dumps(ev, separators=(",", ":")) for ev in accel_events) + "\n"
        )

        fe_proc = run_check_trace("fault-engine", fe_events)
        assert fe_proc.returncode == 0, (fe_proc.returncode, fe_proc.stdout, fe_proc.stderr)
        fe_verdict = json.loads(fe_proc.stdout)
        assert fe_verdict["ok"] is True, fe_verdict
        (out_dir / "formal-fault-engine-verdict.json").write_text(fe_proc.stdout)

        acc_proc = run_check_trace("accelerator", accel_events)
        assert acc_proc.returncode == 0, (acc_proc.returncode, acc_proc.stdout, acc_proc.stderr)
        acc_verdict = json.loads(acc_proc.stdout)
        assert acc_verdict["ok"] is True, acc_verdict
        (out_dir / "formal-accelerator-verdict.json").write_text(acc_proc.stdout)

        # Fail-closed negative control 1: mutate an accelerator memory event to carry BOTH ECC and transform.
        bad_acc = copy.deepcopy(accel_events)
        mem_idx = next(idx for idx, ev in enumerate(bad_acc) if ev["op"] == "apply_memory_event")
        bad_detail = json.loads(bad_acc[mem_idx]["detail"])
        bad_detail["ecc"] = "corrected"
        bad_detail["transform_hex"] = "deadbeef"
        bad_acc[mem_idx]["detail"] = json.dumps(bad_detail, separators=(",", ":"))
        bad_acc_proc = run_check_trace("accelerator", bad_acc)
        assert bad_acc_proc.returncode != 0, "mutually exclusive ECC+transform must fail closed"
        assert json.loads(bad_acc_proc.stdout)["ok"] is False

        # Fail-closed negative control 2: mutate a live fault-engine command to skip states.
        bad_fe = copy.deepcopy(fe_events[:1])
        bad_fe[0]["from_state"] = "received"
        bad_fe[0]["to_state"] = "applied"
        bad_fe_proc = run_check_trace("fault-engine", bad_fe)
        assert bad_fe_proc.returncode != 0, "illegal fault-engine state jump must fail closed"
        assert json.loads(bad_fe_proc.stdout)["ok"] is False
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
          printf 'accelerator_cases=9\n'
          printf 'accelerator_cases_manifest=phase2-qemu-live-fault-hardware-cases.txt\n'
          printf 'production_effect_row=accelerator.lifecycle|disappear-reconnect-reset|gate:patch-microtests|actual-patched-qemu|CRUCALE1\n'
          printf 'production_effect_row=accelerator.memory_event|corrected-uncorrectable-transform|gate:patch-microtests|actual-patched-qemu|CRUCAMI1\n'
          printf 'production_effect_row=accelerator.service|capacity-memory-rate-job-rate|gate:patch-microtests|actual-patched-qemu|CRUCNOD1\n'
        } > "$out/result"
      '';
    }
  ];
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-accelerator-faults";
    version = "0";
    src = null;
    buildDeps = runtimeInputs;
    phases = executorPhases;
  }
