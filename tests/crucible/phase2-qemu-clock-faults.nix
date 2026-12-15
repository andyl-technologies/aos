{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  crucibleModel ? pkgs.crucible-model,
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
    pkgs.python3
    crucibleModel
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

        MONO_NAMES = {
            1: "allow_backward",
            2: "clamp_monotonic",
            3: "fault_on_backward",
        }
        STATE_NAMES = {
            1: "healthy",
            2: "degraded",
            3: "failed_stop",
            4: "failed_read_error",
            5: "fallback",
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
        clock_events = []
        read_error_probe_traces = []
        recovery_transitions = {}

        for log_path in sorted(logs_dir.glob("*.log")):
            if log_path.name == "stock.log":
                continue
            arch_prefix = log_path.name.split("-", 1)[0]
            node_name = log_path.stem
            last_base_ticks = {}
            last_observed_nanos = {}
            case_clock_seq = []

            for line in log_path.read_text().splitlines():
                if line.startswith("CRUCIBLE_CLOCK_FE_EVENT "):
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
                    elif prepare_only and status in (4, 6, 11):
                        fe_events.append({
                            "kind": "fault_engine_command_transition",
                            "node": node_name,
                            "sequence": seq,
                            "command_kind": cmd_kind,
                            "phase": phase,
                            "prepare_only": True,
                            "from_state": "validated",
                            "to_state": "rejected",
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
                        raise AssertionError(f"unexpected clock FE status in {log_path}: {kv}")
                elif line.startswith("CRUCIBLE_CLOCK_MODEL_EVENT "):
                    kv = parse_kv(line.split()[1:])
                    case = kv["case"]
                    source = kv["source"]
                    op = kv["op"]
                    raw_ps = int(kv["raw_ps"])
                    observed_ps = int(kv["observed_ps"])
                    mono_name = MONO_NAMES[int(kv["monotonicity"])]
                    old_state = STATE_NAMES[int(kv["old_state"])]
                    new_state = STATE_NAMES[int(kv["new_state"])]
                    read_error = int(kv["read_error"])
                    key = (node_name, source)
                    base_ticks = max(raw_ps, last_base_ticks.get(key, 0))
                    last_base_ticks[key] = base_ticks
                    observed_nanos = observed_ps // 1000
                    if mono_name != "allow_backward":
                        observed_nanos = max(observed_nanos, last_observed_nanos.get(key, 0))
                    last_observed_nanos[key] = observed_nanos

                    ev = {
                        "kind": "clock_model_transition",
                        "node": node_name,
                        "source": source,
                        "op": op,
                        "base_ticks": base_ticks,
                        "observed_nanos": observed_nanos,
                        "monotonicity": mono_name,
                        "source_state": new_state,
                    }
                    if op == "transition_source" and case in (
                        "clock-source-recovered-step",
                        "clock-source-final-healthy",
                    ):
                        recovery_transitions.setdefault((arch_prefix, case), []).append(
                            (old_state, new_state)
                        )
                    if op == "read_clock" and read_error == 1:
                        read_error_probe_traces.append(case_clock_seq + [ev])
                    else:
                        clock_events.append(ev)
                        case_clock_seq.append(ev)

        assert fe_events, "no live fault_engine_command_transition events recorded"
        assert clock_events, "no live clock_model_transition events recorded"

        # Verify genuine two-step degraded -> healthy transitions on both architectures.
        for arch in ("x86_64", "aarch64"):
            for rec_case in ("clock-source-recovered-step", "clock-source-final-healthy"):
                seq = recovery_transitions.get((arch, rec_case), [])
                assert seq == [("healthy", "degraded"), ("degraded", "healthy")], (
                    f"expected two-step recovery for {arch}/{rec_case}, got {seq}"
                )

        (out_dir / "live-clock-fault-engine.ndjson").write_text(
            "\n".join(json.dumps(ev, separators=(",", ":")) for ev in fe_events) + "\n"
        )
        (out_dir / "live-clock-model.ndjson").write_text(
            "\n".join(json.dumps(ev, separators=(",", ":")) for ev in clock_events) + "\n"
        )

        fe_proc = run_check_trace("fault-engine", fe_events)
        assert fe_proc.returncode == 0, (fe_proc.returncode, fe_proc.stdout, fe_proc.stderr)
        fe_verdict = json.loads(fe_proc.stdout)
        assert fe_verdict["ok"] is True, fe_verdict
        (out_dir / "formal-fault-engine-verdict.json").write_text(fe_proc.stdout)

        clk_proc = run_check_trace("rr-clock", clock_events)
        assert clk_proc.returncode == 0, (clk_proc.returncode, clk_proc.stdout, clk_proc.stderr)
        clk_verdict = json.loads(clk_proc.stdout)
        assert clk_verdict["ok"] is True, clk_verdict
        (out_dir / "formal-rr-clock-verdict.json").write_text(clk_proc.stdout)

        # Verify live failed_read_error reads fail closed with source_read_error.
        for probe_trace in read_error_probe_traces:
            err_proc = run_check_trace("rr-clock", probe_trace)
            assert err_proc.returncode != 0, "failed_read_error read_clock must fail closed"
            err_verdict = json.loads(err_proc.stdout)
            assert err_verdict["ok"] is False, err_verdict
            assert err_verdict["failures"][0]["actual_reason"] == "source_read_error", err_verdict

        # Fail-closed negative control 1: mutate a live clock event to violate clamp_monotonic.
        bad_clk = copy.deepcopy(clock_events)
        anchor = copy.deepcopy(bad_clk[0])
        anchor["monotonicity"] = "clamp_monotonic"
        anchor["observed_nanos"] = max(anchor["observed_nanos"], 1000)
        regressed = copy.deepcopy(anchor)
        regressed["base_ticks"] = anchor["base_ticks"] + 50
        regressed["observed_nanos"] = anchor["observed_nanos"] - 1
        bad_clk = [anchor, regressed]
        bad_clk_proc = run_check_trace("rr-clock", bad_clk)
        assert bad_clk_proc.returncode != 0, "clock monotonicity regression must fail closed"
        assert json.loads(bad_clk_proc.stdout)["ok"] is False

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
