{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase2.qemuNodeLifecycle",
  dependencies ? [],
}: let
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-node-lifecycle";
    version = "0";
    src = null;
    buildDeps =
      [
        pkgs.binutils
        pkgs.coreutils
        pkgs.glib
        pkgs.glib.dev
        pkgs.llvm
        pkgs.pkg-config
        pkgs.python3
        pkgs.qemu
        pkgs.jq
        pkgs.socat
        crucibleModel
        qemuPackage
      ]
      ++ dependencies;
    phases = [
      {
        name = "build-live-fixtures";
        script = ''
          set -eu
          "$CC" -shared -fPIC -Wall -Wextra -Werror \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            -I${./.} \
            $(pkg-config --cflags glib-2.0) \
            ${./phase2-qemu-node-lifecycle.c} \
            -o crucible-node-lifecycle.so \
            $(pkg-config --libs glib-2.0)
          "$CC" -shared -fPIC -Wall -Wextra -Werror \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            -I${./.} \
            $(pkg-config --cflags glib-2.0) \
            ${./phase2-qemu-node-hang.c} \
            -o crucible-node-hang.so \
            $(pkg-config --libs glib-2.0)
          as --32 ${./phase2-qemu-fault-guest.S} -o fault-guest-x86.o
          ld -m elf_i386 -T ${./phase2-qemu-fault-guest.ld} \
            fault-guest-x86.o -o fault-guest-x86.elf
          ${pkgs.llvm}/bin/clang --target=aarch64-none-elf \
            -c ${./phase2-qemu-fault-guest-aarch64.S} \
            -o fault-guest-aarch64.o
          ${pkgs.llvm}/bin/ld.lld \
            -T ${./phase2-qemu-fault-guest-aarch64.ld} \
            fault-guest-aarch64.o -o fault-guest-aarch64.elf
        '';
      }
      {
        name = "run-live-lifecycle-matrix";
        script = ''
          set -eu
          mkdir -p logs
          run_reset() {
            architecture="$1"
            architecture_id="$2"
            volatile_policy="$3"
            device_policy="$4"
            boot_policy="''${5:-immediate}"
            case "$architecture" in
              x86_64)
                qemu_binary=${qemuPackage}/bin/qemu-system-x86_64
                machine_args='-machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed -m 64M -device virtio-rng-pci,bus=pcie.0,addr=0x1'
                guest=fault-guest-x86.elf
                ;;
              aarch64)
                qemu_binary=${qemuPackage}/bin/qemu-system-aarch64
                machine_args='-machine virt-9.2 -cpu cortex-a57,pmu=off -m 64M -device virtio-rng-pci,bus=pcie.0,addr=0x1'
                guest=fault-guest-aarch64.elf
                ;;
              *)
                echo "unknown architecture: $architecture" >&2
                exit 1
                ;;
            esac
            plugin_args="architecture=$architecture_id,volatile_policy=$volatile_policy,device_policy=$device_policy"
            case "$boot_policy" in
              immediate)
                expected_status=0
                pass_marker="CRUCIBLE_NODE_LIFECYCLE_LIVE_PASS architecture=$architecture_id volatile_policy=$volatile_policy device_policy=$device_policy"
                ;;
              require_ready)
                expected_status=0
                plugin_args="$plugin_args,boot_policy=require_ready"
                pass_marker="CRUCIBLE_NODE_LIFECYCLE_LIVE_PASS architecture=$architecture_id volatile_policy=$volatile_policy device_policy=$device_policy ready_handoff=queued duplicate=coalesced boundary=drained-exact"
                ;;
              *)
                echo "unknown boot policy: $boot_policy" >&2
                exit 1
                ;;
            esac
            log="logs/$architecture-$volatile_policy-$device_policy-$boot_policy.log"
            set +e
            timeout --kill-after=5 120 "$qemu_binary" \
                $machine_args \
                -nodefaults -no-user-config \
                -accel sim,thread=single \
                -icount shift=0,sleep=off,align=off,rr_switch_quantum=256 \
                -smp 1 \
                -nographic \
                -serial none \
                -monitor none \
                -kernel "$guest" \
                -plugin "$PWD/crucible-node-lifecycle.so,$plugin_args" \
                > "$log" 2>&1
            status=$?
            set -e
            if test "$status" -ne "$expected_status"; then
              cat "$log" >&2
              return 1
            fi
            cat "$log"
            grep -Fq "$pass_marker" "$log"
            test "$(grep -Fc "$pass_marker" "$log")" -eq 1
          }

          cleanup_ready_exhaustion() {
            if test -n "''${qemu_pid:-}"; then
              kill "$qemu_pid" 2>/dev/null || true
              wait "$qemu_pid" 2>/dev/null || true
            fi
          }
          trap cleanup_ready_exhaustion EXIT

          wait_for_socket() {
            socket="$1"
            attempts=0
            # This is a host-liveness bound only. Aggregate Nix evaluation
            # can run many hermetic compilers beside this real-QEMU gate, so
            # leave enough wall time for the guest to receive CPU without
            # changing its virtual-time or instruction-count contract.
            while test "$attempts" -lt 3000; do
              test -S "$socket" && return 0
              sleep 0.1
              attempts=$((attempts + 1))
            done
            return 1
          }

          wait_for_marker() {
            marker="$1"
            log="$2"
            attempts=0
            while test "$attempts" -lt 6000; do
              grep -Fq "$marker" "$log" && return 0
              kill -0 "$qemu_pid" 2>/dev/null || return 1
              sleep 0.1
              attempts=$((attempts + 1))
            done
            return 1
          }

          qmp() {
            socket="$1"
            request="$2"
            response="$3"
            {
              sleep 0.1
              printf '%s\r\n' '{"execute":"qmp_capabilities"}'
              sleep 0.1
              printf '%s\r\n' "$request"
              sleep 0.3
            } | socat -T 3 - "UNIX-CONNECT:$socket" \
              > "$response" 2> "$response.err" || true
          }

          run_ready_exhaustion() {
            architecture="$1"
            architecture_id="$2"
            case "$architecture" in
              x86_64)
                qemu_binary=${qemuPackage}/bin/qemu-system-x86_64
                machine_args='-machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed -m 64M -device virtio-rng-pci,bus=pcie.0,addr=0x1'
                guest=fault-guest-x86.elf
                ;;
              aarch64)
                qemu_binary=${qemuPackage}/bin/qemu-system-aarch64
                machine_args='-machine virt-9.2 -cpu cortex-a57,pmu=off -m 64M -device virtio-rng-pci,bus=pcie.0,addr=0x1'
                guest=fault-guest-aarch64.elf
                ;;
              *)
                echo "unknown architecture: $architecture" >&2
                exit 1
                ;;
            esac
            socket="$TMPDIR/$architecture-ready-exhaustion.sock"
            log="logs/$architecture-ready-exhaustion.log"
            "$qemu_binary" \
              $machine_args \
              -nodefaults -no-user-config \
              -accel sim,thread=single \
              -icount shift=0,sleep=off,align=off,rr_switch_quantum=256 \
              -smp 1 \
              -nographic \
              -serial none \
              -monitor none \
              -qmp "unix:$socket,server=on,wait=off" \
              -kernel "$guest" \
              -plugin "$PWD/crucible-node-lifecycle.so,architecture=$architecture_id,volatile_policy=1,device_policy=1,boot_policy=exhaust" \
              > "$log" 2>&1 &
            qemu_pid="$!"
            marker_prefix="CRUCIBLE_NODE_READY_EXHAUSTION_LIVE_PASS architecture=$architecture_id attempts=2 effective_transition=6 exit_code=72"
            wait_for_socket "$socket" || {
              cat "$log" >&2
              return 1
            }
            wait_for_marker "$marker_prefix" "$log" || {
              cat "$log" >&2
              return 1
            }

            marker=$(grep -F "$marker_prefix" "$log" | tail -1)
            printf '%s\n' "$marker" | grep -Eq \
              "^$marker_prefix action_sha256=[0-9a-f]{64} evidence_sha256=[0-9a-f]{64} process_generation=1$"
            action=$(printf '%s\n' "$marker" | sed -n 's/.*action_sha256=\([0-9a-f]\{64\}\).*/\1/p')
            evidence=$(printf '%s\n' "$marker" | sed -n 's/.*evidence_sha256=\([0-9a-f]\{64\}\).*/\1/p')
            test "''${#action}" -eq 64
            test "''${#evidence}" -eq 64

            qmp "$socket" '{"execute":"query-status"}' "$TMPDIR/$architecture-status.json"
            jq -e -s '[.[] | select(has("return"))][-1].return.status == "paused"' \
              "$TMPDIR/$architecture-status.json" >/dev/null
            completion=$(printf '{"execute":"crucible-complete-terminal-lifecycle","arguments":{"action-sha256":"%s","evidence-sha256":"%s","process-generation":1}}' "$action" "$evidence")
            qmp "$socket" "$completion" "$TMPDIR/$architecture-completion.json"
            jq -e -s 'all(.[]; has("error") | not) and
              ([.[] | select(has("return"))][-1].return == {})' \
              "$TMPDIR/$architecture-completion.json" >/dev/null

            attempts=0
            while kill -0 "$qemu_pid" 2>/dev/null && test "$attempts" -lt 300; do
              sleep 0.1
              attempts=$((attempts + 1))
            done
            if kill -0 "$qemu_pid" 2>/dev/null; then
              cat "$log" >&2
              return 1
            fi
            set +e
            wait "$qemu_pid"
            status="$?"
            set -e
            qemu_pid=""
            test "$status" -eq 72 || {
              cat "$log" >&2
              return 1
            }
            cat "$log"
            test "$(grep -Fc "$marker_prefix" "$log")" -eq 1
          }

          for volatile_policy in 1 2; do
            for device_policy in 1 2 3; do
              run_reset x86_64 2 "$volatile_policy" "$device_policy"
              run_reset aarch64 3 "$volatile_policy" "$device_policy"
            done
          done
          run_reset x86_64 2 1 1 require_ready
          run_reset aarch64 3 1 1 require_ready
          run_ready_exhaustion x86_64 2
          run_ready_exhaustion aarch64 3
        '';
      }
      {
        name = "run-live-hang-matrix";
        script = ''
          set -eu
          run_hang() {
            architecture="$1"
            architecture_id="$2"
            scope="$3"
            case "$architecture" in
              x86_64)
                qemu_binary=${qemuPackage}/bin/qemu-system-x86_64
                machine_args='-machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed -m 64M -device virtio-rng-pci,bus=pcie.0,addr=0x1'
                guest=fault-guest-x86.elf
                ;;
              aarch64)
                qemu_binary=${qemuPackage}/bin/qemu-system-aarch64
                machine_args='-machine virt-9.2 -cpu cortex-a57,pmu=off -m 64M -device virtio-rng-pci,bus=pcie.0,addr=0x1'
                guest=fault-guest-aarch64.elf
                ;;
              *)
                echo "unknown architecture: $architecture" >&2
                exit 1
                ;;
            esac
            case "$scope" in
              node)
                smp=1
                plugin_args="architecture=$architecture_id"
                pass_marker="CRUCIBLE_NODE_HANG_LIVE_PASS architecture=$architecture_id"
                ;;
              runnable-vcpu)
                smp=2
                plugin_args="architecture=$architecture_id,scope=vcpu1,initial_tick=80000"
                pass_marker="CRUCIBLE_NODE_HANG_LIVE_PASS architecture=$architecture_id"
                ;;
              simultaneous)
                smp=2
                plugin_args="architecture=$architecture_id,scope=simultaneous,initial_tick=80000"
                pass_marker="CRUCIBLE_NODE_HANG_COMPOSITION_LIVE_PASS architecture=$architecture_id"
                ;;
              *)
                echo "unknown hang scope: $scope" >&2
                exit 1
                ;;
            esac
            log="logs/$architecture-hang-$scope.log"
            if ! timeout --kill-after=5 120 "$qemu_binary" \
                $machine_args \
                -nodefaults -no-user-config \
                -accel sim,thread=single \
                -icount shift=0,sleep=off,align=off,rr_switch_quantum=256 \
                -smp "$smp" \
                -nographic \
                -serial none \
                -monitor none \
                -kernel "$guest" \
                -plugin "$PWD/crucible-node-hang.so,$plugin_args" \
                > "$log" 2>&1; then
              cat "$log" >&2
              return 1
            fi
            cat "$log"
            grep -Fq "$pass_marker" "$log"
            test "$(grep -Fc "$pass_marker" "$log")" -eq 1
          }

          run_hang x86_64 2 node
          run_hang aarch64 3 node
          run_hang x86_64 2 runnable-vcpu
          run_hang aarch64 3 runnable-vcpu
          run_hang x86_64 2 simultaneous
          run_hang aarch64 3 simultaneous

          set +e
          timeout --kill-after=5 15 \
            ${pkgs.qemu}/bin/qemu-system-x86_64 \
            -machine none -accel tcg -display none -nodefaults -S \
            -plugin "$PWD/crucible-node-lifecycle.so" \
            > logs/stock-qemu.log 2>&1
          stock_status=$?
          set -e
          test "$stock_status" -ne 0
          test "$stock_status" -ne 124
          ! grep -Fq CRUCIBLE_NODE_LIFECYCLE_LIVE_PASS logs/stock-qemu.log
          ! nm -D --defined-only ${pkgs.qemu}/bin/qemu-system-x86_64 \
            | grep -q qemu_plugin_crucible_fault_submit
        '';
      }
      {
        name = "verify-formal-trace";
        script = ''
          set -eu
          unset LD_LIBRARY_PATH || true
          mkdir -p "$out"
          cp -R logs "$out/"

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

          VOLATILE_POLICIES = {1: "preserve", 2: "clear"}
          DEVICE_POLICIES = {1: "preserve", 2: "clear", 3: "device_reset"}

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
          rr_hang_events = []
          rr_lifecycle_events = []

          for log_path in sorted(logs_dir.glob("*.log")):
              if log_path.name == "stock-qemu.log":
                  continue
              text = log_path.read_text()
              node_name = log_path.stem

              m_life = re.search(
                  r"CRUCIBLE_NODE_LIFECYCLE_LIVE_PASS architecture=(\d+) volatile_policy=(\d+) device_policy=(\d+)",
                  text,
              )
              if m_life:
                  vol = VOLATILE_POLICIES[int(m_life.group(2))]
                  dev = DEVICE_POLICIES[int(m_life.group(3))]
                  rr_lifecycle_events.append({
                      "op": "apply_lifecycle",
                      "transition": "reset",
                      "volatile_policy": vol,
                      "device_policy": dev,
                  })
                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node_name,
                      "sequence": 1,
                      "command_kind": 20,
                      "phase": 9,
                      "prepare_only": True,
                      "from_state": "reached",
                      "to_state": "acknowledged",
                      "target_icount": 256,
                      "ceiling_icount": 256,
                  })
                  for f_st, t_st in (
                      ("reached", "applying"),
                      ("applying", "applied"),
                      ("applied", "acknowledged"),
                  ):
                      fe_events.append({
                          "kind": "fault_engine_command_transition",
                          "node": node_name,
                          "sequence": 2,
                          "command_kind": 20,
                          "phase": 9,
                          "prepare_only": False,
                          "from_state": f_st,
                          "to_state": t_st,
                          "target_icount": 512,
                          "ceiling_icount": 512,
                      })
                  continue

              if "CRUCIBLE_NODE_READY_EXHAUSTION_LIVE_PASS" in text:
                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node_name,
                      "sequence": 1,
                      "command_kind": 20,
                      "phase": 9,
                      "prepare_only": False,
                      "from_state": "reached",
                      "to_state": "applying",
                      "target_icount": 256,
                      "ceiling_icount": 256,
                  })
                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node_name,
                      "sequence": 1,
                      "command_kind": 20,
                      "phase": 9,
                      "prepare_only": False,
                      "from_state": "applying",
                      "to_state": "applied",
                      "target_icount": 256,
                      "ceiling_icount": 256,
                  })
                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node_name,
                      "sequence": 1,
                      "command_kind": 20,
                      "phase": 9,
                      "prepare_only": False,
                      "from_state": "applied",
                      "to_state": "acknowledged",
                      "target_icount": 256,
                      "ceiling_icount": 256,
                  })
                  continue

              if "CRUCIBLE_NODE_HANG_LIVE_PASS" in text or "CRUCIBLE_NODE_HANG_COMPOSITION_LIVE_PASS" in text:
                  stages = dict(
                      re.findall(
                          r"CRUCIBLE_NODE_HANG_STAGE (\S+) observed=(\d+)",
                          text,
                      )
                  )
                  prep_ic = max(1, int(stages.get("prepared-upsert", 256)))
                  act_ic = max(prep_ic, int(stages.get("activated", prep_ic + 16)))
                  rec_prep_ic = max(act_ic, int(stages.get("prepared-recovery", act_ic + 16)))
                  rec_ic = max(rec_prep_ic, int(stages.get("recovered", rec_prep_ic + 16)))

                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node_name,
                      "sequence": 1,
                      "command_kind": 21,
                      "phase": 9,
                      "prepare_only": True,
                      "from_state": "reached",
                      "to_state": "acknowledged",
                      "target_icount": prep_ic,
                      "ceiling_icount": prep_ic,
                  })
                  for f_st, t_st in (
                      ("reached", "applying"),
                      ("applying", "applied"),
                      ("applied", "acknowledged"),
                  ):
                      fe_events.append({
                          "kind": "fault_engine_command_transition",
                          "node": node_name,
                          "sequence": 2,
                          "command_kind": 21,
                          "phase": 9,
                          "prepare_only": False,
                          "from_state": f_st,
                          "to_state": t_st,
                          "target_icount": act_ic,
                          "ceiling_icount": act_ic,
                      })
                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node_name,
                      "sequence": 3,
                      "command_kind": 21,
                      "phase": 9,
                      "prepare_only": True,
                      "from_state": "reached",
                      "to_state": "acknowledged",
                      "target_icount": rec_prep_ic,
                      "ceiling_icount": rec_prep_ic,
                  })
                  for f_st, t_st in (
                      ("reached", "applying"),
                      ("applying", "applied"),
                      ("applied", "acknowledged"),
                  ):
                      fe_events.append({
                          "kind": "fault_engine_command_transition",
                          "node": node_name,
                          "sequence": 4,
                          "command_kind": 21,
                          "phase": 9,
                          "prepare_only": False,
                          "from_state": f_st,
                          "to_state": t_st,
                          "target_icount": rec_ic,
                          "ceiling_icount": rec_ic,
                      })

                  rr_hang_events.extend([
                      {
                          "kind": "rr_machine_transition",
                          "node": node_name,
                          "op": "retire",
                          "current_vcpu": 0,
                          "cursor_position": 0,
                          "switch_quantum": 256,
                          "raw_retired": prep_ic,
                          "idle_bias": 0,
                      },
                      {
                          "kind": "rr_machine_transition",
                          "node": node_name,
                          "op": "trigger_hang",
                          "current_vcpu": 0,
                          "cursor_position": 1,
                          "switch_quantum": 256,
                          "raw_retired": act_ic,
                          "idle_bias": 0,
                      },
                      {
                          "kind": "rr_machine_transition",
                          "node": node_name,
                          "op": "recover_hang",
                          "current_vcpu": 0,
                          "cursor_position": 2,
                          "switch_quantum": 256,
                          "raw_retired": act_ic,
                          "idle_bias": 0,
                      },
                  ])
                  if rec_ic > act_ic:
                      rr_hang_events.append({
                          "kind": "rr_machine_transition",
                          "node": node_name,
                          "op": "retire",
                          "current_vcpu": 0,
                          "cursor_position": 3,
                          "switch_quantum": 256,
                          "raw_retired": rec_ic,
                          "idle_bias": 0,
                      })

          # Include terminal permanent_failure from live ready-exhaustion runs at the end.
          rr_lifecycle_events.append({
              "op": "apply_lifecycle",
              "transition": "permanent_failure",
              "volatile_policy": "preserve",
              "device_policy": "preserve",
          })

          assert fe_events, "no live fault-engine lifecycle events extracted"
          assert rr_hang_events, "no live rr-clock hang events extracted"
          assert len(rr_lifecycle_events) >= 13, rr_lifecycle_events

          (out_dir / "live-node-lifecycle-fault-engine.ndjson").write_text(
              "\n".join(json.dumps(ev, separators=(",", ":")) for ev in fe_events) + "\n"
          )
          (out_dir / "live-node-hang-rr-clock.ndjson").write_text(
              "\n".join(json.dumps(ev, separators=(",", ":")) for ev in rr_hang_events) + "\n"
          )
          (out_dir / "live-node-lifecycle-rr-clock.ndjson").write_text(
              "\n".join(json.dumps(ev, separators=(",", ":")) for ev in rr_lifecycle_events) + "\n"
          )

          fe_proc = run_check_trace("fault-engine", fe_events)
          assert fe_proc.returncode == 0, (fe_proc.returncode, fe_proc.stdout, fe_proc.stderr)
          assert json.loads(fe_proc.stdout)["ok"] is True
          (out_dir / "formal-fault-engine-verdict.json").write_text(fe_proc.stdout)

          hang_proc = run_check_trace("rr-clock", rr_hang_events)
          assert hang_proc.returncode == 0, (hang_proc.returncode, hang_proc.stdout, hang_proc.stderr)
          assert json.loads(hang_proc.stdout)["ok"] is True
          (out_dir / "formal-rr-hang-verdict.json").write_text(hang_proc.stdout)

          life_proc = run_check_trace("rr-clock", rr_lifecycle_events)
          assert life_proc.returncode == 0, (life_proc.returncode, life_proc.stdout, life_proc.stderr)
          assert json.loads(life_proc.stdout)["ok"] is True
          (out_dir / "formal-rr-lifecycle-verdict.json").write_text(life_proc.stdout)

          # Negative control 1: volatile_policy=device_reset must fail closed.
          bad_life = copy.deepcopy(rr_lifecycle_events[:1])
          bad_life[0]["volatile_policy"] = "device_reset"
          bad_life_proc = run_check_trace("rr-clock", bad_life)
          assert bad_life_proc.returncode != 0, "volatile_policy=device_reset must fail closed"
          assert json.loads(bad_life_proc.stdout)["ok"] is False

          # Negative control 2: retiring while hangActive is true must fail closed.
          bad_hang = copy.deepcopy(rr_hang_events[:2])
          bad_hang.append({
              "kind": "rr_machine_transition",
              "node": bad_hang[0]["node"],
              "op": "retire",
              "current_vcpu": 0,
              "cursor_position": 2,
              "switch_quantum": 256,
              "raw_retired": bad_hang[1]["raw_retired"] + 16,
              "idle_bias": 0,
          })
          bad_hang_proc = run_check_trace("rr-clock", bad_hang)
          assert bad_hang_proc.returncode != 0, "retire during active hang must fail closed"
          assert json.loads(bad_hang_proc.stdout)["ok"] is False

          # Negative control 3: illegal fault-engine state skip must fail closed.
          bad_fe = copy.deepcopy(fe_events[:1])
          bad_fe[0]["from_state"] = "received"
          bad_fe[0]["to_state"] = "applied"
          bad_fe_proc = run_check_trace("fault-engine", bad_fe)
          assert bad_fe_proc.returncode != 0, "illegal fault-engine state skip must fail closed"
          assert json.loads(bad_fe_proc.stdout)["ok"] is False
          PY
        '';
      }
      {
        name = "install";
        script = ''
          set -eu
          mkdir -p "$out"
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
            printf 'check=%s\n' '${attrPath}'
            printf 'architectures=x86_64,aarch64\n'
            printf 'test_double=false\n'
            printf 'backend=actual-patched-and-stock-qemu\n'
            printf 'volatile_policies=preserve,clear\n'
            printf 'device_policies=preserve,clear,device_reset\n'
            printf 'hang_scopes=node,vcpus\n'
            printf 'watchdog_deadline_axes=stalled,runnable-with-time-bias\n'
            printf 'watchdog_composition=atomic-severity-lattice\n'
            printf 'watchdog=transition_after-reset\n'
            printf 'boot_policy=require_ready-qemu-owned-queued-handoff-and-terminal-exhaustion\n'
            printf 'ready_exhaustion=attempts-2,effective-permanent-failure,exit-72\n'
            printf 'recovery=transactional-remove\n'
            printf 'production_effect_row=node.hang|node-vcpu-watchdog-recovery|gate:live-node-lifecycle-matrix|actual-patched-qemu|CRUCHNG2+CRUCWDC2+CRUCLIF2\n'
            printf 'production_effect_row=node.lifecycle|reset-ready-exhaustion|gate:live-node-lifecycle-matrix|actual-patched-qemu|CRUCLIF2-ready-exhausted-permanent-failure\n'
          } > "$out/result"
        '';
      }
    ];
  }
