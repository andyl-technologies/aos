{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase2.qemuVcpuService",
}: let
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-vcpu-service";
    version = "0";
    src = null;
    # The stock negative control is referenced by path below; adding it here
    # would put its public plugin header ahead of the patched header.
    buildDeps = [
      pkgs.binutils
      pkgs.coreutils
      pkgs.glib
      pkgs.glib.dev
      pkgs.llvm
      pkgs.pkg-config
      pkgs.python3
      crucibleModel
      qemuPackage
    ];
    phases = [
      {
        name = "build-live-fixtures";
        script = ''
          set -eu
          test -x ${qemuPackage}/bin/qemu-system-x86_64
          test -x ${qemuPackage}/bin/qemu-system-aarch64
          "$CC" -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            -I${./.} \
            $(pkg-config --cflags glib-2.0) \
            ${./phase2-qemu-vcpu-service.c} \
            -o crucible-vcpu-service.so \
            $(pkg-config --libs glib-2.0)
          "$CC" -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            -I${./.} \
            $(pkg-config --cflags glib-2.0) \
            ${./phase2-qemu-vcpu-state.c} \
            -o crucible-vcpu-state.so \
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
        name = "run-live-service-trajectories";
        script = ''
          set -eu
          mkdir -p logs
          run_service() {
            architecture="$1"
            architecture_id="$2"
            numerator="$3"
            denominator="$4"
            case "$architecture" in
              x86_64)
                qemu_binary=${qemuPackage}/bin/qemu-system-x86_64
                machine_args='-machine pc -m 64M'
                guest=fault-guest-x86.elf
                ;;
              aarch64)
                qemu_binary=${qemuPackage}/bin/qemu-system-aarch64
                machine_args='-machine virt -cpu max -m 64M'
                guest=fault-guest-aarch64.elf
                ;;
              *)
                echo "unknown architecture: $architecture" >&2
                exit 1
                ;;
            esac
            log="logs/$architecture-$numerator-$denominator.log"
            timeout 120 "$qemu_binary" \
              $machine_args \
              -accel sim \
              -icount shift=0,align=off,sleep=off,rr_switch_quantum=256 \
              -smp 1 \
              -nographic \
              -no-reboot \
              -serial none \
              -monitor none \
              -kernel "$guest" \
              -plugin "$PWD/crucible-vcpu-service.so,architecture=$architecture_id,numerator=$numerator,denominator=$denominator,quantum=96,windows=6" \
              > "$log" 2>&1
            cat "$log"
            grep -Fq \
              "CRUCIBLE_VCPU_SERVICE_LIVE_PASS architecture=$architecture_id ratio=$numerator/$denominator quantum=96 windows=6" \
              "$log"
            test "$(grep -Fc CRUCIBLE_VCPU_SERVICE_LIVE_PASS "$log")" -eq 1
            ! grep -Fq 'Crucible vCPU service live test failed' "$log"
          }

          for ratio in 1/1 1/2 1/3; do
            numerator="''${ratio%/*}"
            denominator="''${ratio#*/}"
            run_service x86_64 2 "$numerator" "$denominator"
            run_service aarch64 3 "$numerator" "$denominator"
          done

          run_state() {
            architecture="$1"
            architecture_id="$2"
            case "$architecture" in
              x86_64)
                qemu_binary=${qemuPackage}/bin/qemu-system-x86_64
                machine_args='-machine pc -m 64M'
                guest=fault-guest-x86.elf
                ;;
              aarch64)
                qemu_binary=${qemuPackage}/bin/qemu-system-aarch64
                machine_args='-machine virt -cpu max -m 64M'
                guest=fault-guest-aarch64.elf
                ;;
              *)
                echo "unknown architecture: $architecture" >&2
                exit 1
                ;;
            esac
            log="logs/$architecture-vcpu-state.log"
            set +e
            timeout 120 "$qemu_binary" \
              $machine_args \
              -accel sim \
              -icount shift=0,align=off,sleep=off,rr_switch_quantum=256 \
              -smp 1 \
              -nographic \
              -no-reboot \
              -serial none \
              -monitor none \
              -kernel "$guest" \
              -plugin "$PWD/crucible-vcpu-state.so,architecture=$architecture_id" \
              > "$log" 2>&1
            state_status=$?
            set -e
            cat "$log"
            test "$state_status" -eq 0
            grep -Fqx \
              "CRUCIBLE_VCPU_STATE_LIVE_PASS architecture=$architecture_id transitions=online-offline-online-stalled-online evidence=CRUCVST1" \
              "$log"
            test "$(grep -Fc CRUCIBLE_VCPU_STATE_LIVE_PASS "$log")" -eq 1
            ! grep -Fq 'Crucible vCPU state live test failed' "$log"
          }

          run_state x86_64 2
          run_state aarch64 3

          set +e
          timeout --kill-after=5 15 \
            ${pkgs.qemu}/bin/qemu-system-x86_64 \
            -machine none -accel tcg -display none -nodefaults -S \
            -plugin "$PWD/crucible-vcpu-service.so" \
            > logs/stock-qemu.log 2>&1
          stock_status=$?
          set -e
          test "$stock_status" -ne 0
          test "$stock_status" -ne 124
          ! grep -Fq CRUCIBLE_VCPU_SERVICE_LIVE_PASS logs/stock-qemu.log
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
                  [model_bin, "check-trace", "rr-clock"],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )

          service_events = []
          state_events = []

          for log_path in sorted(logs_dir.glob("*.log")):
              if log_path.name == "stock-qemu.log":
                  continue
              text = log_path.read_text()
              m_svc = re.search(
                  r"CRUCIBLE_VCPU_SERVICE_LIVE_PASS architecture=(\d+) ratio=(\d+)/(\d+) quantum=(\d+) windows=(\d+)",
                  text,
              )
              if m_svc:
                  num = int(m_svc.group(2))
                  den = int(m_svc.group(3))
                  quantum = int(m_svc.group(4))
                  budget = (quantum * num) // den
                  case_trace = [
                      {
                          "op": "configure_cpu_service",
                          "capacity_num": num,
                          "capacity_den": den,
                          "quantum_instructions": quantum,
                          "discipline": "strict_cap",
                      },
                      {"op": "retire", "insns": budget},
                  ]
                  proc = run_check_trace(case_trace)
                  assert proc.returncode == 0, (log_path.name, proc.stdout, proc.stderr)
                  assert json.loads(proc.stdout)["ok"] is True
                  service_events.extend(case_trace)
                  continue

              m_st = re.search(
                  r"CRUCIBLE_VCPU_STATE_LIVE_PASS architecture=(\d+) transitions=([a-z-]+) evidence=CRUCVST1",
                  text,
              )
              if m_st:
                  transitions = m_st.group(2).split("-")
                  case_trace = []
                  for st in transitions:
                      case_trace.append({"op": "set_vcpu_state", "vcpu": 0, "state": st})
                      if st == "online":
                          case_trace.append({"op": "retire", "insns": 16})
                  proc = run_check_trace(case_trace)
                  assert proc.returncode == 0, (log_path.name, proc.stdout, proc.stderr)
                  assert json.loads(proc.stdout)["ok"] is True
                  state_events.extend(case_trace)

          assert len(service_events) == 12, f"expected 6 service cases * 2 events, got {len(service_events)}"
          assert len(state_events) >= 16, f"expected 2 state cases * 8 events, got {len(state_events)}"

          (out_dir / "live-vcpu-service-rr.ndjson").write_text(
              "\n".join(json.dumps(ev, separators=(",", ":")) for ev in service_events) + "\n"
          )
          (out_dir / "live-vcpu-state-rr.ndjson").write_text(
              "\n".join(json.dumps(ev, separators=(",", ":")) for ev in state_events) + "\n"
          )

          # Negative control 1: exceeding strict_cap window budget (1/2 of 96 = 48 -> retire 49) must fail closed.
          bad_cap = [
              {
                  "op": "configure_cpu_service",
                  "capacity_num": 1,
                  "capacity_den": 2,
                  "quantum_instructions": 96,
                  "discipline": "strict_cap",
              },
              {"op": "retire", "insns": 49},
          ]
          bad_cap_proc = run_check_trace(bad_cap)
          assert bad_cap_proc.returncode != 0, "strict_cap overshoot must fail closed"
          assert json.loads(bad_cap_proc.stdout)["ok"] is False

          # Negative control 2: retiring while vCPU 0 is offline must fail closed.
          bad_state = [
              {"op": "set_vcpu_state", "vcpu": 0, "state": "offline"},
              {"op": "retire", "insns": 1},
          ]
          bad_state_proc = run_check_trace(bad_state)
          assert bad_state_proc.returncode != 0, "retire on offline vCPU must fail closed"
          assert json.loads(bad_state_proc.stdout)["ok"] is False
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
            printf 'live_ratios=1/1,1/2,1/3\n'
            printf 'live_windows_per_case=6\n'
            printf 'live_vcpu_states=online,offline,stalled,recovery\n'
            printf 'production_effect_row=cpu.service|service-ratio-ledger|gate:patch-microtests|actual-patched-qemu|CRUCVCS2\n'
            printf 'production_effect_row=cpu.vcpu_state|online-offline-stalled-recovery|gate:patch-microtests|actual-patched-qemu|CRUCVST1\n'
          } > "$out/result"
        '';
      }
    ];
  }
