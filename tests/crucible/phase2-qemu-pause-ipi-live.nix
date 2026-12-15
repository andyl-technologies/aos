{
  pkgs,
  lib,
  crucibleModel ? pkgs.crucible-model,
}: let
  guest = import ./phase2-qemu-live-plugin-quantum-smp-guest.nix {
    inherit pkgs;
    guestVcpus = 2;
    guestIdle = true;
    startAps = true;
  };
  pluginSource = builtins.readFile ./phase2-qemu-pause-ipi-plugin.c;
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-pause-ipi-live";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.diffutils
      pkgs.gawk
      pkgs.glib
      pkgs.glib.dev
      pkgs.pkg-config
      pkgs.python3
      crucibleModel
      pkgs.qemu-crucible
      guest
    ];

    inherit pluginSource;
    passAsFile = ["pluginSource"];

    phases = [
      {
        name = "run-live-pause-ipi";
        script = ''
          set -eu

          cp "$pluginSourcePath" pause-ipi-plugin.c
          export PKG_CONFIG_PATH="${pkgs.glib.dev}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
          cc -fPIC -shared -O2 -Wall -Wextra -Werror \
            $(pkg-config --cflags glib-2.0) \
            -I${pkgs.qemu-crucible}/include \
            pause-ipi-plugin.c -o pause-ipi-plugin.so

          run_once() {
            label="$1"
            events="$TMPDIR/pause-ipi-events.csv"
            serial="$TMPDIR/pause-ipi-serial.log"
            rm -f "$events" "$serial"

            set +e
            timeout 120 ${pkgs.qemu-crucible}/bin/qemu-system-x86_64 \
              -L ${pkgs.qemu-crucible}/share/qemu \
              -nodefaults -no-user-config -display none \
              -machine q35 -accel sim,thread=single \
              -icount shift=0,sleep=off,align=off,rr_switch_quantum=4096 \
              -cpu qemu64 -m 64 -smp 2 \
              -rtc base=2026-01-01T00:00:00,clock=vm \
              -seed 0x0010c011 \
              -kernel ${guest}/smp-idle-guest.elf \
              -chardev file,id=serial0,path="$serial" \
              -serial chardev:serial0 \
              -plugin "$PWD/pause-ipi-plugin.so,out=$events" \
              -monitor none -no-reboot
            status="$?"
            set -e
            if [ "$status" -ne 0 ]; then
              echo "PAUSE/IPI guest $label exited with status $status" >&2
              if [ -f "$serial" ]; then
                echo "serial bytes:" >&2
                head -c 128 "$serial" | od -An -tx1 >&2
              fi
              if [ -f "$events" ]; then
                echo "event count: $(wc -l < "$events")" >&2
                echo "first event rows:" >&2
                head -80 "$events" >&2
                echo "last event rows:" >&2
                tail -40 "$events" >&2
              fi
              exit "$status"
            fi

            test "$(tr -d '\r\n' < "$serial")" = ABPR
            gawk -F, '
              $1 == "send" && $2 == 0 { send = $3; send_row = NR; sends++ }
              $1 == "ipi" && $2 == 0 {
                ipis++
                if (ipis == 1) { first_ipi = $3; first_ipi_row = NR }
              }
              $1 == "ap" && $2 == 1 { ap = $3; ap_row = NR; aps++ }
              $1 == "pause" && $2 == 0 {
                bsp_pauses++; bsp_pause = $3; bsp_pause_row = NR
              }
              $1 == "pause" && $2 == 1 {
                ap_pauses++; ap_pause = $3; ap_pause_row = NR
              }
              $1 == "hlt" && $2 == 0 { hlts++; hlt = $3; hlt_row = NR }
              $1 == "idle" { idles++; idle_row = NR }
              END {
                if (sends != 1 || ipis != 2 || aps != 1 ||
                    bsp_pauses != 1 || ap_pauses != 1 || hlts != 1 || idles != 1 ||
                    send_row >= first_ipi_row || first_ipi_row >= ap_row ||
                    first_ipi_row >= bsp_pause_row || ap_row >= ap_pause_row ||
                    bsp_pause_row >= hlt_row || ap_pause_row >= hlt_row ||
                    hlt_row >= idle_row || first_ipi >= ap ||
                    ap - first_ipi > 16384) {
                  printf "invalid PAUSE/IPI/HLT evidence: send=%s ipi=%s ap=%s " \
                         "bsp_pause=%d ap_pause=%d hlt=%d idle=%d\n", \
                         send, first_ipi, ap, bsp_pauses, ap_pauses, hlts, idles \
                         > "/dev/stderr"
                  exit 1
                }
              }
            ' "$events"

            cp "$events" "$TMPDIR/pause-ipi-events-$label.csv"
            cp "$serial" "$TMPDIR/pause-ipi-serial-$label.log"
          }

          run_once a
          run_once b
          diff -u "$TMPDIR/pause-ipi-events-a.csv" \
            "$TMPDIR/pause-ipi-events-b.csv"
          diff -u "$TMPDIR/pause-ipi-serial-a.log" \
            "$TMPDIR/pause-ipi-serial-b.log"

          mkdir -p "$out"
          cp "$TMPDIR/pause-ipi-events-a.csv" "$out/events.csv"

          unset LD_LIBRARY_PATH || true
          ${pkgs.python3}/bin/python3 - \
            "$out" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import copy
          import csv
          import json
          import subprocess
          import sys
          from pathlib import Path

          out_dir = Path(sys.argv[1])
          model_bin = sys.argv[2]
          switch_quantum = 4096

          def run_check_trace(events):
              ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
              return subprocess.run(
                  [model_bin, "check-trace", "rr-clock"],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )

          events = []
          last_raw = 0
          last_idle = 0
          cursor = 0

          def emit(op, vcpu, raw_retired, idle_bias):
              global cursor
              events.append({
                  "kind": "rr_machine_transition",
                  "node": "pause-ipi-smp2",
                  "op": op,
                  "current_vcpu": vcpu,
                  "cursor_position": cursor,
                  "switch_quantum": switch_quantum,
                  "raw_retired": raw_retired,
                  "idle_bias": idle_bias,
              })
              cursor += 1

          with (out_dir / "events.csv").open(newline="") as handle:
              for row in csv.reader(handle):
                  if not row:
                      continue
                  ev_kind, vcpu_s, icount_s = row[0], int(row[1]), int(row[2])
                  if ev_kind == "send":
                      if icount_s > last_raw:
                          last_raw = icount_s
                          emit("retire", 0, last_raw, last_idle)
                      emit("send_ipi", 1, last_raw, last_idle)
                  elif ev_kind == "ap":
                      last_raw = max(last_raw, icount_s)
                      emit("deliver_due_ipis", 1, last_raw, last_idle)
                  elif ev_kind in ("ipi", "pause", "hlt"):
                      if icount_s > last_raw:
                          last_raw = icount_s
                          emit("retire", vcpu_s, last_raw, last_idle)
                  elif ev_kind == "idle":
                      last_raw = max(last_raw, icount_s)
                      last_idle += 50
                      emit("advance_idle", vcpu_s, last_raw, last_idle)

          ops = [ev["op"] for ev in events]
          for required in ("retire", "send_ipi", "deliver_due_ipis", "advance_idle"):
              assert required in ops, f"missing {required} in live pause-ipi trace: {ops}"

          (out_dir / "live-pause-ipi-rr.ndjson").write_text(
              "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
          )

          pos_proc = run_check_trace(events)
          assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
          pos_verdict = json.loads(pos_proc.stdout)
          assert pos_verdict["ok"] is True, pos_verdict
          (out_dir / "formal-rr-clock-verdict.json").write_text(pos_proc.stdout)

          # Fail-closed negative control: mutate raw_retired backwards on a live transition.
          bad_events = copy.deepcopy(events)
          bad_events.append({
              "kind": "rr_machine_transition",
              "node": "pause-ipi-smp2",
              "op": "retire",
              "current_vcpu": 0,
              "cursor_position": cursor,
              "switch_quantum": switch_quantum,
              "raw_retired": max(0, last_raw - 1),
              "idle_bias": last_idle,
          })
          bad_proc = run_check_trace(bad_events)
          assert bad_proc.returncode != 0, "raw_retired regression must fail closed"
          assert json.loads(bad_proc.stdout)["ok"] is False
          PY

          {
            printf 'PASS\n'
            printf 'guest_vcpus=2\n'
            printf 'rr_switch_quantum=4096\n'
            printf 'ipi_to_ap_raw_icount_max=16384\n'
            printf 'pause_both_vcpus=true\n'
            printf 'bsp_hlt_reached=true\n'
            printf 'all_vcpus_idle_after_hlt=true\n'
            printf 'same_source_event_trace_match=true\n'
            printf 'formal_trace_verified=true\n'
            printf 'formal_negative_controls_failed_closed=true\n'
          } > "$out/result"
        '';
      }
    ];
  }
