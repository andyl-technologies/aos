# Live end-to-end verification of all five M3 QEMU determinism fixes inside the
# Nix sandbox using real qemu-system-x86_64 and qemu-system-aarch64 under -accel sim.
{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase9.gates.qemuDeterminismFixesVm",
}: let
  guestBinary = pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-guest";
    version = "0";
    src = null;

    phases = [
      {
        name = "build-guest";
        script = ''
          set -eu
          mkdir -p "$out/bin"
          cc -std=gnu11 -O2 -Wall -Wextra -Werror \
            ${./_qemu-determinism-fixes-guest.c} \
            -o "$out/bin/determinism-fixes-guest"
        '';
      }
    ];
  };

  initramfs = pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-initramfs";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.cpio
      pkgs.findutils
      pkgs.grep
      pkgs.pigz
    ];

    exportReferencesGraph = [
      "closure-guest"
      guestBinary
    ];

    phases = [
      {
        name = "build-initramfs";
        script = ''
          set -eu

          grep -h '^/nix/store/' closure-guest | sort -u > closure-paths

          mkdir -p root/nix/store root/proc root/sys root/dev root/mnt root/tmp
          while IFS= read -r store_path; do
            cp -a "$store_path" root"$store_path"
          done < closure-paths

          # Execute the probe binary directly as PID 1 to keep boot fast and minimal.
          ln -sfn ${guestBinary}/bin/determinism-fixes-guest root/init

          mkdir -p "$out"
          (
            cd root
            find . -print0 \
              | LC_ALL=C sort -z \
              | cpio --quiet -o -H newc -R +0:+0 --reproducible --null \
              | pigz -9 -n -p "''${NIX_BUILD_CORES:-1}" > "$out/initrd.img"
          )
          test -s "$out/initrd.img"
        '';
      }
    ];
  };

  aarch64Guest = pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-aarch64-guest";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.llvm
    ];

    phases = [
      {
        name = "build-aarch64-guest";
        script = ''
          set -eu
          mkdir -p "$out"
          ${pkgs.llvm}/bin/clang --no-default-config \
            --target=aarch64-none-elf \
            -c ${./_qemu-determinism-fixes-aarch64.S} \
            -o aarch64-guest.o
          ${pkgs.llvm}/bin/ld.lld \
            -T ${./_qemu-determinism-fixes-aarch64.ld} \
            aarch64-guest.o \
            -o "$out/aarch64-guest.elf"
          test -s "$out/aarch64-guest.elf"
        '';
      }
    ];
  };

  kernel = pkgs.linux-crucible;
in
  pkgs.mkDerivation {
    pname = "crucible-phase9-qemu-determinism-fixes-vm";
    version = "0";
    src = null;

    buildDeps = [
      pkgs.coreutils
      pkgs.glib.dev
      pkgs.grep
      pkgs.python3
      aarch64Guest
      crucibleModel
      initramfs
      kernel
      qemuPackage
    ];

    phases = [
      {
        name = "run-qemu-determinism-fixes";
        script = ''
          set -eu
          unset LD_LIBRARY_PATH || true

          cp ${./phase2-qemu-fault-manifest-bindings.h} phase2-qemu-fault-manifest-bindings.h
          cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter \
            -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            -I"$PWD" \
            -I${pkgs.glib.dev}/include/glib-2.0 \
            -I${pkgs.glib.dev}/lib/glib-2.0/include \
            ${./_qemu-determinism-fixes-plugin.c} \
            -o determinism-fixes-plugin.so

          vmlinuz=""
          for image in ${kernel}/boot/vmlinuz-*; do
            vmlinuz="$image"
            break
          done
          test -f "$vmlinuz"

          mkdir -p "$out"
          ${pkgs.python3}/bin/python3 ${./_qemu-determinism-fixes.py} \
            --qemu-x86 ${qemuPackage}/bin/qemu-system-x86_64 \
            --qemu-aarch64 ${qemuPackage}/bin/qemu-system-aarch64 \
            --kernel "$vmlinuz" \
            --initrd ${initramfs}/initrd.img \
            --aarch64-elf ${aarch64Guest}/aarch64-guest.elf \
            --plugin "$PWD/determinism-fixes-plugin.so" \
            --result-out "$out/result" \
            --trace-dir "$out" \
            --attr-path ${lib.escapeShellArg attrPath}

          grep -Fxq PASS "$out/result"
        '';
      }
      {
        name = "verify-formal-trace";
        script = ''
          set -eu
          unset LD_LIBRARY_PATH || true

          ${crucibleModel}/bin/crucible-model replay \
            ${crucibleModel}/share/crucible/formal/vectors \
            > "$out/formal-vectors.log"
          grep -Fq "0 failures" "$out/formal-vectors.log"

          ${pkgs.python3}/bin/python3 - \
            "$out" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import copy
          import json
          import subprocess
          import sys
          from pathlib import Path

          TICKS_PER_INSTRUCTION = 50

          out_dir = Path(sys.argv[1])
          model_bin = sys.argv[2]

          def run_check_trace(model_name, events):
              ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
              return subprocess.run(
                  [model_bin, "check-trace", model_name],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )

          def load_live_ndjson(filename):
              path = out_dir / filename
              assert path.is_file(), f"missing live QEMU trace file: {path}"
              events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
              assert events, f"empty live QEMU trace file: {path}"
              return events

          # 1. Validate live-VM barrier lifecycle recorded during real QEMU execution.
          barrier_events = load_live_ndjson("live-vm-node-contract.ndjson")
          barrier_kinds = {ev.get("kind") for ev in barrier_events}
          for required in (
              "barrier_node_registered",
              "barrier_activated",
              "barrier_node_stepped",
              "barrier_node_checkpoint_captured",
              "barrier_node_checkpoint_restored",
              "barrier_shut_down",
          ):
              assert required in barrier_kinds, f"missing {required} in live node-contract trace"

          proc = run_check_trace("node-contract", barrier_events)
          assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
          verdict = json.loads(proc.stdout)
          assert verdict["ok"] is True, verdict
          assert verdict["state"]["barrier_state"] == "shut_down", verdict
          (out_dir / "formal-node-contract-verdict.json").write_text(proc.stdout)

          bad_barrier = copy.deepcopy(barrier_events)
          step_idx = next(
              idx for idx, ev in enumerate(bad_barrier) if ev.get("kind") == "barrier_node_stepped"
          )
          bad_barrier[step_idx]["reached_ps"] = (
              bad_barrier[step_idx]["ceiling_ps"] + TICKS_PER_INSTRUCTION
          )
          bad_proc = run_check_trace("node-contract", bad_barrier)
          assert bad_proc.returncode != 0, "ceiling overrun trace must fail closed"
          assert json.loads(bad_proc.stdout)["ok"] is False

          # 2. Validate live-VM scheduler quantum progression recorded during real QEMU execution.
          scheduler_events = load_live_ndjson("live-vm-scheduler.ndjson")
          sched_kinds = {ev.get("kind") for ev in scheduler_events}
          for required in ("scheduler_pick", "scheduler_commit", "scheduler_run_journal_sealed"):
              assert required in sched_kinds, f"missing {required} in live scheduler trace"

          sched_proc = run_check_trace("scheduler", scheduler_events)
          assert sched_proc.returncode == 0, (sched_proc.returncode, sched_proc.stdout, sched_proc.stderr)
          sched_verdict = json.loads(sched_proc.stdout)
          assert sched_verdict["ok"] is True, sched_verdict
          (out_dir / "formal-scheduler-verdict.json").write_text(sched_proc.stdout)

          bad_sched = copy.deepcopy(scheduler_events)
          first_pick_idx = next(
              idx for idx, ev in enumerate(bad_sched) if ev.get("kind") == "scheduler_pick"
          )
          first_commit_idx = next(
              idx for idx, ev in enumerate(bad_sched) if ev.get("kind") == "scheduler_commit"
          )
          bad_sched[first_commit_idx]["committed_ticks"] = (
              bad_sched[first_pick_idx]["horizon_ticks"] + TICKS_PER_INSTRUCTION
          )
          bad_sched_proc = run_check_trace("scheduler", bad_sched)
          assert bad_sched_proc.returncode != 0, "committed_past_horizon must fail closed"
          assert json.loads(bad_sched_proc.stdout)["ok"] is False

          # 3. Validate live-VM RR control-boundary transitions recorded during real QEMU execution.
          rr_events = load_live_ndjson("live-vm-rr-boundary.ndjson")
          rr_reasons = {ev.get("reason") for ev in rr_events}
          for required in ("request", "ack", "complete"):
              assert required in rr_reasons, f"missing RR reason {required} in live rr-boundary trace"

          rr_proc = run_check_trace("rr-boundary", rr_events)
          assert rr_proc.returncode == 0, (rr_proc.returncode, rr_proc.stdout, rr_proc.stderr)
          rr_verdict = json.loads(rr_proc.stdout)
          assert rr_verdict["ok"] is True, rr_verdict
          (out_dir / "formal-rr-boundary-verdict.json").write_text(rr_proc.stdout)

          # Mutate a copy of the live RR trace by dropping the ack before complete.
          bad_rr = [
              copy.deepcopy(ev) for ev in rr_events if ev.get("reason") != "ack"
          ]
          bad_rr_proc = run_check_trace("rr-boundary", bad_rr)
          assert bad_rr_proc.returncode != 0, "unacknowledged RR complete must fail closed"
          assert json.loads(bad_rr_proc.stdout)["ok"] is False
          PY
        '';
      }
    ];

    meta = {
      description = "Live verification of all five M3 QEMU determinism fixes under -accel sim";
    };
  }
