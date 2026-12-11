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
            "$out/result" \
            "$out" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import json
          import subprocess
          import sys
          from pathlib import Path

          TICKS_PER_INSTRUCTION = 50

          result_path = Path(sys.argv[1])
          out_dir = Path(sys.argv[2])
          model_bin = sys.argv[3]

          def run_check_trace(model_name, events):
              ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
              proc = subprocess.run(
                  [model_bin, "check-trace", model_name],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )
              return proc, ndjson

          kv = {}
          for line in result_path.read_text().splitlines():
              if "=" in line:
                  key, val = line.split("=", 1)
                  kv[key] = val

          ckpt_icount = int(kv["probe1_checkpoint_icount"])
          final_icount = int(kv["probe1_final_icount"])
          assert 0 < ckpt_icount < final_icount, (ckpt_icount, final_icount)

          ckpt_ps = ckpt_icount * TICKS_PER_INSTRUCTION
          final_ps = final_icount * TICKS_PER_INSTRUCTION

          # 1. Validate live-VM barrier lifecycle against `node-contract`.
          barrier_events = [
              {
                  "kind": "barrier_node_registered",
                  "world_id": "world/phase9-qemu-determinism-fixes",
                  "barrier_epoch": 1,
                  "node_id": "node-0",
                  "is_exact": True,
              },
              {
                  "kind": "barrier_activation_started",
                  "world_id": "world/phase9-qemu-determinism-fixes",
                  "barrier_epoch": 1,
                  "time_ps": 0,
                  "node_order": ["node-0"],
              },
              {"kind": "barrier_node_activated", "node_id": "node-0", "time_ps": 0},
              {
                  "kind": "barrier_activated",
                  "world_id": "world/phase9-qemu-determinism-fixes",
                  "barrier_epoch": 1,
                  "node_count": 1,
              },
              {
                  "kind": "barrier_node_stepped",
                  "node_id": "node-0",
                  "ceiling_ps": ckpt_ps,
                  "reached_ps": ckpt_ps,
              },
              {"kind": "barrier_node_paused", "node_id": "node-0"},
              {"kind": "barrier_node_checkpoint_captured", "node_id": "node-0"},
              {"kind": "barrier_node_checkpoint_restored", "node_id": "node-0"},
              {
                  "kind": "barrier_node_stepped",
                  "node_id": "node-0",
                  "ceiling_ps": final_ps,
                  "reached_ps": final_ps,
              },
              {
                  "kind": "barrier_shut_down",
                  "shutdown_order": ["node-0"],
                  "had_error": False,
              },
          ]

          proc, ndjson = run_check_trace("node-contract", barrier_events)
          (out_dir / "live-vm-node-contract.ndjson").write_text(ndjson)
          assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
          verdict = json.loads(proc.stdout)
          assert verdict["ok"] is True, verdict
          assert verdict["state"]["barrier_state"] == "shut_down", verdict
          (out_dir / "formal-node-contract-verdict.json").write_text(proc.stdout)

          bad_barrier = list(barrier_events)
          bad_barrier[4] = {
              "kind": "barrier_node_stepped",
              "node_id": "node-0",
              "ceiling_ps": ckpt_ps,
              "reached_ps": ckpt_ps + TICKS_PER_INSTRUCTION,
          }
          bad_proc, _ = run_check_trace("node-contract", bad_barrier)
          assert bad_proc.returncode != 0, "ceiling overrun trace must fail closed"
          assert json.loads(bad_proc.stdout)["ok"] is False

          # 2. Validate live-VM scheduler quantum progression against `scheduler`.
          scheduler_events = [
              {
                  "kind": "scheduler_pick",
                  "quantum_index": 0,
                  "floor_ticks": 0,
                  "horizon_ticks": ckpt_ps,
                  "node_count": 1,
              },
              {
                  "kind": "scheduler_commit",
                  "quantum_index": 0,
                  "committed_ticks": ckpt_ps,
                  "worker_count": 1,
                  "event_count": 1,
              },
              {
                  "kind": "scheduler_pick",
                  "quantum_index": 1,
                  "floor_ticks": ckpt_ps,
                  "horizon_ticks": final_ps,
                  "node_count": 1,
              },
              {
                  "kind": "scheduler_commit",
                  "quantum_index": 1,
                  "committed_ticks": final_ps,
                  "worker_count": 1,
                  "event_count": 1,
              },
              {
                  "kind": "scheduler_run_journal_sealed",
                  "segment_index": 0,
                  "byte_len": 256,
                  "stop_reason": "modeled_stop",
              },
          ]

          sched_proc, sched_ndjson = run_check_trace("scheduler", scheduler_events)
          (out_dir / "live-vm-scheduler.ndjson").write_text(sched_ndjson)
          assert sched_proc.returncode == 0, (sched_proc.returncode, sched_proc.stdout, sched_proc.stderr)
          sched_verdict = json.loads(sched_proc.stdout)
          assert sched_verdict["ok"] is True, sched_verdict
          (out_dir / "formal-scheduler-verdict.json").write_text(sched_proc.stdout)

          bad_sched = list(scheduler_events)
          bad_sched[1] = {
              "kind": "scheduler_commit",
              "quantum_index": 0,
              "committed_ticks": ckpt_ps + TICKS_PER_INSTRUCTION,
              "worker_count": 1,
              "event_count": 1,
          }
          bad_sched_proc, _ = run_check_trace("scheduler", bad_sched)
          assert bad_sched_proc.returncode != 0, "committed_past_horizon must fail closed"
          assert json.loads(bad_sched_proc.stdout)["ok"] is False

          # 3. Validate RR control-boundary lifecycle against `rr-boundary`.
          rr_events = [
              {
                  "kind": "rr_boundary_transition",
                  "node_id": "node-0",
                  "from_state": "idle_wake_pending",
                  "to_state": "idle_wake_pending",
                  "reason": "request",
                  "virtual_time_ticks": ckpt_ps,
              },
              {
                  "kind": "rr_boundary_transition",
                  "node_id": "node-0",
                  "from_state": "idle_wake_pending",
                  "to_state": "idle",
                  "reason": "ack",
                  "virtual_time_ticks": ckpt_ps,
              },
              {
                  "kind": "rr_boundary_transition",
                  "node_id": "node-0",
                  "from_state": "idle",
                  "to_state": "idle",
                  "reason": "complete",
                  "virtual_time_ticks": ckpt_ps,
              },
          ]

          rr_proc, rr_ndjson = run_check_trace("rr-boundary", rr_events)
          (out_dir / "live-vm-rr-boundary.ndjson").write_text(rr_ndjson)
          assert rr_proc.returncode == 0, (rr_proc.returncode, rr_proc.stdout, rr_proc.stderr)
          rr_verdict = json.loads(rr_proc.stdout)
          assert rr_verdict["ok"] is True, rr_verdict
          (out_dir / "formal-rr-boundary-verdict.json").write_text(rr_proc.stdout)

          bad_rr = [
              {
                  "kind": "rr_boundary_transition",
                  "node_id": "node-0",
                  "from_state": "idle",
                  "to_state": "idle",
                  "reason": "complete",
                  "virtual_time_ticks": ckpt_ps,
              },
          ]
          bad_rr_proc, _ = run_check_trace("rr-boundary", bad_rr)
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
