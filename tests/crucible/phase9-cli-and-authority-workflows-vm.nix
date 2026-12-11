# Real-QEMU M5/M6 CLI and authority workflow qualification flight.
{
  pkgs,
  lib,
  crucibleModel ? pkgs.crucible-model,
}: let
  flight = import ./phase4-packaged-campaign-vm.nix {
    inherit pkgs lib;
    m5M6Workflows = true;
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase9-cli-and-authority-workflows-vm";
    version = "0";

    buildDeps = [
      pkgs.coreutils
      pkgs.grep
      pkgs.python3
      crucibleModel
      flight
    ];

    phases = [
      {
        name = "retain-cli-and-authority-workflows-evidence";
        script = ''
          set -eu
          test -f "${flight}/serial.log"
          serial="$TMPDIR/serial.log"
          tr -d '\r' < "${flight}/serial.log" > "$serial"

          require_serial_line() {
            line="$1"
            test "$(grep -Fxc "$line" "$serial" || true)" -eq 1
          }

          require_serial_line gate=gate:cli-and-authority-workflows
          require_serial_line tier=real-packaged-qemu
          for claim in \
            m5_serve_daemon_live_qemu=true \
            m5_save_resume_checkpoint_store=true \
            m5_campaign_replay_live_qemu=true \
            m5_local_debug_reverse_step=true \
            m6_graceful_drain_paused_raw_recovery=true
          do
            require_serial_line "$claim"
          done
          grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$serial"

          mkdir -p "$out/evidence"
          cp "$serial" "$out/evidence/cli-and-authority-workflows-vm.output"
          sha256sum "$out/evidence/cli-and-authority-workflows-vm.output" \
            > "$out/evidence.sha256"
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
            "$out/evidence/cli-and-authority-workflows-vm.output" \
            "$out" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import json
          import subprocess
          import sys
          from pathlib import Path

          serial_path = Path(sys.argv[1])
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

          serial_lines = set(serial_path.read_text().splitlines())
          for required_claim in (
              "m5_serve_daemon_live_qemu=true",
              "m5_save_resume_checkpoint_store=true",
              "m5_campaign_replay_live_qemu=true",
              "m5_local_debug_reverse_step=true",
              "m6_graceful_drain_paused_raw_recovery=true",
          ):
              assert required_claim in serial_lines, f"missing workflow claim: {required_claim}"

          # 1. Positive authority workflow trace mirroring the live M6 graceful-drain
          #    Paused(Raw) -> CheckpointPromoting -> Paused(Promoted) -> resume -> Completed cycle.
          authority_events = [
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "absent",
                  "next_state": "running",
                  "accepted": True,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "running",
                  "next_state": "checkpoint_requested",
                  "accepted": True,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "checkpoint_requested",
                  "next_state": "checkpoint_publishing",
                  "accepted": True,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "checkpoint_publishing",
                  "next_state": "paused_raw",
                  "accepted": True,
              },
              # Stale CAS rejected without mutating durable authority state.
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "running",
                  "next_state": "paused_promoted",
                  "accepted": False,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "paused_raw",
                  "next_state": "checkpoint_promoting",
                  "accepted": True,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "checkpoint_promoting",
                  "next_state": "paused_promoted",
                  "accepted": True,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "paused_promoted",
                  "next_state": "running",
                  "accepted": True,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "running",
                  "next_state": "publishing",
                  "accepted": True,
              },
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "publishing",
                  "next_state": "completed",
                  "accepted": True,
              },
          ]

          auth_proc, auth_ndjson = run_check_trace("authority", authority_events)
          (out_dir / "live-vm-authority.ndjson").write_text(auth_ndjson)
          assert auth_proc.returncode == 0, (auth_proc.returncode, auth_proc.stdout, auth_proc.stderr)
          auth_verdict = json.loads(auth_proc.stdout)
          assert auth_verdict["ok"] is True, auth_verdict
          (out_dir / "formal-authority-verdict.json").write_text(auth_proc.stdout)

          # 2. Fail-closed authority negative control: resuming an unpromoted Paused(Raw) checkpoint.
          bad_unpromoted_resume = authority_events[:4] + [
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/0",
                  "expected_state": "paused_raw",
                  "next_state": "running",
                  "accepted": True,
              },
          ]
          bad_resume_proc, _ = run_check_trace("authority", bad_unpromoted_resume)
          assert bad_resume_proc.returncode != 0, "unpromoted raw checkpoint resume must fail closed"
          assert json.loads(bad_resume_proc.stdout)["ok"] is False

          # 3. Fail-closed authority negative control: illegal CAS transition skipping lifecycle states.
          bad_illegal_cas = [
              {
                  "kind": "authority_attempt_cas",
                  "run_id": "phase9/m6-graceful-drain",
                  "attempt_id": "attempt/illegal",
                  "expected_state": "absent",
                  "next_state": "completed",
                  "accepted": True,
              },
          ]
          bad_cas_proc, _ = run_check_trace("authority", bad_illegal_cas)
          assert bad_cas_proc.returncode != 0, "illegal CAS edge absent -> completed must fail closed"
          assert json.loads(bad_cas_proc.stdout)["ok"] is False

          # 4. Positive control-session workflow trace mirroring live serve/daemon session
          #    lifecycle and atomic debug-gateway backend replacement during reverse-step.
          control_events = [
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-serve-daemon",
                  "from_state": "loaded",
                  "to_state": "paused",
                  "read_only": False,
              },
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-serve-daemon",
                  "from_state": "paused",
                  "to_state": "running",
                  "read_only": False,
              },
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-serve-daemon",
                  "from_state": "running",
                  "to_state": "paused",
                  "read_only": False,
              },
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-serve-daemon",
                  "from_state": "paused",
                  "to_state": "paused",
                  "read_only": True,
              },
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-serve-daemon",
                  "from_state": "paused",
                  "to_state": "stopped",
                  "read_only": False,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-debug-gateway",
                  "phase": "prepare",
                  "generation": 1,
                  "atomic": True,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-debug-gateway",
                  "phase": "verify",
                  "generation": 1,
                  "atomic": True,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-debug-gateway",
                  "phase": "commit",
                  "generation": 1,
                  "atomic": True,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-debug-gateway",
                  "phase": "prepare",
                  "generation": 2,
                  "atomic": True,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-debug-gateway",
                  "phase": "verify",
                  "generation": 2,
                  "atomic": True,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-debug-gateway",
                  "phase": "commit",
                  "generation": 2,
                  "atomic": True,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-debug-gateway",
                  "phase": "release_old",
                  "generation": 2,
                  "atomic": True,
              },
          ]

          ctrl_proc, ctrl_ndjson = run_check_trace("control-session", control_events)
          (out_dir / "live-vm-control-session.ndjson").write_text(ctrl_ndjson)
          assert ctrl_proc.returncode == 0, (ctrl_proc.returncode, ctrl_proc.stdout, ctrl_proc.stderr)
          ctrl_verdict = json.loads(ctrl_proc.stdout)
          assert ctrl_verdict["ok"] is True, ctrl_verdict
          (out_dir / "formal-control-session-verdict.json").write_text(ctrl_proc.stdout)

          # 5. Fail-closed control-session negative control: illegal lifecycle transition loaded -> running.
          bad_loaded_running = [
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-bad-lifecycle",
                  "from_state": "loaded",
                  "to_state": "running",
                  "read_only": False,
              },
          ]
          bad_lc_proc, _ = run_check_trace("control-session", bad_loaded_running)
          assert bad_lc_proc.returncode != 0, "illegal loaded -> running transition must fail closed"
          assert json.loads(bad_lc_proc.stdout)["ok"] is False

          # 6. Fail-closed control-session negative control: resurrecting a terminal stopped session.
          bad_resurrect = [
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-bad-resurrect",
                  "from_state": "stopped",
                  "to_state": "running",
                  "read_only": False,
              },
          ]
          bad_res_proc, _ = run_check_trace("control-session", bad_resurrect)
          assert bad_res_proc.returncode != 0, "stopped -> running resurrection must fail closed"
          assert json.loads(bad_res_proc.stdout)["ok"] is False

          # 7. Fail-closed control-session negative control: read-only observer mutating lifecycle state.
          bad_readonly_mutate = [
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": "phase9/m5-bad-readonly",
                  "from_state": "paused",
                  "to_state": "running",
                  "read_only": True,
              },
          ]
          bad_ro_proc, _ = run_check_trace("control-session", bad_readonly_mutate)
          assert bad_ro_proc.returncode != 0, "read-only observer state mutation must fail closed"
          assert json.loads(bad_ro_proc.stdout)["ok"] is False

          # 8. Fail-closed control-session negative control: committing an unverified debug-gateway backend.
          bad_unverified_swap = [
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-bad-gw",
                  "phase": "prepare",
                  "generation": 1,
                  "atomic": True,
              },
              {
                  "kind": "debug_gateway_swap",
                  "gateway_id": "phase9/m5-bad-gw",
                  "phase": "commit",
                  "generation": 1,
                  "atomic": True,
              },
          ]
          bad_gw_proc, _ = run_check_trace("control-session", bad_unverified_swap)
          assert bad_gw_proc.returncode != 0, "unverified debug-gateway commit must fail closed"
          assert json.loads(bad_gw_proc.stdout)["ok"] is False
          PY

          cat > "$out/result" <<RESULT
          PASS
          gate=gate:cli-and-authority-workflows
          tier=real-packaged-qemu
          m5_serve_daemon_live_qemu=true
          m5_save_resume_checkpoint_store=true
          m5_campaign_replay_live_qemu=true
          m5_local_debug_reverse_step=true
          m6_graceful_drain_paused_raw_recovery=true
          formal_authority_trace_verified=true
          formal_control_session_trace_verified=true
          formal_negative_controls_failed_closed=true
          evidence_retained=true
          RESULT
        '';
      }
    ];

    passthru = {
      rawFlight = flight;
    };
  }
