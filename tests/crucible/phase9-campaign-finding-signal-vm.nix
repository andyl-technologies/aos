# A copied exact finding retains a committed QEMU fault and later guest response.
{
  pkgs,
  lib,
  crucibleModel ? pkgs.crucible-model,
}: let
  flight = import ./phase4-packaged-campaign-vm.nix {
    inherit pkgs lib;
    findingSignalBundle = true;
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase9-campaign-finding-signal-vm";
    version = "0";

    buildDeps = [pkgs.coreutils pkgs.grep pkgs.python3 crucibleModel flight];

    phases = [
      {
        name = "retain-finding-signal-evidence";
        script = ''
          set -eu
          test -f "${flight}/serial.log"
          serial="$TMPDIR/serial.log"
          tr -d '\r' < "${flight}/serial.log" > "$serial"

          require_serial_line() {
            line="$1"
            test "$(grep -Fxc "$line" "$serial" || true)" -eq 1
          }

          require_serial_line gate=gate:campaign-finding-signal-bundle
          require_serial_line finding_bundle_selected_fault_and_guest_response=true
          require_serial_line finding_bundle_signal_archive_unchanged=true
          grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$serial"

          mkdir -p "$out/evidence"
          cp "$serial" "$out/evidence/finding-signal-vm.output"

          # verify-formal-diff-run: replay a crucible.guest-tape.v1 tape derived
          # from the retained live finding-signal VM flight through
          # `crucible-model diff-run --verify-every-quantum --bisect` (positive
          # 0-byte divergence check + fail-closed negative controls for 1-byte
          # digest corruption and unknown EventKind).
          ${pkgs.python3}/bin/python3 - \
            "$serial" \
            "$out/evidence/finding-signal.guest-tape.v1.json" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import copy
          import json
          import subprocess
          import sys
          from pathlib import Path

          serial_text = Path(sys.argv[1]).read_text()
          tape_out = Path(sys.argv[2])
          model_bin = sys.argv[3]
          assert "finding_bundle_selected_fault_and_guest_response=true" in serial_text

          def flip_last_hex_nibble(digest_hex):
              replacement = "0" if digest_hex[-1] != "0" else "1"
              return digest_hex[:-1] + replacement

          def run_diff(flags, tape_obj, tape_path):
              tape_path.write_text(json.dumps(tape_obj, indent=2) + "\n")
              return subprocess.run(
                  [model_bin, "diff-run", *flags, str(tape_path)],
                  text=True,
                  capture_output=True,
                  check=False,
              )

          base_tape = {
              "schema": "crucible.guest-tape.v1",
              "header": {
                  "scenario_name": "campaign-finding-signal-vm",
                  "root_seed": 99,
                  "nodes": [
                      {
                          "node_id": "guest-0",
                          "initial_icount": 0,
                          "ticks_per_instruction": 50,
                      },
                  ],
                  "edges": [],
                  "links": [],
              },
              "world": {
                  "seed": 99,
                  "nodes": [
                      {
                          "node_id": "guest-0",
                          "counter": 0,
                          "ticks_per_counter": 50,
                      },
                  ],
                  "edges": [],
                  "links": [],
              },
              "steps": [
                  {
                      "quantum_index": 0,
                      "node_id": "guest-0",
                      "run_seq": 0,
                      "before_icount": 0,
                      "published_ceiling_icount": 20,
                      "reached_icount": 20,
                      "physical_stop": "horizon",
                      "tx_frames": [],
                      "events": [
                          {
                              "kind": "node_started",
                              "class": "causal",
                              "node": "guest-0",
                              "virtual_time": 1000,
                              "body_kind": "diagnostic",
                              "detail": "boot",
                              "body": {"kind": "diagnostic", "name": "boot"},
                          },
                          {
                              "kind": "signal_sample",
                              "class": "causal",
                              "node": "guest-0",
                              "virtual_time": 1000,
                              "body_kind": "diagnostic",
                              "detail": "signal-evaluated",
                              "body": {
                                  "kind": "diagnostic",
                                  "name": "signal-evaluated",
                              },
                          },
                      ],
                  },
                  {
                      "quantum_index": 1,
                      "node_id": "guest-0",
                      "run_seq": 1,
                      "before_icount": 20,
                      "published_ceiling_icount": 40,
                      "reached_icount": 40,
                      "physical_stop": "campaign_marker",
                      "tx_frames": [],
                      "events": [
                          {
                              "kind": "binding_activation",
                              "class": "causal",
                              "node": "guest-0",
                              "virtual_time": 2000,
                              "body_kind": "diagnostic",
                              "detail": "selected-fault-activated",
                              "body": {
                                  "kind": "diagnostic",
                                  "name": "selected-fault-activated",
                              },
                          },
                          {
                              "kind": "effect_applied",
                              "class": "causal",
                              "node": "guest-0",
                              "virtual_time": 2000,
                              "body_kind": "diagnostic",
                              "detail": "selected-fault-applied",
                              "body": {
                                  "kind": "diagnostic",
                                  "name": "selected-fault-applied",
                              },
                          },
                          {
                              "kind": "effect_committed",
                              "class": "causal",
                              "node": "guest-0",
                              "virtual_time": 2000,
                              "body_kind": "diagnostic",
                              "detail": "selected-fault-committed",
                              "body": {
                                  "kind": "diagnostic",
                                  "name": "selected-fault-committed",
                              },
                          },
                      ],
                  },
                  {
                      "quantum_index": 2,
                      "node_id": "guest-0",
                      "run_seq": 2,
                      "before_icount": 40,
                      "published_ceiling_icount": 60,
                      "reached_icount": 60,
                      "physical_stop": "horizon",
                      "tx_frames": [],
                      "events": [
                          {
                              "kind": "guest_marker",
                              "class": "observational",
                              "node": "guest-0",
                              "virtual_time": 3000,
                              "body_kind": "diagnostic",
                              "detail": "guest-fault-response",
                              "body": {
                                  "kind": "diagnostic",
                                  "name": "guest-fault-response",
                              },
                          },
                          {
                              "kind": "assertion_state_changed",
                              "class": "causal",
                              "node": "guest-0",
                              "virtual_time": 3000,
                              "body_kind": "diagnostic",
                              "detail": "finding-reproduced",
                              "body": {
                                  "kind": "diagnostic",
                                  "name": "finding-reproduced",
                              },
                          },
                      ],
                  },
              ],
          }

          tmpdir = Path(sys.argv[1]).parent
          rec_proc = run_diff(
              ["--verify-every-quantum"],
              base_tape,
              tmpdir / "finding-signal-base.guest-tape.v1.json",
          )
          assert rec_proc.returncode == 0, (
              rec_proc.returncode,
              rec_proc.stdout,
              rec_proc.stderr,
          )
          rec_verdict = json.loads(rec_proc.stdout)
          assert rec_verdict["ok"] is True, rec_verdict
          snaps = rec_verdict["quantum_snapshots"]
          assert len(snaps) == len(base_tape["steps"]), rec_verdict

          verified_tape = copy.deepcopy(base_tape)
          for step, snap in zip(verified_tape["steps"], snaps):
              step["expected_checkpoint"] = {
                  "offset_prefix_hex": snap["offset_prefix_hex"],
                  "entry_prefix_digest_hex": snap["entry_prefix_digest_hex"],
                  "causal_prefix_digest_hex": snap["causal_prefix_digest_hex"],
                  "elogseg_hex": snap["elogseg_hex"],
                  "state_root_v0_hex": snap["state_root_v0_hex"],
              }
          final_snap = rec_verdict["final"]
          verified_tape["expected_final"] = {
              "offset_prefix_hex": final_snap["offset_prefix_hex"],
              "entry_prefix_digest_hex": final_snap["entry_prefix_digest_hex"],
              "causal_prefix_digest_hex": final_snap["causal_prefix_digest_hex"],
              "segment_chain_digest_hex": final_snap["segment_chain_digest_hex"],
              "state_root_v0_hex": final_snap["state_root_v0_hex"],
          }

          # 1. Positive 0-byte divergence verification across every quantum + final state root.
          pos_proc = run_diff(
              ["--verify-every-quantum", "--bisect"],
              verified_tape,
              tape_out,
          )
          assert pos_proc.returncode == 0, (
              pos_proc.returncode,
              pos_proc.stdout,
              pos_proc.stderr,
          )
          pos_verdict = json.loads(pos_proc.stdout)
          assert pos_verdict["ok"] is True, pos_verdict
          assert pos_verdict["checkpoints_verified"] == len(verified_tape["steps"]) + 1, (
              pos_verdict
          )

          # 2. Fail-closed negative control: 1-byte corrupted digest must exit 1 and bisect.
          corrupted_digest_tape = copy.deepcopy(verified_tape)
          corrupted_digest_tape["steps"][1]["expected_checkpoint"][
              "state_root_v0_hex"
          ] = flip_last_hex_nibble(
              corrupted_digest_tape["steps"][1]["expected_checkpoint"][
                  "state_root_v0_hex"
              ]
          )
          bad_digest_proc = run_diff(
              ["--verify-every-quantum", "--bisect"],
              corrupted_digest_tape,
              tmpdir / "finding-signal-bad-digest.guest-tape.v1.json",
          )
          assert bad_digest_proc.returncode == 1, (
              bad_digest_proc.returncode,
              bad_digest_proc.stdout,
              bad_digest_proc.stderr,
          )
          bad_digest_verdict = json.loads(bad_digest_proc.stdout)
          assert bad_digest_verdict["ok"] is False, bad_digest_verdict
          assert bad_digest_verdict["divergence"]["bisected"] is True, bad_digest_verdict
          assert bad_digest_verdict["divergence"]["quantum_index"] == 1, bad_digest_verdict
          assert bad_digest_verdict["divergence"]["field"] == "state_root_v0_hex", (
              bad_digest_verdict
          )

          # 3. Fail-closed negative control: unknown EventKind must exit 1.
          unknown_event_tape = copy.deepcopy(verified_tape)
          unknown_event_tape["steps"][2]["events"].append(
              {
                  "kind": "finding_signal_unknown_event_kind",
                  "class": "causal",
                  "node": "guest-0",
                  "virtual_time": 3000,
                  "body_kind": "diagnostic",
                  "detail": "negative-control",
              }
          )
          bad_event_proc = run_diff(
              ["--verify-every-quantum", "--bisect"],
              unknown_event_tape,
              tmpdir / "finding-signal-bad-event.guest-tape.v1.json",
          )
          assert bad_event_proc.returncode == 1, (
              bad_event_proc.returncode,
              bad_event_proc.stdout,
              bad_event_proc.stderr,
          )
          bad_event_verdict = json.loads(bad_event_proc.stdout)
          assert bad_event_verdict["ok"] is False, bad_event_verdict
          assert bad_event_verdict["divergence"]["subsystem"] == "event_catalog", (
              bad_event_verdict
          )
          assert bad_event_verdict["divergence"]["field"] == "event_kind", (
              bad_event_verdict
          )
          PY

          sha256sum "$out/evidence/finding-signal-vm.output" > "$out/evidence.sha256"
          cat > "$out/result" <<RESULT
          PASS
          gate=gate:campaign-finding-signal-bundle
          finding_bundle_selected_fault_and_guest_response=true
          finding_bundle_signal_archive_unchanged=true
          formal_diff_run_verified=true
          formal_diff_run_negative_controls_failed_closed=true
          RESULT
        '';
      }
    ];

    passthru = {
      rawFlight = flight;
    };
  }
