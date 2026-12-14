# Real-QEMU M5/M6 CLI and authority workflow qualification flight.
{
  pkgs,
  lib,
  crucibleModel ? pkgs.crucible-model,
}: let
  flight = import ./phase4-packaged-campaign-vm.nix {
    inherit pkgs lib crucibleModel;
    m5M6Workflows = true;
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase9-cli-and-authority-workflows-vm";
    version = "0";

    buildDeps = [
      pkgs.coreutils
      pkgs.grep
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
            m6_graceful_drain_paused_raw_recovery=true \
            formal_authority_trace_verified=true \
            formal_control_session_trace_verified=true \
            formal_negative_controls_failed_closed=true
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
        name = "verify-formal-vectors";
        script = ''
          set -eu
          unset LD_LIBRARY_PATH || true

          ${crucibleModel}/bin/crucible-model replay \
            ${crucibleModel}/share/crucible/formal/vectors \
            > "$out/formal-vectors.log"
          grep -Fq "0 failures" "$out/formal-vectors.log"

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
