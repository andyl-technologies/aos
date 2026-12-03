{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase1.singleVmFingerprint",
  dependencies ? [],
}: let
  productionFlight = import ./phase7-production-rust-plugin-flight.nix {
    inherit pkgs lib;
    attrPath = "checks.crucible.phase7.productionRustPluginFlight";
  };
  projectionManifest = import ./phase2-qemu-fingerprint-projection-manifest.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-production-fingerprint-sample";
    version = "0";
    src = null;
    buildDeps = [pkgs.coreutils pkgs.gawk pkgs.grep productionFlight projectionManifest] ++ dependencies;

    phases = [
      {
        name = "verify-production-fingerprint-evidence";
        script = ''
          set -eu
          flight=${lib.escapeShellArg "${productionFlight}/serial.log"}
          manifest="${projectionManifest}/result"

          # The VM result is only PASS; retain the unique authenticated result frame.
          tr -d '\r' < "$flight" > "$TMPDIR/flight-serial"
          test "$(grep -Fxc PRODUCTION_PLUGIN_RESULT_BEGIN "$TMPDIR/flight-serial")" -eq 1
          test "$(grep -Fxc PRODUCTION_PLUGIN_RESULT_END "$TMPDIR/flight-serial")" -eq 1
          awk '
            $0 == "PRODUCTION_PLUGIN_RESULT_BEGIN" {
              if (state != 0) exit 1
              state = 1
              next
            }
            $0 == "PRODUCTION_PLUGIN_RESULT_END" {
              if (state != 1 || payload_lines == 0) exit 1
              state = 2
              next
            }
            state == 1 {
              print
              payload_lines += 1
            }
            END {
              if (state != 2) exit 1
            }
          ' "$TMPDIR/flight-serial" > "$TMPDIR/flight-evidence"
          flight="$TMPDIR/flight-evidence"

          for line in \
            PASS \
            rust_plugin_loaded=true \
            diskless_multiboot_runs=2 \
            fingerprint_flight_variants=reference,host-preempted \
            vcpu_count=4 \
            sample_count=5 \
            sample_target_picoseconds=2000000,2000001,2000051,4000000,8000000 \
            sample_stream_restart_identical=true \
            on_demand_boundary_stream_bit_identical=true \
            instruction_exact_window_lower_picoseconds=2000001 \
            instruction_exact_window_upper_picoseconds=2000051 \
            instruction_exact_window_width_picoseconds=50 \
            fractional_phase_no_retirement=true \
            fractional_phase_timer_projection_changed=true \
            instruction_exact_raw_retirement_successor=true \
            instruction_exact_rr_successor=true \
            instruction_exact_state_projection_changed=true \
            instruction_exact_fingerprint_changed=true \
            instruction_exact_localization=one-instruction-window \
            bounded_scheduler_preemption_applied=true \
            component_failures=0 \
            per_vcpu_register_files_present=true \
            sample_logical_picoseconds_equal_target=true
          do
            test "$(grep -Fxc "$line" "$flight")" -eq 1
          done
          grep -Fxq PASS "$manifest"
          grep -Fxq gate=gate:qemu-fingerprint-projection-manifest "$manifest"
          grep -Fxq schema_version=4 "$manifest"
          grep -Fxq integrated_fixed_configuration_runner=true "$manifest"

          mkdir -p "$out"
          cp "$flight" "$out/production-flight-result"
          cp "$manifest" "$out/projection-manifest-result"
          cat > "$out/result" <<'RESULT'
          PASS
          check=${attrPath}
          gate=gate:single-vm-fingerprint
          status=complete
          real_qemu_source=checks.crucible.phase7.productionRustPluginFlight
          projection_source=checks.crucible.phase2.qemuFingerprintProjectionManifest
          scenario=production-diskless-smp4
          host_adversary=bounded-scheduler-preemption
          samples=5
          sample_target_picoseconds=2000000,2000001,2000051,4000000,8000000
          execution_fingerprint=production-FingerprintSample-provider-projection
          sampling_axis=aggregate-node-icount
          observation_mode=loaded-rust-plugin
          restart_stream_identity=true
          mismatch_policy=first-mismatch-is-failure
          mismatch_localization=one-instruction-window
          instruction_exact_window_picoseconds=2000001,2000051
          fractional_phase_window_picoseconds=2000000,2000001
          fractional_phase_no_retirement=true
          fractional_phase_timer_projection_changed=true
          instruction_exact_rr_cursor=authenticated-owner-and-position
          instruction_exact_raw_retirement_successor=true
          instruction_exact_state_projection=owning-vcpu-register-digest
          RESULT
        '';
      }
    ];
  }
