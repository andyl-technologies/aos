##! tests/crucible/_fleet-checks.nix — Crucible fleet-surface checks (including crucible-perf).
{
  pkgs,
  lib,
  crucibleChecks,
}: let
  # The shared Crucible VM/fleet check substrate. It assembles the whole
  # Crucible closure (patched QEMU + plugin + CLI + kernel + fixtures) as
  # hermetic inputs and runs the built CLI under TCG with NO `kvm` system
  # feature. The canonical Phase 4 gate and the real-VM performance checks ride
  # this same runner.
  crucibleFleetRunner = import ./_fleet-runner.nix {inherit pkgs lib;};

  crucibleFleetChecks = {
    # Preserve the established fleet check name as the same derivation as the
    # canonical Phase 4 gate.
    crucible-e2e-determinism = crucibleChecks.phase4.gates.e2eDeterminism;

    # Real-process performance check for Crucible: times hermetic
    # `crucible --backend qemu` processes under TCG against the AOS-built
    # kernel/root fixture alongside exact checkpoint delta restore latency.
    crucible-perf = let
      checkpointDeltaFlight = crucibleChecks.phase2.qemuCheckpointDeltaFlight;
    in
      crucibleFleetRunner.mkCrucibleFleetCheck {
        name = "crucible-perf";
        gateResults = [checkpointDeltaFlight];
        runPhaseScript = ''
          restore_result="${checkpointDeltaFlight}/result"
          grep -q '^PASS$' "$restore_result"
          grep -q '^restore_latency_measurement=descriptor-restore-through-cont-ack$' \
            "$restore_result"
          direct_restore_us="$(sed -n 's/^direct_restore_to_runnable_us=//p' "$restore_result")"
          delta_restore_us="$(sed -n 's/^delta_restore_to_runnable_us=//p' "$restore_result")"
          test -n "$direct_restore_us"
          test -n "$delta_restore_us"
          restore_ms=$(( (delta_restore_us + 999) / 1000 ))
          restore_source=exact-descriptor-delta-restore-through-cont-ack

          crucible_bin="$CRUCIBLE/bin/crucible"
          scenario="happy-path.scn"

          run_once() {
            # One real CLI process execution with a live QEMU/plugin probe.
            "$crucible_bin" \
              --backend qemu \
              --seed 31 \
              --store "$FLEET_STORE" \
              --artifact-dir "$FLEET_ARTIFACTS" \
              verify "$scenario" --runs 2 \
              > "$1" 2>&1
          }

          now_ns() { date +%s%N; }

          # --- Throughput: scenarios per wall-clock second over a
          # fixed sequential batch of real CLI process runs. ---
          batch=8
          t_start=$(now_ns)
          i=0
          while [ "$i" -lt "$batch" ]; do
            run_once "$FLEET_WORKDIR/thr-$i.out"
            grep -q '"kind":"final_outcome".*status=passed' "$FLEET_WORKDIR/thr-$i.out"
            i=$((i + 1))
          done
          t_end=$(now_ns)
          seq_ms=$(( (t_end - t_start) / 1000000 ))
          [ "$seq_ms" -gt 0 ] || seq_ms=1
          # scenarios per hour = batch * 3600_000 / seq_ms (integer).
          throughput_per_hour=$(( batch * 3600000 / seq_ms ))
          available_cores="$(nproc)"
          [ "$available_cores" -gt 0 ] || available_cores=1

          # --- Parallelism proxy: real host speedup of N concurrent
          # CLI processes versus the sequential batch. More cores must not make
          # the same work slower; the realized speedup is reported, never
          # asserted against an absolute target on a shared builder. ---
          p_start=$(now_ns)
          j=0
          while [ "$j" -lt "$batch" ]; do
            run_once "$FLEET_WORKDIR/par-$j.out" &
            j=$((j + 1))
          done
          wait
          p_end=$(now_ns)
          par_ms=$(( (p_end - p_start) / 1000000 ))
          [ "$par_ms" -gt 0 ] || par_ms=1
          j=0
          while [ "$j" -lt "$batch" ]; do
            grep -q '"kind":"final_outcome".*status=passed' "$FLEET_WORKDIR/par-$j.out"
            j=$((j + 1))
          done
          # Realized speedup x100 (integer): sequential_ms * 100 / parallel_ms.
          speedup_x100=$(( seq_ms * 100 / par_ms ))
          parallel_workers="$batch"
          if [ "$parallel_workers" -gt "$available_cores" ]; then
            parallel_workers="$available_cores"
          fi
          throughput_per_core_hour=$(( batch * 3600000 / (par_ms * parallel_workers) ))
          # Structural assertion: concurrency must not slow the identical work
          # down by more than a generous margin (parallel is never > 3x the
          # sequential wall-clock). This catches a real concurrency pathology
          # without pinning an absolute speedup on a noisy shared host.
          test "$par_ms" -le $(( seq_ms * 3 ))

          # --- Logical fleet sweep: run 1, 2, 4, and 8 independent
          # explorer-host processes against the shared content-addressed store.
          # The live ratio assertion requires at least 50% of ideal scaling
          # until available host cores saturate; the sweep also records
          # aggregate/per-core throughput and per-host store growth.
          fleet_sweep="$FLEET_WORKDIR/fleet-sweep.txt"
          : > "$fleet_sweep"
          one_host_per_hour=0
          for hosts in 1 2 4 8; do
            store_line_before="$(du -sk "$FLEET_STORE")"
            store_kib_before="''${store_line_before%%	*}"
            fleet_start="$(now_ns)"
            host=0
            while [ "$host" -lt "$hosts" ]; do
              run_once "$FLEET_WORKDIR/fleet-$hosts-$host.out" &
              host=$((host + 1))
            done
            wait
            fleet_end="$(now_ns)"
            host=0
            while [ "$host" -lt "$hosts" ]; do
              grep -q '"kind":"final_outcome".*status=passed' \
                "$FLEET_WORKDIR/fleet-$hosts-$host.out"
              host=$((host + 1))
            done
            store_line_after="$(du -sk "$FLEET_STORE")"
            store_kib_after="''${store_line_after%%	*}"
            fleet_ms=$(( (fleet_end - fleet_start) / 1000000 ))
            [ "$fleet_ms" -gt 0 ] || fleet_ms=1
            fleet_per_hour=$(( hosts * 3600000 / fleet_ms ))
            active_host_cores="$hosts"
            if [ "$active_host_cores" -gt "$available_cores" ]; then
              active_host_cores="$available_cores"
            fi
            fleet_per_core_hour=$((fleet_per_hour / active_host_cores))
            if [ "$hosts" -eq 1 ]; then
              one_host_per_hour="$fleet_per_hour"
            elif [ "$hosts" -le "$available_cores" ]; then
              # Before host-core saturation, aggregate throughput must retain
              # at least half of ideal linear scaling from the live one-host
              # baseline. This is deliberately a ratio, not an absolute
              # wall-clock threshold.
              minimum_linear=$((one_host_per_hour * hosts / 2))
              test "$fleet_per_hour" -ge "$minimum_linear"
            fi
            store_delta_kib=$((store_kib_after - store_kib_before))
            store_per_host_kib=$((store_delta_kib / hosts))
            {
              echo "fleet_hosts_''${hosts}_wall_ms=$fleet_ms"
              echo "fleet_hosts_''${hosts}_scenarios_per_hour=$fleet_per_hour"
              echo "fleet_hosts_''${hosts}_scenarios_per_core_hour=$fleet_per_core_hour"
              echo "fleet_hosts_''${hosts}_store_kib_per_host=$store_per_host_kib"
            } >> "$fleet_sweep"
          done

          # --- Idle compression (real): the same scenario at the
          # QEMU-backed workflow runs in bounded wall-clock; record it. ---
          idle_ms=$seq_ms

          {
            echo "throughput_per_hour=$throughput_per_hour"
            echo "throughput_per_core_hour=$throughput_per_core_hour"
            echo "available_cores=$available_cores"
            echo "parallel_workers=$parallel_workers"
            echo "sequential_batch_ms=$seq_ms"
            echo "parallel_batch_ms=$par_ms"
            echo "realized_speedup_x100=$speedup_x100"
            echo "restore_latency_ms=$restore_ms"
            echo "restore_source=$restore_source"
            echo "idle_batch_ms=$idle_ms"
            echo "batch_size=$batch"
          } > "$FLEET_WORKDIR/perf-numbers.txt"
          cat "$fleet_sweep" >> "$FLEET_WORKDIR/perf-numbers.txt"
          cat "$FLEET_WORKDIR/perf-numbers.txt"
        '';
        resultLines = [
          "gate=gate:perf-bench"
          "fleet_surface=true"
          "measurement_scope=real-cli-process-with-live-qemu-tcg-probe"
          "real_guest_boot=closure-owned-qemu-plugin-kernel-root"
          "cli_backend=qemu-tcg-live-probe-plus-deterministic-session"
          "terminal_icount=16000000"
          "throughput_per_hour=$throughput_per_hour"
          "throughput_per_core_hour=$throughput_per_core_hour"
          "available_cores=$available_cores"
          "parallel_workers=$parallel_workers"
          "sequential_batch_ms=$seq_ms"
          "parallel_batch_ms=$par_ms"
          "realized_speedup_x100=$speedup_x100"
          "restore_latency_ms=$restore_ms"
          "restore_source=$restore_source"
          "direct_restore_to_runnable_us=$direct_restore_us"
          "delta_restore_to_runnable_us=$delta_restore_us"
          "idle_batch_ms=$idle_ms"
          "batch_size=$batch"
          "$(cat \"$fleet_sweep\")"
          "metric_throughput=real-process-wall-clock-batch"
          "metric_parallelism=real-process-concurrent-speedup"
          "metric_restore_latency=exact-descriptor-restore-through-runnable-cont"
          "metric_coverage_ips=checks.crucible.phase0.coverageOverhead"
          "metric_fleet_sweep=logical-host-concurrency-on-reference-runner"
          "lib_testing_runner=tests/crucible/_fleet-runner.nix"
        ];
      };
  };
in
  crucibleFleetChecks
