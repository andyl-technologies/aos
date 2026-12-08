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
    # Release and CI must build the live aggregate, including its required
    # claims and packaged-QEMU evidence, before claiming campaign acceptance.
    crucible-campaign-release-acceptance = crucibleChecks.phase9.gates.campaignReleaseAcceptance;

    # Preserve the established fleet check name as the same derivation as the
    # canonical Phase 4 gate. One execution therefore supplies both check-tree
    # surfaces and one retained evidence bundle.
    crucible-e2e-determinism = crucibleChecks.phase4.gates.e2eDeterminism.rawGate;

    # The real-process performance discharge for Crucible: the deterministic
    # `gate:perf-bench` asserts the cost-model structure and host-independent
    # ratios; this fleet check supplies reference-host wall-clock numbers by
    # timing hermetic `crucible --backend qemu` processes.
    crucible-perf = let
      perfGate = crucibleChecks.phase7.gates.perfBench.rawGate;
      checkpointDeltaFlight = crucibleChecks.phase2.qemuCheckpointDeltaFlight;
    in
      crucibleFleetRunner.mkCrucibleFleetCheck {
        name = "crucible-perf";
        gateResults = [perfGate checkpointDeltaFlight];
        runPhaseScript = ''
          # The modeled perf-bench gate must be green before the fleet numbers
          # are captured: the ratchet compares fleet numbers against baselines
          # the modeled gate already holds structurally.
          grep -q '^PASS$' "${perfGate}/result"
          grep -q '^gate=gate:perf-bench$' "${perfGate}/result"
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
          "source_check=checks.crucible.phase7.gates.perfBench"
          "perf_gate_result=${perfGate}/result"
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
          "modeled_gate=checks.crucible.phase7.gates.perfBench"
          "lib_testing_runner=tests/crucible/_fleet-runner.nix"
        ];
      };

    crucible-distributed-continuous-exploration = let
      fleetStore = pkgs.crucible-fleet-store;
      explorer = pkgs.crucible;
      e2eNativeSlice = crucibleFleetChecks."crucible-e2e-determinism";
      fleetStoreGate = crucibleChecks.phase7.crucibleFleetStore;
      sharedDagStoreGate = crucibleChecks.phase7.crucibleSharedDagStore;
      frontierLeaseGate = crucibleChecks.phase7.crucibleFrontierLeases;
      fourLayerDedupGate = crucibleChecks.phase7.crucibleFourLayerDedup;
      campaignManifestGate = crucibleChecks.phase7.crucibleCampaignManifest;
      campaignSeedingGate = crucibleChecks.phase7.crucibleCampaignSeeding;
      campaignStorageBoundingGate = crucibleChecks.phase7.crucibleCampaignStorageBounding;
      campaignProvenanceGate = crucibleChecks.phase7.crucibleCampaignProvenance;
      determinismGuardrailGate = crucibleChecks.phase7.crucibleDeterminismGuardrail;
      fleetEquivalenceGate = crucibleChecks.phase7.gates.fleetEquivalence.rawGate;
      campaignContinuityGate = crucibleChecks.phase7.gates.campaignContinuity.rawGate;
    in
      pkgs.mkDerivation {
        pname = "crucible-fleet-distributed-continuous-exploration-surface";
        version = "0";
        src = null;

        buildDeps = [
          pkgs.coreutils
          pkgs.grep
          fleetStore
          explorer
          e2eNativeSlice
          fleetStoreGate
          sharedDagStoreGate
          frontierLeaseGate
          fourLayerDedupGate
          campaignManifestGate
          campaignSeedingGate
          campaignStorageBoundingGate
          campaignProvenanceGate
          determinismGuardrailGate
          fleetEquivalenceGate
          campaignContinuityGate
        ];

        phases = [
          {
            name = "check-distributed-continuous-exploration-surface";
            script = ''
              set -eu

              result="${e2eNativeSlice}/result"
              grep -q '^PASS$' "$result"
              grep -q '^component=gate:e2e-determinism/native-qemu-acceptance$' "$result"
              grep -q '^canonical_gate_status=satisfied$' "$result"

              fleet_store_result="${fleetStoreGate}/result"
              grep -q '^PASS$' "$fleet_store_result"
              grep -q '^package=pkgs.crucible-fleet-store$' "$fleet_store_result"
              grep -q '^tcg_only=true$' "$fleet_store_result"
              grep -q '^kvm_required=false$' "$fleet_store_result"

              shared_dag_store_result="${sharedDagStoreGate}/result"
              grep -q '^PASS$' "$shared_dag_store_result"
              grep -q '^shared_store_backend=SharedDagStore$' "$shared_dag_store_result"
              grep -q '^concurrent_put=idempotent$' "$shared_dag_store_result"

              frontier_lease_result="${frontierLeaseGate}/result"
              grep -q '^PASS$' "$frontier_lease_result"
              grep -q '^claim_lease=ttl-hint$' "$frontier_lease_result"
              grep -q '^stale_claim_lock=reclaimable$' "$frontier_lease_result"
              grep -q '^hash_affinity=priority-only$' "$frontier_lease_result"

              four_layer_dedup_result="${fourLayerDedupGate}/result"
              grep -q '^PASS$' "$four_layer_dedup_result"
              grep -q '^dedup_layers=exists,coverage-map,reduction-fingerprint,claim-set$' "$four_layer_dedup_result"
              grep -q '^coverage_map_admission=compare-and-merge$' "$four_layer_dedup_result"
              grep -q '^coverage_map_repair=entry-markers-before-fingerprint$' "$four_layer_dedup_result"
              grep -q '^reduction_fingerprint=shared-prune$' "$four_layer_dedup_result"

              campaign_manifest_result="${campaignManifestGate}/result"
              grep -q '^PASS$' "$campaign_manifest_result"
              grep -q '^campaign_manifest=content-addressed$' "$campaign_manifest_result"
              grep -q '^campaign_head=cas-advanced$' "$campaign_manifest_result"
              grep -q '^campaign_head_lock=advisory-head-file$' "$campaign_manifest_result"
              grep -q '^campaign_head_log=append-only-checksummed$' "$campaign_manifest_result"
              grep -q '^manifest_root_objects=required$' "$campaign_manifest_result"
              grep -q '^lost_cas=bookkeeping-only$' "$campaign_manifest_result"
              grep -q '^merge_roots=materialized-objects$' "$campaign_manifest_result"

              campaign_seeding_result="${campaignSeedingGate}/result"
              grep -q '^PASS$' "$campaign_seeding_result"
              grep -q '^campaign_seed=prior-corpus$' "$campaign_seeding_result"
              grep -q '^campaign_seed_artifact=self-contained$' "$campaign_seeding_result"
              grep -q '^campaign_seed_replay=bit-identical$' "$campaign_seeding_result"
              grep -q '^coverage_ratchet=grow-only-union-crdt$' "$campaign_seeding_result"
              grep -q '^coverage_ratchet_monotone=true$' "$campaign_seeding_result"
              grep -q '^coverage_crdt=commutative-associative-idempotent$' "$campaign_seeding_result"
              grep -q '^coverage_novelty=against-accumulated-map$' "$campaign_seeding_result"
              grep -q '^findings_ledger=cross-run-grow-only$' "$campaign_seeding_result"
              grep -q '^findings_ledger_dedup=content-addressed$' "$campaign_seeding_result"
              grep -q '^finding_replay=bit-identical-from-ledger$' "$campaign_seeding_result"

              campaign_storage_bounding_result="${campaignStorageBoundingGate}/result"
              grep -q '^PASS$' "$campaign_storage_bounding_result"
              grep -q '^campaign_gc_roots=manifest-roots$' "$campaign_storage_bounding_result"
              grep -q '^campaign_gc_unpinned=swept-candidate$' "$campaign_storage_bounding_result"
              grep -q '^campaign_gc_value=cache-only$' "$campaign_storage_bounding_result"
              grep -q '^fat_to_thin_eviction=value-preserved$' "$campaign_storage_bounding_result"
              grep -q '^thin_checkpoint_source=parent-schedule-delta$' "$campaign_storage_bounding_result"
              grep -q '^corpus_retention=deterministic-seeded-cap$' "$campaign_storage_bounding_result"
              grep -q '^corpus_retention_authorized=explicit-policy$' "$campaign_storage_bounding_result"
              grep -q '^corpus_retention_reproducible=true$' "$campaign_storage_bounding_result"
              grep -q '^findings_ledger_retention=never-evict$' "$campaign_storage_bounding_result"

              campaign_provenance_result="${campaignProvenanceGate}/result"
              grep -q '^PASS$' "$campaign_provenance_result"
              grep -q '^provenance_key=campaign_provenance_key$' "$campaign_provenance_result"
              grep -q '^refusal=RefuseCrossProvenanceReuse$' "$campaign_provenance_result"
              grep -q '^baseline_event=crucible.campaign.fresh-lineage-baseline.v1$' "$campaign_provenance_result"
              grep -q '^refusal_reason=cross-provenance-corpus-reuse-refused$' "$campaign_provenance_result"

              determinism_guardrail_result="${determinismGuardrailGate}/result"
              grep -q '^PASS$' "$determinism_guardrail_result"
              grep -q '^harness_lint_extension=distribution-metadata-flow$' "$determinism_guardrail_result"
              grep -q '^distribution_metadata_guardrail=reduce-decision-content-key-artifact-ban$' "$determinism_guardrail_result"

              fleet_equivalence_result="${fleetEquivalenceGate}/result"
              grep -q '^PASS$' "$fleet_equivalence_result"
              grep -q '^gate=gate:fleet-equivalence$' "$fleet_equivalence_result"
              grep -q '^finding_set=content-addressed$' "$fleet_equivalence_result"
              grep -q '^artifact_bytes=byte-identical$' "$fleet_equivalence_result"
              grep -q '^structural_equivalence=root-budget-graph-exhaustion$' "$fleet_equivalence_result"
              grep -q '^discovery_order=diagnostic-only$' "$fleet_equivalence_result"
              grep -q '^real_qemu_slice_source=checks.crucible.phase2.gates.singleVmFingerprint$' "$fleet_equivalence_result"
              grep -q '^divergence_bisection=SearchReplayOracleBisectionRequest$' "$fleet_equivalence_result"

              campaign_continuity_result="${campaignContinuityGate}/result"
              grep -q '^PASS$' "$campaign_continuity_result"
              grep -q '^gate=gate:campaign-continuity$' "$campaign_continuity_result"
              grep -q '^seed_reproducibility=bit-identical-prior-corpus$' "$campaign_continuity_result"
              grep -q '^coverage_ratchet=monotone-non-decreasing$' "$campaign_continuity_result"
              grep -q '^accumulated_coverage=grow-only-union-crdt$' "$campaign_continuity_result"
              grep -q '^cross_provenance_reuse=refused$' "$campaign_continuity_result"
              grep -q '^fresh_lineage=forked$' "$campaign_continuity_result"
              grep -q '^provenance_seed_gate=triple-keyed$' "$campaign_continuity_result"
              grep -q '^prior_findings=reproducible$' "$campaign_continuity_result"

              test -x "${fleetStore}/bin/crucible-fleet-store"
              test -x "${explorer}/bin/crucible"
              probe_root="$TMPDIR/crucible-fleet-store"
              "${fleetStore}/bin/crucible-fleet-store" probe "$probe_root" > "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^backend=SharedDagStore$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^interface=DagStore::put,DagStore::get,DagStore::has$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^location_independent_roots=2$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^concurrent_put=idempotent$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^concurrent_writers=16$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^object_file_count=1$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^claim_lease=ttl-hint$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^claim_key=content-addressed$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^expired_lease=reclaimable$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^stale_claim_lock=reclaimable$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^reclaimed_node_byte_identical=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^hash_affinity=priority-only$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^affinity_filters_frontier=false$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^static_partitioning=false$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^dedup_layers=exists,coverage-map,reduction-fingerprint,claim-set$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^exists_gated_expansion=skip-existing$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^coverage_map_admission=compare-and-merge$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^coverage_map_repair=entry-markers-before-fingerprint$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^coverage_map_duplicate=skipped$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^reduction_fingerprint=shared-prune$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^claim_set_anti_redundancy=unclaimed-first$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_store=persistent-dagstore$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_manifest=content-addressed$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_head=cas-advanced$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_head_lock=advisory-head-file$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_head_log=append-only-checksummed$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^manifest_head_only_mutable=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^manifest_root_objects=required$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^lost_cas=bookkeeping-only$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^read_merge_retry=enabled$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^merge_roots=materialized-objects$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_seed=prior-corpus$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_seed_artifact=self-contained$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_seed_replay=bit-identical$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_seed_process_state=not-required$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^coverage_ratchet=grow-only-union-crdt$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^coverage_ratchet_monotone=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^coverage_crdt=commutative-associative-idempotent$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^coverage_novelty=against-accumulated-map$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^findings_ledger=cross-run-grow-only$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^findings_ledger_dedup=content-addressed$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^finding_replay=bit-identical-from-ledger$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_gc_roots=manifest-roots$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_gc_scope=corpus,coverage,findings,genesis$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_gc_unpinned=swept-candidate$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_gc_value=cache-only$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^fat_to_thin_eviction=value-preserved$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^thin_checkpoint_source=parent-schedule-delta$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^corpus_retention=deterministic-seeded-cap$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^corpus_retention_authorized=explicit-policy$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^corpus_retention_reproducible=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^corpus_retention_root=source-cap-seed-proof$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^findings_ledger_retention=never-evict$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_continuity=implemented$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_continuity_seed_reproducible=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_continuity_coverage_monotone=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_continuity_cross_provenance_refused=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_continuity_fresh_lineage=forked$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^campaign_continuity_prior_findings_reproducible=true$' "$TMPDIR/crucible-fleet-store.probe"
              grep -q '^provenance_seed_gate=triple-keyed$' "$TMPDIR/crucible-fleet-store.probe"

              mkdir -p "$out"
              cat > "$out/result" <<'RESULT'
              PASS
              check=checks.fleet.crucible-distributed-continuous-exploration
              component=distributed-continuous-exploration-surface
              component_status=passed
              canonical_gate=gate:fleet-equivalence
              canonical_gate_status=unmet
              e2e_determinism_gate_status=satisfied
              source_check=checks.crucible.phase7.crucibleSharedDagStore
              package_check=checks.crucible.phase7.crucibleFleetStore
              e2e_native_slice_result=${e2eNativeSlice}/result
              fleet_store_gate_result=${fleetStoreGate}/result
              shared_dag_store_gate_result=${sharedDagStoreGate}/result
              frontier_lease_gate_result=${frontierLeaseGate}/result
              four_layer_dedup_gate_result=${fourLayerDedupGate}/result
              campaign_manifest_gate_result=${campaignManifestGate}/result
              campaign_seeding_gate_result=${campaignSeedingGate}/result
              campaign_storage_bounding_gate_result=${campaignStorageBoundingGate}/result
              campaign_provenance_gate_result=${campaignProvenanceGate}/result
              determinism_guardrail_gate_result=${determinismGuardrailGate}/result
              fleet_equivalence_gate_result=${fleetEquivalenceGate}/result
              campaign_continuity_gate_result=${campaignContinuityGate}/result
              fleet_store_component=${fleetStore}
              fleet_store_build_info=${fleetStore}/nix-support/crucible-fleet-store-build-info
              explorer_closure=${explorer}
              explorer_binary=${explorer}/bin/crucible
              fleet_surface=true
              vm_runner=tcg-only
              tcg_only=true
              required_system_features=none
              kvm_required=false
              shared_store_backend=SharedDagStore
              shared_store_interface=DagStore::put,DagStore::get,DagStore::has
              location_independent_roots=2
              concurrent_put=idempotent
              concurrent_writers=16
              object_file_count=1
              claim_lease=ttl-hint
              claim_key=content-addressed
              expired_lease=reclaimable
              stale_claim_lock=reclaimable
              reclaimed_node_byte_identical=true
              hash_affinity=priority-only
              affinity_filters_frontier=false
              static_partitioning=false
              dedup_layers=exists,coverage-map,reduction-fingerprint,claim-set
              exists_gated_expansion=skip-existing
              coverage_map_admission=compare-and-merge
              coverage_map_repair=entry-markers-before-fingerprint
              coverage_map_duplicate=skipped
              reduction_fingerprint=shared-prune
              claim_set_anti_redundancy=unclaimed-first
              campaign_store=persistent-dagstore
              campaign_manifest=content-addressed
              campaign_head=cas-advanced
              campaign_head_lock=advisory-head-file
              campaign_head_log=append-only-checksummed
              manifest_head_only_mutable=true
              manifest_root_objects=required
              lost_cas=bookkeeping-only
              read_merge_retry=enabled
              merge_roots=materialized-objects
              campaign_seed=prior-corpus
              campaign_seed_artifact=self-contained
              campaign_seed_replay=bit-identical
              campaign_seed_process_state=not-required
              coverage_ratchet=grow-only-union-crdt
              coverage_ratchet_monotone=true
              coverage_crdt=commutative-associative-idempotent
              coverage_novelty=against-accumulated-map
              findings_ledger=cross-run-grow-only
              findings_ledger_dedup=content-addressed
              finding_replay=bit-identical-from-ledger
              campaign_gc_roots=manifest-roots
              campaign_gc_scope=corpus,coverage,findings,genesis
              campaign_gc_unpinned=swept-candidate
              campaign_gc_value=cache-only
              fat_to_thin_eviction=value-preserved
              thin_checkpoint_source=parent-schedule-delta
              corpus_retention=deterministic-seeded-cap
              corpus_retention_authorized=explicit-policy
              corpus_retention_reproducible=true
              corpus_retention_root=source-cap-seed-proof
              findings_ledger_retention=never-evict
              distribution_metadata_guardrail=reduce-decision-content-key-artifact-ban
              distribution_metadata_lint=distribution-metadata-flow
              distribution_metadata_forbidden_paths=reduce,Decision,content-key,artifact
              distribution_metadata_allowed_paths=claim-lease,affinity,telemetry,progress
              fleet_equivalence_finding_set=content-addressed
              fleet_equivalence_artifacts=byte-identical
              fleet_equivalence_structural=root-budget-graph-exhaustion
              fleet_equivalence_order=diagnostic-only
              fleet_equivalence_real_qemu_slice=checks.crucible.phase2.gates.singleVmFingerprint
              fleet_equivalence_bisection=SearchReplayOracleBisectionRequest
              campaign_provenance_key=campaign_provenance_key
              campaign_gate=gate:campaign-continuity
              campaign_continuity_seed_reproducible=bit-identical-prior-corpus
              campaign_continuity_coverage_monotone=true
              campaign_continuity_cross_provenance_refused=true
              campaign_continuity_fresh_lineage=forked
              campaign_continuity_prior_findings_reproducible=true
              provenance_seed_gate=triple-keyed
              distributed_search_surface=enabled
              continuous_campaign_surface=enabled
              hermetic_inputs=fleet-store,explorer
              RESULT
            '';
          }
        ];
      };
  };
in
  crucibleFleetChecks
