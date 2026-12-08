{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase4.gates.e2eDeterminism",
  dependencies ? [],
  testing ? import ../../lib/testing {inherit pkgs lib;},
}: let
  fleetRunner = import ./_fleet-runner.nix {inherit pkgs lib testing;};
  nginxCurlGuest = import ./_nginx-curl-http-200-guest.nix {inherit pkgs;};
  representativeScenarioPackage = pkgs.writeTextFile {
    name = "crucible-e2e-determinism-scenario";
    text = builtins.readFile ./fixtures/e2e-determinism.scenario.toml;
    destination = "/share/crucible/e2e-determinism.scenario.toml";
  };
  representativeScenario = "${representativeScenarioPackage}/share/crucible/e2e-determinism.scenario.toml";
  nativeRunner = fleetRunner.e2eNativeRunner;
in
  fleetRunner.mkCrucibleFleetCheck {
    name = "crucible-e2e-determinism";
    checkPath = attrPath;
    gateResults = dependencies;
    extraClosure = [nginxCurlGuest representativeScenarioPackage];
    gateName = "gate:e2e-determinism";
    authoritativeAttr = attrPath;
    runPhaseScript = ''
      set -eu

      scenario_materializer="$CRUCIBLE/bin/crucible-e2e-determinism-scenario"
      test -x "$scenario_materializer"
      "$scenario_materializer" --emit-scenario > "$FLEET_WORKDIR/e2e-determinism.scenario.toml"
      cmp ${representativeScenario} "$FLEET_WORKDIR/e2e-determinism.scenario.toml"

      export CRUCIBLE_E2E_ROOT_IMAGE=${nginxCurlGuest}/root.ext4
      export CRUCIBLE_E2E_KERNEL_CMDLINE='console=ttyS0 quiet net.ifnames=0 root=/dev/vda rw init=/init'
      "$scenario_materializer" --emit-scenario-for-assets \
        "$CRUCIBLE_KERNEL" "$CRUCIBLE_E2E_ROOT_IMAGE" \
        > "$FLEET_WORKDIR/e2e-determinism.materialized.scenario.toml"
      export CRUCIBLE_E2E_SCENARIO="$FLEET_WORKDIR/e2e-determinism.materialized.scenario.toml"
      export CRUCIBLE_E2E_SEED=0xe2e

      native_evidence="$FLEET_WORKDIR/native-gate-evidence"
      ${pkgs.bash}/bin/bash ${nativeRunner} run-gate "$native_evidence"
      grep -q '^PASS$' "$native_evidence/result"
      grep -q '^native_qemu_execution=true$' "$native_evidence/result"
      grep -q '^artifact_replay=different-machine-profile-byte-identical$' \
        "$native_evidence/result"

      cat "$native_evidence/result"
      cat "$native_evidence/manifest.env"
    '';
    resultLines = [
      "gate=gate:e2e-determinism"
      "component=gate:e2e-determinism/native-qemu-acceptance"
      "canonical_gate=gate:e2e-determinism"
      "canonical_gate_status=satisfied"
      "backend=qemu-tcg-production-vm-lifecycle"
      "scenario=representative-three-vm-fault-injected"
      "native_workload=nginx-curl-block-ninep"
      "faults=partition,loss,latency,crash"
      "properties=always,eventually,sometimes"
      "native_qemu_execution=true"
      "live_event_streams=bit-identical"
      "live_execution_fingerprint_streams=bit-identical-nonempty"
      "host_profiles=quiet-single-core,randomized-worker-two-core,loaded-io-stall-four-core"
      "randomized_worker_scheduling=true"
      "wall_clock_jitter=true"
      "host_io_stall=true"
      "varied_core_counts=1,2,4"
      "artifact_replay=true"
      "artifact_replay_source_profile=quiet-single-core"
      "artifact_replay_target_profile=loaded-io-stall-four-core"
      "artifact_replay_identity=canonical-event-and-fingerprint-streams-byte-identical"
      "retained_evidence=$out/vm-serial.log"
      "retained_diagnostics=profile-jsonl,profile-manifests,pressure-status,canonical-identities,artifact-digests,replay-jsonl,identity-manifest"
    ];
  }
