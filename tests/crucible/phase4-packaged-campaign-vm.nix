# Public CLI composition flight; privileged setup stays in a disposable VM.
{
  pkgs,
  lib,
  crucibleModel ? pkgs.crucible-model,
  guestChoice ? false,
  campaignLifecycle ? false,
  envoyNetwork ? false,
  envoyKnownFinding ? false,
  hotForkFlight ? false,
  campaignMidpoint ? false,
  findingExactBundle ? false,
  findingSignalBundle ? false,
  findingForkWrite ? false,
  maintenanceTransfer ? false,
  storageRecovery ? false,
  policyTimeout ? false,
  m5M6Workflows ? false,
  singleGuest ? null,
  twoNodeHttp ? false,
}: let
  singleGuestMaterialization = singleGuest == "materialization";
  envoyProduct = envoyNetwork || envoyKnownFinding;
  source = import ../../pkgs/tools/crucible/_cargo-source.nix {inherit lib;};
  cargoDeps = pkgs.crucible-controller.passthru.cargoDeps;
  campaignFlightFeatures = lib.optionalString (campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || envoyKnownFinding) " --features packaged-midpoint-flight";
  campaignFlightBuildCommands = [
    "test --frozen --offline --release --no-run -j$NIX_BUILD_CORES -p crucible-cli --test campaign_process --test campaign_store_process ${campaignFlightFeatures}"
    # A test-only build does not promise the normal CLI executable.
    "build --frozen --offline --release -j$NIX_BUILD_CORES -p crucible-cli --bin crucible${campaignFlightFeatures}"
  ];
  campaignFlightArtifacts = pkgs.mkCargoArtifacts {
    pname = "crucible-packaged-campaign-flight-artifacts";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    src = pkgs.mkCargoDummySource {
      srcRoot = ../../crates;
      name = "crucible-packaged-campaign-flight-dummy-source";
      cargoRoot = "crates";
    };

    inherit cargoDeps;
    cargoRoot = "crates";
    cargoWorkspaceMembers = import ../../pkgs/tools/crucible/_workspace.nix {inherit lib;};
    cargoBuildCommands = campaignFlightBuildCommands;

    buildDeps = [pkgs.rust.dev pkgs.pkg-config pkgs.openssl pkgs.protobuf pkgs.sqlite];
    runtimeDeps = [pkgs.openssl pkgs.sqlite];
  };
  gateway = pkgs.crucible.passthru.debugGateway;
  flight = pkgs.mkCargoPackage {
    pname = "crucible-packaged-campaign-flight";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    src = source;

    inherit cargoDeps;
    cargoArtifacts = campaignFlightArtifacts;
    cargoRoot = "crates";
    cargoWorkspaceMembers = import ../../pkgs/tools/crucible/_workspace.nix {inherit lib;};
    cargoBuildCommands = campaignFlightBuildCommands;
    installBins = false;
    doCheck = false;

    buildDeps = [pkgs.rust.dev pkgs.pkg-config pkgs.openssl pkgs.protobuf pkgs.sqlite];
    runtimeDeps = [pkgs.openssl pkgs.sqlite];

    postInstall = ''
      artifacts="$NIX_BUILD_TOP/cargo-build-messages.jsonl"
      store_test_binary=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "campaign_store_process" and .executable != null) | .executable' "$artifacts")
      campaign_test_binary=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "campaign_process" and .executable != null) | .executable' "$artifacts")
      cli_binary=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "crucible" and .target.kind == ["bin"] and .profile.test == false and .executable != null) | .executable' "$artifacts" | sort -u)
      test -f "$store_test_binary"
      test -f "$campaign_test_binary"
      test -f "$cli_binary"

      mkdir -p "$out/bin"
      cp "$store_test_binary" "$out/bin/campaign-store-process-flight"
      cp "$campaign_test_binary" "$out/bin/campaign-process-flight"
      cp "$cli_binary" "$out/bin/crucible"

      # Genesis is captured before execution; the immutable blank disk still
      # follows the production store-path contract for guest assets.
      truncate -s 1M "$out/root.raw"
    '';

    passthru = {
      cargoArtifacts = campaignFlightArtifacts;
      cargoArtifactContract = campaignFlightArtifacts.passthru.cargoArtifactContract;
    };
  };
  deployment = builtins.toFile "campaign-executor.toml" ''
    schema = "crucible.campaign-packaged-executor"
    version = 2
    cgroup_root = "/sys/fs/cgroup/crucible"
    run_root = "/tmp/attempts/run"
    attempt_namespace = "packaged-flight"
    first_project_id = 30000
    project_id_count = ${
      if findingForkWrite || hotForkFlight || envoyProduct || singleGuestMaterialization || m5M6Workflows
      then "2"
      else "1"
    }
    child_user_id = 65534
    child_group_id = 65534
    maximum_tasks = ${
      if envoyProduct
      then "256"
      else "64"
    }
    maximum_inodes = ${
      if envoyProduct
      then "65536"
      else "4096"
    }
    finish_timeout_ms = ${
      if envoyProduct
      then "30000"
      else "15000"
    }
    maximum_slots = ${
      if findingForkWrite || hotForkFlight || envoyProduct || singleGuestMaterialization || m5M6Workflows
      then "2"
      else "1"
    }
    maximum_vcpus = ${
      if envoyProduct
      then "10"
      else "2"
    }
    maximum_resident_bytes = ${toString (
      if envoyProduct
      then 7516192768
      # Two 256 MiB guests also retain separate TCG code buffers and plugin
      # mappings. Their combined resident use exhausted the 1 GiB attempt cap.
      else if twoNodeHttp
      then 1610612736
      else if guestChoice || hotForkFlight || storageRecovery || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || singleGuestMaterialization || m5M6Workflows
      then 1073741824
      else 536870912
    )}
    maximum_disk_bytes = ${
      if envoyProduct
      then "10737418240"
      else if twoNodeHttp
      then "8589934592"
      else "2147483648"
    }
    maximum_execution_quanta = ${
      if envoyProduct || twoNodeHttp
      then "250000"
      # Promotion charges each 10us runnable replay step. Choice sources need
      # about 58,200 steps; the one-guest comparison and finding private replays
      # exhausted 10,000 quanta before their observed 553ms capture. All use
      # the replay allowance.
      else if guestChoice || storageRecovery || singleGuestMaterialization || m5M6Workflows || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || maintenanceTransfer || hotForkFlight
      then "75000"
      else "10000"
    }
    maximum_checkpoint_bytes = ${
      if envoyProduct
      then "4294967296"
      else "1073741824"
    }
    worker_count = 1
    host_architecture = "x86_64"
    qemu_profile = "deterministic-tcg-v1"

    [operations]
    listener_workers = 4
    pending_connections = 16
    requests_per_connection = 4096
    accept_poll_interval_ms = 10
    exchange_read_timeout_ms = 30000
    exchange_write_timeout_ms = 30000
    runtime_poll_interval_ms = 100
    planner_scan_limit = 1024
    planner_input_bytes = 16777216
    planner_fuel = 1025
    executor_scan_limit = 1024
    worker_slots_per_campaign = 1

    ${lib.optionalString (guestChoice || hotForkFlight || singleGuest != null || twoNodeHttp) ''
      [guest_selectable_boundary_diagnostics]
      maximum_events = 256
    ''}
  '';
  choiceInitramfs = import ./phase4-packaged-campaign-choice-guest.nix {inherit pkgs;};
  networkChoiceInitramfs = import ./phase2-qemu-live-network-io-guest.nix {
    inherit pkgs;
    selectable = true;
    campaignFlight = true;
  };
  envoyNetworkRootImage = import ./_envoy-network-guest.nix {inherit pkgs;};
  httpRootImage = import ./_nginx-curl-http-200-guest.nix {
    inherit pkgs;
    strictHttpResponse = true;
  };
  storageRecoveryRunner = pkgs.writeTextFile {
    name = "campaign-storage-recovery-garage";
    text = builtins.readFile ./_campaign-storage-recovery-garage.sh;
    destination = "/share/crucible/campaign-storage-recovery-garage.sh";
  };
  testing = import ../../lib/testing {inherit pkgs lib;};
  vmTest = testing.mkVMTest {
    name =
      if singleGuest != null
      then "crucible-single-guest-${singleGuest}"
      else if m5M6Workflows
      then "crucible-cli-and-authority-workflows"
      else if twoNodeHttp
      then "crucible-two-node-http"
      else if policyTimeout
      then "crucible-packaged-campaign-policy-timeout"
      else if storageRecovery
      then "crucible-campaign-storage-recovery"
      else if maintenanceTransfer
      then "crucible-campaign-exact-maintenance-transfer"
      else if hotForkFlight
      then "crucible-campaign-public-materialization-tiers"
      else if envoyKnownFinding
      then "crucible-campaign-envoy-known-finding"
      else if envoyNetwork
      then "crucible-campaign-envoy-network"
      else if campaignLifecycle
      then "crucible-packaged-campaign-lifecycle"
      else if guestChoice
      then "crucible-packaged-campaign-choice"
      else if findingForkWrite
      then "crucible-campaign-finding-fork-write"
      else if findingExactBundle
      then "crucible-campaign-finding-exact-bundle"
      else if findingSignalBundle
      then "crucible-campaign-finding-signal-bundle"
      else if campaignMidpoint
      then "crucible-campaign-midpoint-debug"
      else "crucible-packaged-campaign";
    memory =
      if envoyProduct
      then 8192
      else if findingForkWrite || hotForkFlight || storageRecovery || singleGuestMaterialization || twoNodeHttp || m5M6Workflows
      then 3072
      else 2048;
    headlessVcpuCount =
      if envoyProduct || guestChoice || twoNodeHttp
      then 6
      else if campaignLifecycle || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || hotForkFlight || maintenanceTransfer || m5M6Workflows
      then 4
      else 1;
    # Five 512 MiB RAM and 512 MiB disk snapshots need at least 5 GiB for
    # baked genesis alone. The storage-recovery flight also retains S3 objects
    # beside staged checkpoints. The exact maintenance-transfer flight runs both
    # source and recipient campaigns with promoted exact checkpoints. Leave
    # writable space on the ext4 rootfs.
    extraWritableMiB =
      if envoyKnownFinding
      then 24576
      else if envoyProduct || storageRecovery
      then 16384
      else if twoNodeHttp || maintenanceTransfer || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite
      then 8192
      else 0;
    rootfsDeps =
      [flight deployment gateway pkgs.qemu-crucible pkgs.crucible-qemu-plugin pkgs.linux-crucible pkgs.e2fsprogs pkgs.coreutils pkgs.util-linux pkgs.grep]
      ++ (lib.optional envoyProduct envoyNetworkRootImage)
      ++ (lib.optional twoNodeHttp httpRootImage)
      ++ (lib.optionals storageRecovery [storageRecoveryRunner pkgs.garage pkgs.bash pkgs.gawk pkgs.iproute2 pkgs.openssl pkgs.socat])
      ++ (lib.optional (m5M6Workflows || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || envoyKnownFinding) pkgs.iproute2)
      ++ (lib.optional (campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || envoyKnownFinding) pkgs.crucible)
      ++ (lib.optionals (m5M6Workflows || findingSignalBundle) [crucibleModel pkgs.python3])
      ++ (
        if guestChoice || hotForkFlight || storageRecovery || maintenanceTransfer
        then [networkChoiceInitramfs]
        else if campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || singleGuest != null || m5M6Workflows
        then [choiceInitramfs]
        else []
      );
    testScript = ''
      set -eu
      ${lib.optionalString (envoyProduct || storageRecovery || twoNodeHttp || maintenanceTransfer || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite) ''
        # The headless harness mounts /tmp as a RAM-sized tmpfs. Put the
        # checkpoint and store workspace on the already-sized ext4 rootfs.
        ${pkgs.util-linux}/bin/mount -o remount,rw /
        ${pkgs.util-linux}/bin/mount --bind /var/tmp /tmp
        chmod 1777 /tmp
        printf 'campaign-workspace-capacity='
        ${pkgs.coreutils}/bin/df -Pm /tmp | ${pkgs.coreutils}/bin/tail -n 1
      ''}
      ${lib.optionalString (m5M6Workflows || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || envoyKnownFinding) ''
        # Headless VM init leaves loopback down; bring it up so HTTP/2 control
        # and debug clients can reach 127.0.0.1.
        ${pkgs.iproute2}/sbin/ip link set lo up
        ${pkgs.iproute2}/sbin/ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true
      ''}
      setup_log=/tmp/campaign-host-setup.log
      : > "$setup_log"

      cleanup_attempt_mount() {
        ${pkgs.util-linux}/bin/umount /tmp/attempts > /dev/null 2>&1 || true
      }

      setup_failure() {
        status="$1"
        stage="$2"
        echo "campaign-host-setup-failed=$stage status=$status"
        ${pkgs.coreutils}/bin/head -n 200 "$setup_log"
        exit "$status"
      }

      setup_step() {
        stage="$1"
        shift
        echo "campaign-host-setup-stage=$stage" >> "$setup_log"
        "$@" >> "$setup_log" 2>&1 || setup_failure "$?" "$stage"
      }

      trap cleanup_attempt_mount EXIT HUP INT TERM
      setup_step cgroup-root mkdir -p /sys/fs/cgroup
      setup_step cgroup-mount ${pkgs.util-linux}/bin/mount -t cgroup2 none /sys/fs/cgroup
      echo 'campaign-host-setup-stage=cgroup-root-controllers' >> "$setup_log"
      echo '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control 2>> "$setup_log" \
        || setup_failure "$?" cgroup-root-controllers
      setup_step cgroup-owner mkdir /sys/fs/cgroup/crucible
      echo 'campaign-host-setup-stage=cgroup-owner-controllers' >> "$setup_log"
      echo '+cpu +memory +pids' > /sys/fs/cgroup/crucible/cgroup.subtree_control 2>> "$setup_log" \
        || setup_failure "$?" cgroup-owner-controllers
      setup_step quota-image truncate -s ${
        if envoyProduct
        then "16G"
        else if twoNodeHttp
        then "8G"
        else "4G"
      } /tmp/attempts.img
      setup_step quota-format ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -F -O quota,project -E quotatype=prjquota /tmp/attempts.img
      setup_step quota-mountpoint mkdir /tmp/attempts
      setup_step quota-mount ${pkgs.util-linux}/bin/mount -o loop,prjquota /tmp/attempts.img /tmp/attempts
      setup_step run-directories mkdir -m 700 /tmp/attempts/run /tmp/run-state
      setup_step deployment install -m 600 ${deployment} /tmp/executor.toml
      echo 'campaign-host-setup-complete=true'
      ${pkgs.coreutils}/bin/head -n 200 "$setup_log"
      export CRUCIBLE_PROCESS_FLIGHT_BINARY=${flight}/bin/crucible
      ${lib.optionalString (campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || envoyKnownFinding) "export CRUCIBLE_EXACT_BUNDLE_BINARY=${pkgs.crucible}/bin/crucible"}
      export CRUCIBLE_FLIGHT_QEMU=${pkgs.qemu-crucible}/bin/qemu-system-x86_64
      export CRUCIBLE_FLIGHT_PLUGIN=${pkgs.crucible-qemu-plugin}/lib/libcrucible_qemu_plugin.so
      export CRUCIBLE_FLIGHT_DEPLOYMENT=/tmp/executor.toml
      export CRUCIBLE_FLIGHT_RUN_ROOT=/tmp/attempts/run
      export CRUCIBLE_DEBUG_GATEWAY=${gateway}/bin/crucible-debug-gateway
      for kernel in ${pkgs.linux-crucible}/boot/vmlinuz-*; do export CRUCIBLE_KERNEL="$kernel"; done
      export CRUCIBLE_ROOT_IMAGE=${
        if envoyProduct
        then "${envoyNetworkRootImage}/root.ext4"
        else if twoNodeHttp
        then "${httpRootImage}/root.ext4"
        else "${flight}/root.raw"
      }
      ${lib.optionalString (guestChoice || hotForkFlight || campaignMidpoint || findingExactBundle || findingSignalBundle || findingForkWrite || singleGuest != null || m5M6Workflows) "export CRUCIBLE_INITRD=${choiceInitramfs}/initrd.img"}
      export CRUCIBLE_RUN_STATE_ROOT=/tmp/run-state
      export CRUCIBLE_NATIVE_GUEST_ARCHITECTURE=x86_64
      ${
        if singleGuest != null
        then ''
          single_selector=packaged::single_guest::${
            if singleGuestMaterialization
            then "public_single_guest_forks_replays_and_restores"
            else "public_single_guest_executes_and_cleans_up"
          }
          single_log=/tmp/single-guest-${singleGuest}.log
          ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/single-guest-${singleGuest}-list.log 2>&1
          ${pkgs.grep}/bin/grep -Fqx "$single_selector: test" \
            /tmp/single-guest-${singleGuest}-list.log

          # Scenario boundaries and the 2s virtual budget determine success.
          # This host watchdog only bounds a stuck host or unavailable service.
          : > "$single_log"
          ${pkgs.coreutils}/bin/timeout -k 5 600 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$single_selector" --nocapture > "$single_log" 2>&1 &
          single_test=$!
          (
            ${pkgs.coreutils}/bin/tail --pid="$single_test" -n +1 -F "$single_log" \
              | ${pkgs.coreutils}/bin/head -c 1048576
          ) &
          single_tail=$!
          if ! wait "$single_test"; then
            wait "$single_tail" || true
            cat "$single_log"
            exit 1
          fi
          wait "$single_tail" || true
          for evidence in \
            single_guest_selected_result=selected-fast-q7 \
            single_guest_public_execution_authenticated=true \
            single_guest_process_cleanup_authenticated=true
          do
            ${pkgs.grep}/bin/grep -Fxq "$evidence" "$single_log"
          done
          ${lib.optionalString singleGuestMaterialization ''
            for evidence in \
              single_guest_private_disk_fork_authenticated=true \
              single_guest_thin_replay_authenticated=true \
              single_guest_exact_restore_authenticated=true
            do
              ${pkgs.grep}/bin/grep -Fxq "$evidence" "$single_log"
            done
          ''}
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$single_log"
          printf '%s\n' 'gate=gate:single-guest-${singleGuest}'
        ''
        else if m5M6Workflows
        then ''
          export CRUCIBLE_AUTHORITY_FORMAL_TRACE=/tmp/live-authority.ndjson
          export CRUCIBLE_CONTROL_SESSION_FORMAL_TRACE=/tmp/live-control-session.ndjson
          rm -f "$CRUCIBLE_AUTHORITY_FORMAL_TRACE" "$CRUCIBLE_CONTROL_SESSION_FORMAL_TRACE"
          workflow_selector=packaged::m5_m6_workflows::public_m5_m6_cli_and_authority_workflows
          workflow_log=/tmp/cli-and-authority-workflows.log
          ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/cli-and-authority-workflows-list.log 2>&1
          ${pkgs.grep}/bin/grep -Fqx "$workflow_selector: test" \
            /tmp/cli-and-authority-workflows-list.log

          : > "$workflow_log"
          ${pkgs.coreutils}/bin/timeout -k 5 1800 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$workflow_selector" --nocapture > "$workflow_log" 2>&1 &
          workflow_test=$!
          (
            ${pkgs.coreutils}/bin/tail --pid="$workflow_test" -n +1 -F "$workflow_log" \
              | ${pkgs.coreutils}/bin/head -c 2097152
          ) &
          workflow_tail=$!
          if ! wait "$workflow_test"; then
            wait "$workflow_tail" || true
            cat "$workflow_log"
            exit 1
          fi
          wait "$workflow_tail" || true
          for evidence in \
            m5_serve_daemon_live_qemu=true \
            m5_save_resume_checkpoint_store=true \
            m5_campaign_replay_live_qemu=true \
            m5_local_debug_reverse_step=true \
            m6_graceful_drain_paused_raw_recovery=true
          do
            ${pkgs.grep}/bin/grep -Fxq "$evidence" "$workflow_log"
          done
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$workflow_log"

          # Validate the real live authority and control-session NDJSON traces
          # captured during M5/M6 workflows directly against `crucible-model`,
          # plus fail-closed negative controls mutated from copies of those live traces.
          ${pkgs.python3}/bin/python3 - \
            "$CRUCIBLE_AUTHORITY_FORMAL_TRACE" \
            "$CRUCIBLE_CONTROL_SESSION_FORMAL_TRACE" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import copy
          import json
          import subprocess
          import sys
          from pathlib import Path

          authority_path = Path(sys.argv[1])
          control_path = Path(sys.argv[2])
          model_bin = sys.argv[3]

          def run_check_trace(model_name, events):
              ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
              return subprocess.run(
                  [model_bin, "check-trace", model_name],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )

          # 1. Live authority trace captured from DirectoryAssignmentLedger.
          assert authority_path.is_file(), f"missing live authority trace: {authority_path}"
          authority_events = [
              json.loads(line)
              for line in authority_path.read_text().splitlines()
              if line.strip()
          ]
          assert authority_events, "live authority trace must not be empty"
          next_states = {ev.get("next_state") for ev in authority_events if ev.get("accepted")}
          for required_state in ("running", "paused_raw", "checkpoint_promoting", "paused_promoted", "completed"):
              assert required_state in next_states, (
                  f"live authority trace missing accepted transition into {required_state}: {next_states}"
              )

          auth_proc = run_check_trace("authority", authority_events)
          assert auth_proc.returncode == 0, (auth_proc.returncode, auth_proc.stdout, auth_proc.stderr)
          auth_verdict = json.loads(auth_proc.stdout)
          assert auth_verdict["ok"] is True, auth_verdict

          # 2. Mutated authority negative control: unpromoted paused_raw -> running resume.
          paused_raw_idx = next(
              idx
              for idx, ev in enumerate(authority_events)
              if ev.get("accepted") and ev.get("next_state") == "paused_raw"
          )
          paused_raw_ev = authority_events[paused_raw_idx]
          bad_unpromoted_resume = copy.deepcopy(authority_events[: paused_raw_idx + 1]) + [
              {
                  "kind": "authority_attempt_cas",
                  "run_id": paused_raw_ev["run_id"],
                  "attempt_id": paused_raw_ev["attempt_id"],
                  "expected_state": "paused_raw",
                  "next_state": "running",
                  "accepted": True,
              },
          ]
          bad_resume_proc = run_check_trace("authority", bad_unpromoted_resume)
          assert bad_resume_proc.returncode != 0, "unpromoted raw checkpoint resume must fail closed"
          assert json.loads(bad_resume_proc.stdout)["ok"] is False

          # 3. Mutated authority negative control: illegal absent -> completed CAS jump.
          bad_illegal_cas = copy.deepcopy(authority_events[:1])
          bad_illegal_cas[0]["expected_state"] = "absent"
          bad_illegal_cas[0]["next_state"] = "completed"
          bad_illegal_cas[0]["accepted"] = True
          bad_cas_proc = run_check_trace("authority", bad_illegal_cas)
          assert bad_cas_proc.returncode != 0, "illegal CAS edge absent -> completed must fail closed"
          assert json.loads(bad_cas_proc.stdout)["ok"] is False

          # 4. Live control-session trace captured from SessionActor (and DebugGateway when active).
          assert control_path.is_file(), f"missing live control-session trace: {control_path}"
          control_events = [
              json.loads(line)
              for line in control_path.read_text().splitlines()
              if line.strip()
          ]
          assert control_events, "live control-session trace must not be empty"
          assert any(
              ev.get("kind") == "session_lifecycle_transition" for ev in control_events
          ), f"missing session_lifecycle_transition in live control trace: {control_events[:3]}"

          ctrl_proc = run_check_trace("control-session", control_events)
          assert ctrl_proc.returncode == 0, (ctrl_proc.returncode, ctrl_proc.stdout, ctrl_proc.stderr)
          ctrl_verdict = json.loads(ctrl_proc.stdout)
          assert ctrl_verdict["ok"] is True, ctrl_verdict

          # 5. Mutated control-session negative control: illegal loaded -> running transition.
          first_session_ev = next(
              ev for ev in control_events if ev.get("kind") == "session_lifecycle_transition"
          )
          bad_loaded_running = [
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": first_session_ev["session_id"],
                  "from_state": "loaded",
                  "to_state": "running",
                  "read_only": False,
              },
          ]
          bad_lc_proc = run_check_trace("control-session", bad_loaded_running)
          assert bad_lc_proc.returncode != 0, "illegal loaded -> running transition must fail closed"
          assert json.loads(bad_lc_proc.stdout)["ok"] is False

          # 6. Mutated control-session negative control: resurrecting a stopped live session.
          stopped_idx = next(
              idx
              for idx, ev in enumerate(control_events)
              if ev.get("kind") == "session_lifecycle_transition"
              and ev.get("to_state") == "stopped"
          )
          stopped_ev = control_events[stopped_idx]
          bad_resurrect = copy.deepcopy(control_events[: stopped_idx + 1]) + [
              {
                  "kind": "session_lifecycle_transition",
                  "session_id": stopped_ev["session_id"],
                  "from_state": "stopped",
                  "to_state": "running",
                  "read_only": False,
              },
          ]
          bad_res_proc = run_check_trace("control-session", bad_resurrect)
          assert bad_res_proc.returncode != 0, "stopped -> running resurrection must fail closed"
          assert json.loads(bad_res_proc.stdout)["ok"] is False

          # 7. Mutated control-session negative control: read-only observer mutating live state.
          mutating_idx = next(
              idx
              for idx, ev in enumerate(control_events)
              if ev.get("kind") == "session_lifecycle_transition"
              and ev.get("from_state") != ev.get("to_state")
          )
          bad_readonly = copy.deepcopy(control_events[: mutating_idx + 1])
          bad_readonly[mutating_idx]["read_only"] = True
          bad_ro_proc = run_check_trace("control-session", bad_readonly)
          assert bad_ro_proc.returncode != 0, "read-only observer state mutation must fail closed"
          assert json.loads(bad_ro_proc.stdout)["ok"] is False
          PY

          printf '%s\n' \
            'formal_authority_trace_verified=true' \
            'formal_control_session_trace_verified=true' \
            'formal_negative_controls_failed_closed=true' \
            'gate=gate:cli-and-authority-workflows' \
            'tier=real-packaged-qemu'
        ''
        else if twoNodeHttp
        then ''
          http_selector=packaged::two_node_http::public_two_node_http_request_and_response_are_authenticated
          http_log=/tmp/two-node-http.log
          ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/two-node-http-list.log 2>&1
          ${pkgs.grep}/bin/grep -Fqx "$http_selector: test" \
            /tmp/two-node-http-list.log

          # The scenario requires the routed exchange within its virtual budget.
          # Leave time for the finite 1800s startup and 180s application panic
          # fallbacks, plus owned-process cleanup and the retained diagnostics.
          : > "$http_log"
          ${pkgs.coreutils}/bin/timeout -k 5 2100 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$http_selector" --nocapture > "$http_log" 2>&1 &
          http_test=$!
          (
            ${pkgs.coreutils}/bin/tail --pid="$http_test" -n +1 -F "$http_log" \
              | ${pkgs.coreutils}/bin/head -c 2097152
          ) &
          http_tail=$!
          if ! wait "$http_test"; then
            wait "$http_tail" || true
            cat "$http_log"
            exit 1
          fi
          wait "$http_tail" || true
          for evidence in \
            two_node_http_request_response_authenticated=true \
            two_node_http_exact_body_authenticated=true \
            two_node_http_cold_execution=true \
            two_node_http_cleanup_authenticated=true
          do
            ${pkgs.grep}/bin/grep -Fxq "$evidence" "$http_log"
          done
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$http_log"
          printf '%s\n' 'gate=gate:two-node-http'
        ''
        else if storageRecovery
        then ''
          export CRUCIBLE_INITRD=${networkChoiceInitramfs}/initrd.img
          export CRUCIBLE_STORAGE_GARAGE=${pkgs.garage}/bin/garage
          export CRUCIBLE_STORAGE_IP=${pkgs.iproute2}/sbin/ip
          export CRUCIBLE_STORAGE_OPENSSL=${pkgs.openssl}/bin/openssl
          export CRUCIBLE_STORAGE_SOCAT=${pkgs.socat}/bin/socat
          export CRUCIBLE_STORAGE_KILL=${pkgs.coreutils}/bin/kill
          export CRUCIBLE_STORAGE_FLIGHT=${flight}/bin/campaign-store-process-flight
          export CRUCIBLE_STORAGE_FLIGHT_LOG=/tmp/campaign-storage-recovery.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 7200 \
            ${pkgs.bash}/bin/bash \
            ${storageRecoveryRunner}/share/crucible/campaign-storage-recovery-garage.sh; then
            cat "$CRUCIBLE_STORAGE_FLIGHT_LOG" 2>/dev/null || true
            exit 1
          fi
          for evidence in \
            storage_recovery_real_exact_pause=true \
            storage_recovery_outage_refused_before_guest=true \
            storage_recovery_expired_credentials_refused_before_guest=true \
            storage_recovery_exact_origin_preserved=true \
            storage_recovery_scheduler_observed_guest_progress=true \
            storage_recovery_selected_outcome_preserved=true \
            storage_recovery_derived_refs_preserved=2 \
            storage_recovery_final_guest_cleanup=true
          do
            ${pkgs.grep}/bin/grep -Fxq "$evidence" "$CRUCIBLE_STORAGE_FLIGHT_LOG"
          done
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$CRUCIBLE_STORAGE_FLIGHT_LOG"
          printf '%s\n' 'gate=gate:campaign-storage-recovery' \
            'tier=real-packaged-qemu-and-garage'
        ''
        else if policyTimeout
        then ''
          timeout_selector=packaged::public_packaged_executor_retains_policy_timeout_causal_evidence
          timeout_log=/tmp/campaign-policy-timeout.log
          if ! ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/campaign-policy-timeout-list.log 2>&1; then
            cat /tmp/campaign-policy-timeout-list.log
            exit 1
          fi
          ${pkgs.grep}/bin/grep -Fqx \
            "$timeout_selector: test" /tmp/campaign-policy-timeout-list.log

          if ! ${pkgs.coreutils}/bin/timeout -k 5 2400 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$timeout_selector" --nocapture > "$timeout_log" 2>&1; then
            cat "$timeout_log"
            exit 1
          fi
          cat "$timeout_log"
          ${pkgs.grep}/bin/grep -Fxq 'packaged_policy_timeout_observation_authenticated=true' "$timeout_log"
          ${pkgs.grep}/bin/grep -Fxq 'packaged_policy_timeout_marker_authenticated=true' "$timeout_log"
          ${pkgs.grep}/bin/grep -Fxq 'public_packaged_policy_timeout_causal_evidence=true' "$timeout_log"
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$timeout_log"
          printf '%s\n' \
            'gate=gate:campaign-policy-timeout-real-qemu' \
            'proven=typed-policy-timeout,retained-causal-marker'
        ''
        else if maintenanceTransfer
        then ''
          export CRUCIBLE_INITRD=${networkChoiceInitramfs}/initrd.img
          maintenance_selector=packaged::guest_choice::maintenance_transfer::public_active_pause_restart_and_executable_transfer_rejects_incompatible_provenance
          if ! ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/campaign-maintenance-transfer-list.log 2>&1; then
            cat /tmp/campaign-maintenance-transfer-list.log
            exit 1
          fi
          ${pkgs.grep}/bin/grep -Fqx \
            "$maintenance_selector: test" \
            /tmp/campaign-maintenance-transfer-list.log

          if ! ${pkgs.coreutils}/bin/timeout -k 5 3600 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$maintenance_selector" --nocapture \
            > /tmp/campaign-maintenance-transfer.log 2>&1; then
            cat /tmp/campaign-maintenance-transfer.log
            exit 1
          fi
          cat /tmp/campaign-maintenance-transfer.log
          for evidence in \
            source_active_world_exact_pause_restart=true \
            source_exact_resume_progress=true \
            source_nested_qemu_stopped=true \
            recipient_executable_archive_authenticated=true \
            recipient_exact_pin_import_authenticated=true \
            recipient_campaign_resume=true \
            recipient_imported_attempt_running=true \
            recipient_nested_qemu_stopped=true \
            incompatible_provenance_rejected_before_guest=true \
            source_checkpoint_preserved=true
          do
            ${pkgs.grep}/bin/grep -Fxq "$evidence" /tmp/campaign-maintenance-transfer.log
          done
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' \
            /tmp/campaign-maintenance-transfer.log
          printf '%s\n' \
            'gate=gate:campaign-exact-maintenance-transfer' \
            'tier=real-packaged-qemu'
        ''
        else if hotForkFlight
        then ''
          export CRUCIBLE_INITRD=${networkChoiceInitramfs}/initrd.img
          tier_selector=packaged::guest_choice::public_packaged_campaign_exercises_all_materialization_tiers
          tier_log=/tmp/campaign-materialization-tiers.log
          ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/campaign-materialization-tiers-list.log 2>&1
          ${pkgs.grep}/bin/grep -Fqx \
            "$tier_selector: test" /tmp/campaign-materialization-tiers-list.log

          if ! ${pkgs.coreutils}/bin/timeout -k 5 3600 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$tier_selector" --nocapture > "$tier_log" 2>&1; then
            cat "$tier_log"
            exit 1
          fi
          cat "$tier_log"
          ${pkgs.grep}/bin/grep -Fxq \
            'public_packaged_materialization_tiers=hot-fork,thin-replay,exact-restore' "$tier_log"
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$tier_log"
          printf '%s\n' 'gate=gate:campaign-public-materialization-tiers'
        ''
        else if envoyKnownFinding
        then ''
          finding_selector=packaged::envoy_known_finding::public_five_node_envoy_network_retains_known_failure
          finding_log=/tmp/campaign-envoy-known-finding.log
          ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/campaign-envoy-known-finding-list.log 2>&1
          ${pkgs.grep}/bin/grep -Fqx "$finding_selector: test" \
            /tmp/campaign-envoy-known-finding-list.log

          : > "$finding_log"
          ${pkgs.coreutils}/bin/timeout -k 5 10800 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$finding_selector" --nocapture > "$finding_log" 2>&1 &
          finding_test=$!
          ${pkgs.coreutils}/bin/timeout -k 5 10810 \
            ${pkgs.coreutils}/bin/tail --pid="$finding_test" -n +1 -F "$finding_log" \
            | ${pkgs.grep}/bin/grep --line-buffered \
              -E '^(CRUCIBLE-ENVOY-WAIT-V1 |CRUCIBLE-ENVOY-BOOT-PROGRESS-V1 )' \
            || true
          if ! wait "$finding_test"; then
            cat "$finding_log"
            exit 1
          fi
          cat "$finding_log"
          ${pkgs.grep}/bin/grep -Fxq \
            'envoy_known_finding_authenticated=true' "$finding_log"
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$finding_log"
          printf '%s\n' 'gate=gate:campaign-envoy-known-finding'
        ''
        else if envoyNetwork
        then ''
          envoy_selector=packaged::envoy_network::public_five_node_envoy_network_reaches_measured_failover
          envoy_log=/tmp/campaign-envoy-network.log
          ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/campaign-envoy-network-list.log 2>&1
          ${pkgs.grep}/bin/grep -Fqx "$envoy_selector: test" \
            /tmp/campaign-envoy-network-list.log
          : > "$envoy_log"
          ${pkgs.coreutils}/bin/timeout -k 5 7200 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$envoy_selector" --nocapture > "$envoy_log" 2>&1 &
          envoy_test=$!
          ${pkgs.coreutils}/bin/timeout -k 5 7210 \
            ${pkgs.coreutils}/bin/tail --pid="$envoy_test" -n +1 -F "$envoy_log" \
            | ${pkgs.grep}/bin/grep --line-buffered '^CRUCIBLE-ENVOY-WAIT-V1 ' \
            || true
          if ! wait "$envoy_test"; then
            cat "$envoy_log"
            exit 1
          fi
          cat "$envoy_log"
          ${pkgs.grep}/bin/grep -Fxq \
            'envoy_five_node_failover_and_recovery_authenticated=true' "$envoy_log"
          for evidence in \
            envoy_five_node_hot_fork_authenticated=true \
            envoy_five_node_hot_fork_resource_isolation_authenticated=true \
            envoy_five_node_hot_fork_resource_rejection_authenticated=true \
            envoy_five_node_thin_replay_authenticated=true \
            envoy_five_node_exact_restore_authenticated=true \
            envoy_five_node_retention_authenticated=true \
            envoy_five_node_graceful_completion_authenticated=true
          do
            ${pkgs.grep}/bin/grep -Fxq "$evidence" "$envoy_log"
          done
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$envoy_log"
          printf '%s\n' 'gate=gate:campaign-envoy-network-five-vm'
        ''
        else if campaignLifecycle
        then ''
          export CRUCIBLE_INITRD=${networkChoiceInitramfs}/initrd.img
          lifecycle_selector=packaged::guest_choice::lifecycle::public_packaged_campaign_lifecycle_uses_only_cli
          lifecycle_log=/tmp/campaign-lifecycle-flight.log
          ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/campaign-lifecycle-list.log 2>&1
          test "$(${pkgs.grep}/bin/grep -Fxc \
            "$lifecycle_selector: test" /tmp/campaign-lifecycle-list.log || true)" -eq 1

          # Two selectable waits and three cold branch replays need a host
          # watchdog beyond their measured execution times.
          if ! ${pkgs.coreutils}/bin/timeout -k 5 3600 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            "$lifecycle_selector" --nocapture > "$lifecycle_log" 2>&1; then
            cat "$lifecycle_log"
            exit 1
          fi
          cat "$lifecycle_log"
          ${pkgs.grep}/bin/grep -Fxq 'campaign_lifecycle_lazy_widening=true' "$lifecycle_log"
          ${pkgs.grep}/bin/grep -Fxq 'campaign_lifecycle_finite_branch_deduplication=true' "$lifecycle_log"
          ${pkgs.grep}/bin/grep -Fxq 'campaign_lifecycle_live_status_explanation=true' "$lifecycle_log"
          ${pkgs.grep}/bin/grep -Fxq 'campaign_lifecycle_bounded_pressure=true' "$lifecycle_log"
          ${pkgs.grep}/bin/grep -Fxq 'campaign_lifecycle_pause_restart_resume=true' "$lifecycle_log"
          ${pkgs.grep}/bin/grep -Fxq 'campaign_lifecycle_steering_graceful_stop=true' "$lifecycle_log"
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$lifecycle_log"
          printf '%s\n' \
            'gate=gate:campaign-packaged-lifecycle' \
            'proven=lazy-widening,finite-branching,edge-deduplication,live-status-and-explanation,bounded-pressure,pause-restart-resume,steering,graceful-stop'
        ''
        else if guestChoice
        then ''
          export CRUCIBLE_INITRD=${networkChoiceInitramfs}/initrd.img
          export CRUCIBLE_PHASE4_CLOCK_TRACE=1
          if ! ${flight}/bin/campaign-store-process-flight --ignored --list \
            > /tmp/guest-choice-flight-list.log 2>&1; then
            cat /tmp/guest-choice-flight-list.log
            exit 1
          fi
          cat /tmp/guest-choice-flight-list.log
          guest_choice_listed=$(${pkgs.grep}/bin/grep -Fxc \
            'packaged::guest_choice::public_guest_choices_survive_exact_checkpoint_and_daemon_restart: test' \
            /tmp/guest-choice-flight-list.log || true)
          if [ "$guest_choice_listed" -ne 1 ]; then
            echo 'typed-choice checkpoint selector must be listed exactly once'
            exit 1
          fi

          # Three cold branch replays and two source-bound checkpoint captures
          # have independent finite waits; the host guard covers their sum.
          if ! ${pkgs.coreutils}/bin/timeout -k 5 6000 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            packaged::guest_choice::public_guest_choices_survive_exact_checkpoint_and_daemon_restart \
            --nocapture > /tmp/guest-choice-flight.log 2>&1; then
            cat /tmp/guest-choice-flight.log
            exit 1
          fi

          boundary_log=/tmp/guest-choice-boundary.log
          boundary_source_log=/tmp/guest-choice-boundary-source.log
          boundary_replay_log=/tmp/guest-choice-boundary-replay.log
          ${pkgs.grep}/bin/grep \
            '^CRUCIBLE-GUEST-SELECTABLE-BOUNDARY-V1 ' /tmp/guest-choice-flight.log \
            > "$boundary_log" || true
          ${pkgs.grep}/bin/grep -F ' stage=source-discovery ' "$boundary_log" \
            > "$boundary_source_log" || true
          ${pkgs.grep}/bin/grep -F ' stage=replay ' "$boundary_log" \
            > "$boundary_replay_log" || true
          boundary_source_count=$(${pkgs.coreutils}/bin/wc -l < "$boundary_source_log")
          boundary_replay_count=$(${pkgs.coreutils}/bin/wc -l < "$boundary_replay_log")
          echo "guest_choice_boundary_source_lines=$boundary_source_count"
          echo "guest_choice_boundary_replay_lines=$boundary_replay_count"
          ${pkgs.coreutils}/bin/cat "$boundary_log"

          if [ "$boundary_source_count" -eq 0 ] || [ "$boundary_replay_count" -eq 0 ]; then
            echo 'guest-choice boundary diagnostics require both source-discovery and replay records'
            exit 1
          fi
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_discrete_and_integer=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_rendezvous_ticks=250000000' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_negative_result=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_initial_qemu_fingerprint_enabled=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_restarted_qemu_fingerprint_enabled=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_pending_choice_identity_preserved=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_pending_choice_answered_after_restart=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_boundary_diagnostics=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_resume_source_exact=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_post_resume_progress=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fxq 'guest_choice_network_frame_observed=true' /tmp/guest-choice-flight.log
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' \
            /tmp/guest-choice-flight.log
          printf '%s\n' \
            'gate=gate:typed-choice-product-checkpoint' \
            'proven=typed-guest-registration,fresh-qemu-restore'
          cat /tmp/guest-choice-flight.log
        ''
        else if findingForkWrite
        then ''
          fork_selector=finding_exact_vm::packaged_finding_bundle_fork_write_is_noncanonical
          fork_log=/tmp/campaign-finding-fork-write.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 4800 \
            ${flight}/bin/campaign-store-process-flight --exact \
            "$fork_selector" --nocapture > "$fork_log" 2>&1; then
            cat "$fork_log"
            exit 1
          fi
          cat "$fork_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_fork_source_owner_absent=true' "$fork_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_two_live_packaged_qemu=true' "$fork_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_noncanonical_register_write=true' "$fork_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_canonical_checkpoint_and_bundle_unchanged=true' "$fork_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_fork_qemu_teardown=true' "$fork_log"
          ${pkgs.grep}/bin/grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$fork_log"
          printf '%s\n' 'gate=gate:campaign-finding-fork-write'
        ''
        else if findingExactBundle
        then ''
          bundle_selector=finding_exact_vm::packaged_finding_bundle_replays_without_source_owner
          bundle_log=/tmp/campaign-finding-exact-bundle.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 4800 \
            ${flight}/bin/campaign-store-process-flight --exact \
            "$bundle_selector" --nocapture > "$bundle_log" 2>&1; then
            cat "$bundle_log"
            exit 1
          fi
          cat "$bundle_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_fresh_process_exact_qemu=true' "$bundle_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_source_owner_absent=true' "$bundle_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_signature_and_terminal_reproduced=true' "$bundle_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_live_midpoint_read_only=true' "$bundle_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_mutation_rejected_and_checkpoint_unchanged=true' "$bundle_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_tamper_rejected=true' "$bundle_log"
          ${pkgs.grep}/bin/grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$bundle_log"
          printf '%s\n' 'gate=gate:campaign-finding-exact-read-only'
        ''
        else if findingSignalBundle
        then ''
          export CRUCIBLE_FINDING_GUEST_TAPE_OUT=/tmp/live-finding-signal.guest-tape.v1.json
          rm -f "$CRUCIBLE_FINDING_GUEST_TAPE_OUT"
          signal_selector=finding_exact_vm::packaged_finding_bundle_retains_selected_fault_and_guest_response
          signal_log=/tmp/campaign-finding-signal-bundle.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 4800 \
            ${flight}/bin/campaign-store-process-flight --exact \
            "$signal_selector" --nocapture > "$signal_log" 2>&1; then
            cat "$signal_log"
            exit 1
          fi
          cat "$signal_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_selected_fault_and_guest_response=true' "$signal_log"
          ${pkgs.grep}/bin/grep -Fxq 'finding_bundle_signal_archive_unchanged=true' "$signal_log"
          ${pkgs.grep}/bin/grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$signal_log"

          # Validate the live Rust-computed crucible.guest-tape.v1 tape captured
          # from GuestTapeRecorder during exact finding replay directly against
          # `crucible-model diff-run --verify-every-quantum --bisect` at BOTH
          # `--resolution event` and `--resolution fault-boundary`.
          ${pkgs.python3}/bin/python3 - \
            "$CRUCIBLE_FINDING_GUEST_TAPE_OUT" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import copy
          import json
          import re
          import subprocess
          import sys
          from pathlib import Path

          live_tape_path = Path(sys.argv[1])
          model_bin = sys.argv[2]
          hex64 = re.compile(r"^[0-9a-f]{64}$")

          assert live_tape_path.is_file(), f"missing live finding guest tape: {live_tape_path}"
          live_tape = json.loads(live_tape_path.read_text())
          assert live_tape.get("schema") == "crucible.guest-tape.v1", live_tape.get("schema")
          steps = live_tape.get("steps", [])
          assert len(steps) >= 2, f"expected >= 2 live QEMU quanta on tape, got {len(steps)}"
          for step in steps:
              ckpt = step.get("expected_checkpoint")
              assert ckpt is not None, f"missing Rust-computed expected_checkpoint on step {step}"
              assert ckpt.get("offset_prefix_hex"), ckpt
              assert ckpt.get("entry_prefix_digest_hex"), ckpt
              assert ckpt.get("causal_prefix_digest_hex"), ckpt
              sr_hex = ckpt.get("state_root_v0_hex")
              assert isinstance(sr_hex, str) and hex64.match(sr_hex), (
                  f"expected 64-hex state_root_v0_hex on expected_checkpoint, got {sr_hex!r}"
              )
          expected_final = live_tape.get("expected_final")
          assert expected_final, "missing Rust-computed expected_final"
          final_sr_hex = expected_final.get("state_root_v0_hex")
          assert isinstance(final_sr_hex, str) and hex64.match(final_sr_hex), (
              f"expected 64-hex state_root_v0_hex on expected_final, got {final_sr_hex!r}"
          )
          assert final_sr_hex == steps[-1]["expected_checkpoint"]["state_root_v0_hex"], (
              final_sr_hex,
              steps[-1]["expected_checkpoint"]["state_root_v0_hex"],
          )

          def flip_last_hex_nibble(digest_hex):
              replacement = "0" if digest_hex[-1] != "0" else "1"
              return digest_hex[:-1] + replacement

          def run_diff(flags, tape_path):
              return subprocess.run(
                  [model_bin, "diff-run", *flags, str(tape_path)],
                  text=True,
                  capture_output=True,
                  check=False,
              )

          # 1. Positive 0-byte Rust-vs-Lean differential check at BOTH event and
          # fault-boundary resolutions across every live quantum.
          for resolution in ("event", "fault-boundary"):
              pos_proc = run_diff(
                  ["--verify-every-quantum", "--bisect", "--resolution", resolution],
                  live_tape_path,
              )
              assert pos_proc.returncode == 0, (
                  resolution,
                  pos_proc.returncode,
                  pos_proc.stdout,
                  pos_proc.stderr,
              )
              pos_verdict = json.loads(pos_proc.stdout)
              assert pos_verdict["ok"] is True, (resolution, pos_verdict)
              assert pos_verdict["checkpoints_verified"] == len(steps) + 1, (
                  resolution,
                  pos_verdict,
              )
              assert pos_verdict["final"]["state_root_v0_hex"] == final_sr_hex, (
                  resolution,
                  pos_verdict,
              )

          # 2. Fail-closed negative control: corrupt 1 nibble of a live Rust digest and bisect.
          target_idx = min(1, len(steps) - 1)
          corrupted_digest_tape = copy.deepcopy(live_tape)
          corrupted_digest_tape["steps"][target_idx]["expected_checkpoint"][
              "offset_prefix_hex"
          ] = flip_last_hex_nibble(
              corrupted_digest_tape["steps"][target_idx]["expected_checkpoint"][
                  "offset_prefix_hex"
              ]
          )
          bad_digest_path = Path("/tmp/finding-signal-bad-digest.guest-tape.v1.json")
          bad_digest_path.write_text(json.dumps(corrupted_digest_tape, indent=2) + "\n")
          bad_digest_proc = run_diff(
              ["--verify-every-quantum", "--bisect", "--resolution", "event"],
              bad_digest_path,
          )
          assert bad_digest_proc.returncode == 1, (
              bad_digest_proc.returncode,
              bad_digest_proc.stdout,
              bad_digest_proc.stderr,
          )
          bad_digest_verdict = json.loads(bad_digest_proc.stdout)
          assert bad_digest_verdict["ok"] is False, bad_digest_verdict
          assert bad_digest_verdict["divergence"]["bisected"] is True, bad_digest_verdict
          assert bad_digest_verdict["divergence"]["quantum_index"] == target_idx, bad_digest_verdict
          assert bad_digest_verdict["divergence"]["field"] == "offset_prefix_hex", (
              bad_digest_verdict
          )

          # 2b. Fail-closed negative control: corrupt 1 nibble of live state_root_v0_hex.
          corrupted_sr_tape = copy.deepcopy(live_tape)
          corrupted_sr_tape["steps"][target_idx]["expected_checkpoint"][
              "state_root_v0_hex"
          ] = flip_last_hex_nibble(
              corrupted_sr_tape["steps"][target_idx]["expected_checkpoint"][
                  "state_root_v0_hex"
              ]
          )
          bad_sr_path = Path("/tmp/finding-signal-bad-state-root.guest-tape.v1.json")
          bad_sr_path.write_text(json.dumps(corrupted_sr_tape, indent=2) + "\n")
          bad_sr_proc = run_diff(
              ["--verify-every-quantum", "--bisect", "--resolution", "fault-boundary"],
              bad_sr_path,
          )
          assert bad_sr_proc.returncode == 1, (
              bad_sr_proc.returncode,
              bad_sr_proc.stdout,
              bad_sr_proc.stderr,
          )
          bad_sr_verdict = json.loads(bad_sr_proc.stdout)
          assert bad_sr_verdict["ok"] is False, bad_sr_verdict
          assert bad_sr_verdict["divergence"]["field"] == "state_root_v0_hex", bad_sr_verdict

          # 3. Fail-closed negative control: append unknown EventKind to a copy of the live tape.
          unknown_event_tape = copy.deepcopy(live_tape)
          node_id = unknown_event_tape["header"]["nodes"][0]["node_id"]
          unknown_event_tape["steps"][-1]["events"].append(
              {
                  "kind": "finding_signal_unknown_event_kind",
                  "class": "causal",
                  "node": node_id,
                  "virtual_time": unknown_event_tape["steps"][-1]["reached_icount"] * 50,
                  "body_kind": "diagnostic",
                  "detail": "negative-control",
              }
          )
          bad_event_path = Path("/tmp/finding-signal-bad-event.guest-tape.v1.json")
          bad_event_path.write_text(json.dumps(unknown_event_tape, indent=2) + "\n")
          bad_event_proc = run_diff(
              ["--verify-every-quantum", "--bisect", "--resolution", "event"],
              bad_event_path,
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
          assert bad_event_verdict["divergence"]["field"] == "event_kind", bad_event_verdict
          PY

          printf '%s\n' \
            'formal_diff_run_verified=true' \
            'formal_diff_run_negative_controls_failed_closed=true' \
            'gate=gate:campaign-finding-signal-bundle'
        ''
        else if campaignMidpoint
        then ''
          midpoint_selector=public_campaign_debug_opens_authenticated_finding_at_fast_midpoint
          midpoint_list=/tmp/campaign-midpoint-debug-list.log
          midpoint_log=/tmp/campaign-midpoint-debug.log
          if ! ${flight}/bin/campaign-store-process-flight --list > "$midpoint_list" 2>&1; then
            cat "$midpoint_list"
            exit 1
          fi
          cat "$midpoint_list"
          midpoint_listed=$(${pkgs.grep}/bin/grep -Fxc \
            "$midpoint_selector: test" "$midpoint_list" || true)
          if [ "$midpoint_listed" -ne 1 ]; then
            echo 'campaign midpoint selector must be listed exactly once and nonignored'
            exit 1
          fi

          # KVM reached the first finding replay after about 224 seconds;
          # this selector also performs independent minimization, verification,
          # exact debug, and GC after that point.
          if ! ${pkgs.coreutils}/bin/timeout -k 5 4800 \
            ${flight}/bin/campaign-store-process-flight --exact \
            "$midpoint_selector" --nocapture > "$midpoint_log" 2>&1; then
            cat "$midpoint_log"
            exit 1
          fi
          cat "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fxq 'public_finding_midpoint_debug=true' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fxq 'authenticated_exact_checkpoint=true' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fxq 'authenticated_replay_violation_boundary=true' "$midpoint_log"
          test "$(${pkgs.grep}/bin/grep -Ec '^authenticated_replay_causal_entries=[1-9][0-9]*$' "$midpoint_log" || true)" -eq 1
          test "$(${pkgs.grep}/bin/grep -Ec '^minimization_original_replay=crucible\.campaign\.finding-triage-replay-evidence@finding\.[0-9]+\.[0-9a-f]{64}$' "$midpoint_log" || true)" -eq 1
          test "$(${pkgs.grep}/bin/grep -Ec '^verification_original_replay=crucible\.campaign\.finding-triage-replay-evidence@finding\.[0-9]+\.[0-9a-f]{64}$' "$midpoint_log" || true)" -eq 1
          test "$(${pkgs.grep}/bin/grep -Fxc 'authenticated_replay_selection_sequence=fast,q7' "$midpoint_log" || true)" -eq 1
          test "$(${pkgs.grep}/bin/grep -Fxc 'authenticated_replay_marker=selected-fast-q7' "$midpoint_log" || true)" -eq 1
          ${pkgs.grep}/bin/grep -Fxq 'fast_midpoint_restore=true' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fxq 'read_only_rsp_safe_read=true' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Eq '^read_only_rsp_stop_class=[TSWX]$' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Eq '^authenticated_restore_bytes=[1-9][0-9]*$' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Eq '^authenticated_checkpoint_candidates=([2-9]|[1-9][0-9]+)$' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fxq 'retry_session_identity_stable=true' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fxq 'campaign_finding_immutable=true' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fxq 'production_qemu=true' "$midpoint_log"
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' "$midpoint_log"
          printf '%s\n' \
            'gate=gate:campaign-midpoint-debug'
        ''
        else ''
          if ! ${flight}/bin/campaign-process-flight --ignored --list \
            > /tmp/campaign-process-flight-list.log 2>&1; then
            cat /tmp/campaign-process-flight-list.log
            exit 1
          fi
          cat /tmp/campaign-process-flight-list.log
          production_replay_listed=$(${pkgs.grep}/bin/grep -Fxc \
            'campaign_run_production_qemu_exact_checkpoint_then_replay_matches: test' \
            /tmp/campaign-process-flight-list.log || true)
          interactive_replay_listed=$(${pkgs.grep}/bin/grep -Fxc \
            'interactive_session_captures_and_replays_exact_live_artifact: test' \
            /tmp/campaign-process-flight-list.log || true)
          if [ "$production_replay_listed" -ne 1 ] || [ "$interactive_replay_listed" -ne 1 ]; then
            echo 'campaign replay selectors must each be listed exactly once'
            exit 1
          fi

          if ! ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-process-flight --ignored --exact \
            public_default_run_executes_through_an_authenticated_campaign \
            --nocapture > /tmp/campaign-default-run-flight.log 2>&1; then
            cat /tmp/campaign-default-run-flight.log
            exit 1
          fi
          cat /tmp/campaign-default-run-flight.log
          ${pkgs.grep}/bin/grep -Fxq \
            'campaign_default_run=true' \
            /tmp/campaign-default-run-flight.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-process-flight --ignored --exact \
            campaign_virtual_time_save_feeds_native_resume \
            --nocapture > /tmp/campaign-native-save-flight.log 2>&1; then
            cat /tmp/campaign-native-save-flight.log
            exit 1
          fi
          cat /tmp/campaign-native-save-flight.log
          ${pkgs.grep}/bin/grep -Fxq \
            'campaign_save_resume=true' \
            /tmp/campaign-native-save-flight.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-process-flight --ignored --exact \
            campaign_run_production_qemu_exact_checkpoint_then_replay_matches \
            --nocapture > /tmp/campaign-failure-replay-flight.log 2>&1; then
            cat /tmp/campaign-failure-replay-flight.log
            exit 1
          fi
          cat /tmp/campaign-failure-replay-flight.log
          ${pkgs.grep}/bin/grep -Fxq \
            'campaign_production_qemu_exact_checkpoint_replay=true' \
            /tmp/campaign-failure-replay-flight.log
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' \
            /tmp/campaign-failure-replay-flight.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-process-flight --ignored --exact \
            interactive_session_captures_and_replays_exact_live_artifact \
            --nocapture > /tmp/interactive-capture-replay-flight.log 2>&1; then
            cat /tmp/interactive-capture-replay-flight.log
            exit 1
          fi
          cat /tmp/interactive-capture-replay-flight.log
          ${pkgs.grep}/bin/grep -Fxq \
            'interactive_packaged_capture_replay=true' \
            /tmp/interactive-capture-replay-flight.log
          ${pkgs.grep}/bin/grep -Fq \
            'test result: ok. 1 passed; 0 failed; 0 ignored;' \
            /tmp/interactive-capture-replay-flight.log
          if ! ${pkgs.coreutils}/bin/timeout -k 5 60 \
            ${flight}/bin/campaign-process-flight --ignored --exact \
            guarded_campaign_rejects_insufficient_capacity_before_guest_launch \
            --nocapture > /tmp/campaign-capacity-refusal-flight.log 2>&1; then
            cat /tmp/campaign-capacity-refusal-flight.log
            exit 1
          fi
          cat /tmp/campaign-capacity-refusal-flight.log
          ${pkgs.grep}/bin/grep -Fxq \
            'campaign_guarded_prelaunch_capacity_refusal=true' \
            /tmp/campaign-capacity-refusal-flight.log
          ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            packaged::public_packaged_executor_captures_genesis_and_restarts --nocapture
          ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            packaged::public_packaged_executor_completes_initial_discovery --nocapture
          ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            packaged::public_packaged_executor_completes_guest_quantum --nocapture
          ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            packaged::public_packaged_executor_observes_exact_trigger_deadlines --nocapture
          ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            packaged::public_packaged_executor_synchronizes_exact_time_across_vms --nocapture
          ${pkgs.coreutils}/bin/timeout -k 5 300 \
            ${flight}/bin/campaign-store-process-flight --ignored --exact \
            packaged::public_packaged_executor_observes_zero_and_early_logical_deadlines --nocapture
        ''
      }
      ${pkgs.util-linux}/bin/umount /tmp/attempts
      trap - EXIT HUP INT TERM
    '';
  };
in
  vmTest
  // {
    passthru =
      (vmTest.passthru or {})
      // {
        campaignFlight = flight;
      };
  }
