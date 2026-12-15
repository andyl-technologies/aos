{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase5.cliSelftest",
  dependencies ? [],
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};

  sourceChecks = pkgs.mkDerivation {
    pname = "crucible-phase5-cli-selftest-source";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    src = crucibleSrc;

    buildDeps = [
      pkgs.coreutils
      pkgs.rust
      pkgs.sed
      pkgs.pkg-config
      pkgs.sqlite
    ];
    runtimeDeps = [pkgs.sqlite];

    ATTR_PATH = attrPath;
    DEPENDENCY_COUNT = toString (builtins.length dependencies);
    DEPENDENCY_PATHS = builtins.concatStringsSep ":" dependencies;

    phases = [
      {
        name = "unpack";
        script = ''
          cp -R "$src" source
          chmod -R u+w source
          cd source
        '';
      }
      {
        name = "configure";
        script = ''
          export CARGO_HOME="$TMPDIR/cargo"
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          mkdir -p "$CARGO_HOME" .cargo
          if [ -f "${cargoDeps}/.cargo/config.toml" ]; then
            sed "s|@vendor@|${cargoDeps}|g" "${cargoDeps}/.cargo/config.toml" \
              > .cargo/config.toml
          else
            printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "${cargoDeps}"\n\n' \
              > .cargo/config.toml
          fi
        '';
      }
      {
        name = "run-cli-selftest";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          cd crates
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-selftest-target" \
            -p crucible-cli \
            cli_selftest \
            -- --test-threads=1

          mkdir -p "$out"
          touch "$out/passed"
        '';
      }
    ];
  };
  deployment = builtins.toFile "selftest-packaged-executor.toml" ''
    schema = "crucible.campaign-packaged-executor"
    version = 2
    cgroup_root = "/sys/fs/cgroup/crucible"
    run_root = "/tmp/attempts/run"
    attempt_namespace = "cli-selftest"
    first_project_id = 32000
    project_id_count = 1
    child_user_id = 65534
    child_group_id = 65534
    maximum_tasks = 64
    maximum_inodes = 4096
    finish_timeout_ms = 15000
    maximum_slots = 1
    maximum_vcpus = 1
    maximum_resident_bytes = 536870912
    maximum_disk_bytes = 2147483648
    maximum_execution_quanta = 10000
    maximum_checkpoint_bytes = 1073741824
    worker_count = 1
    host_architecture = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}"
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
  '';
  testing = import ../../lib/testing {inherit pkgs lib;};
  vmTest = testing.mkVMTest {
    name = "crucible-phase5-cli-selftest-live-qemu";
    memory = 2048;
    rootfsDeps = [
      pkgs.coreutils
      pkgs.crucible
      pkgs.e2fsprogs
      pkgs.grep
      pkgs.jq
      pkgs.sed
      pkgs.util-linux
      deployment
    ];
    testScript = ''
      set -eu

      validate_selftest_gate_rows() {
        rows="$1"
        row_pattern='^gate=(gate:single-vm-fingerprint|gate:any-guest|gate:qemu-inert) status=PASS runner=qemu corpus=0 runs-per-entry=5 qemu=crucible-hash:[0-9a-f]{64} live-icount=[1-9][0-9]* live-fingerprint=blake3:[0-9a-f]{64}$'
        test "$(${pkgs.coreutils}/bin/wc -l < "$rows")" -eq 3 || return 1
        test "$(${pkgs.grep}/bin/grep -Ec "$row_pattern" "$rows" || true)" -eq 3 \
          || return 1
        for gate in \
          gate:single-vm-fingerprint \
          gate:any-guest \
          gate:qemu-inert
        do
          test "$(${pkgs.grep}/bin/grep -Ec "^gate=$gate " "$rows" || true)" -eq 1 \
            || return 1
        done
      }

      # 1. Default unprivileged non-root selftest passes with zero root, zero
      # cgroup2 setup, and zero ext4 prjquota mount.
      mkdir -p /var/tmp
      chmod 755 /var
      chmod 1777 /var/tmp
      mkdir -p /var/tmp/unprivileged-selftest
      chown 65534:65534 /var/tmp/unprivileged-selftest
      chmod 700 /var/tmp/unprivileged-selftest

      unset CRUCIBLE_CAMPAIGN_DEPLOYMENT
      ${pkgs.util-linux}/bin/setpriv \
        --reuid=65534 \
        --regid=65534 \
        --clear-groups \
        ${pkgs.crucible}/bin/crucible \
          --artifact-dir /var/tmp/unprivileged-selftest \
          selftest > /tmp/unprivileged-selftest.out

      ${pkgs.jq}/bin/jq -r \
        'select(.kind == "selftest_gate") | .summary' \
        /tmp/unprivileged-selftest.out > /tmp/unprivileged-selftest-gate-rows

      if ! validate_selftest_gate_rows /tmp/unprivileged-selftest-gate-rows; then
        echo 'unexpected unprivileged selftest gate rows:' >&2
        cat /tmp/unprivileged-selftest-gate-rows >&2
        exit 1
      fi
      rm -rf /var/tmp/unprivileged-selftest

      # 2. Explicit missing --campaign-deployment fails closed with exit code 4.
      if ${pkgs.crucible}/bin/crucible \
        --campaign-deployment /tmp/missing-executor.toml \
        selftest \
        > /tmp/missing-deployment.out 2> /tmp/missing-deployment.err; then
        echo 'production selftest accepted missing explicit --campaign-deployment'
        exit 1
      else
        missing_deployment_status="$?"
      fi
      test "$missing_deployment_status" -eq 4

      # 3. Opt-in guarded selftest with cgroup2 and ext4 prjquota passes.
      cleanup_attempt_mount() {
        ${pkgs.util-linux}/bin/umount /tmp/attempts > /dev/null 2>&1 || true
      }

      trap cleanup_attempt_mount EXIT HUP INT TERM
      mkdir -p /sys/fs/cgroup
      ${pkgs.util-linux}/bin/mount -t cgroup2 none /sys/fs/cgroup
      echo '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
      mkdir /sys/fs/cgroup/crucible
      echo '+cpu +memory +pids' > /sys/fs/cgroup/crucible/cgroup.subtree_control

      truncate -s 4G /tmp/attempts.img
      ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -F -O quota,project \
        -E quotatype=prjquota /tmp/attempts.img
      mkdir /tmp/attempts
      ${pkgs.util-linux}/bin/mount -o loop,prjquota \
        /tmp/attempts.img /tmp/attempts
      mkdir -m 700 /tmp/attempts/run
      install -m 600 ${deployment} /tmp/executor.toml

      ${pkgs.crucible}/bin/crucible \
        --artifact-dir /tmp/crucible-cli-selftest-artifacts \
        --campaign-deployment /tmp/executor.toml \
        selftest > /tmp/production-selftest.out

      ${pkgs.jq}/bin/jq -r \
        'select(.kind == "selftest_gate") | .summary' \
        /tmp/production-selftest.out > /tmp/selftest-gate-rows

      if ! validate_selftest_gate_rows /tmp/selftest-gate-rows; then
        echo 'unexpected selftest gate rows:' >&2
        cat /tmp/selftest-gate-rows >&2
        exit 1
      fi

      cp /tmp/selftest-gate-rows /tmp/duplicate-rows
      ${pkgs.coreutils}/bin/head -n 1 /tmp/selftest-gate-rows >> /tmp/duplicate-rows
      if validate_selftest_gate_rows /tmp/duplicate-rows; then
        echo 'selftest evidence accepted a duplicate gate row'
        exit 1
      fi

      ${pkgs.sed}/bin/sed \
        '0,/live-fingerprint=blake3:[0-9a-f]\{64\}/s//live-fingerprint=blake3:0/' \
        /tmp/selftest-gate-rows > /tmp/short-digest-rows
      if validate_selftest_gate_rows /tmp/short-digest-rows; then
        echo 'selftest evidence accepted a short fingerprint digest'
        exit 1
      fi

      cp /tmp/selftest-gate-rows /tmp/non-pass-rows
      echo 'gate=gate:extra status=FAIL runner=qemu corpus=0 runs-per-entry=5 qemu=crucible-hash:0000000000000000000000000000000000000000000000000000000000000000 live-icount=1 live-fingerprint=blake3:0000000000000000000000000000000000000000000000000000000000000000' \
        >> /tmp/non-pass-rows
      if validate_selftest_gate_rows /tmp/non-pass-rows; then
        echo 'selftest evidence accepted an extra non-PASS gate row'
        exit 1
      fi

      cat /tmp/production-selftest.out

      ${pkgs.util-linux}/bin/umount /tmp/attempts
      trap - EXIT HUP INT TERM
    '';
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase5-cli-selftest";
    version = "0";
    src = null;

    buildDeps = [pkgs.coreutils sourceChecks vmTest];

    ATTR_PATH = attrPath;
    DEPENDENCY_COUNT = toString (builtins.length dependencies);
    DEPENDENCY_PATHS = builtins.concatStringsSep ":" dependencies;

    phases = [
      {
        name = "write-result";
        script = ''
          set -eu
          mkdir -p "$out"
          cp "${vmTest}/serial.log" "$out/vm-serial.log"
          cat > "$out/result" <<'RESULT'
          PASS
          check=$ATTR_PATH
          status=complete
          evidence_scope=packaged-production-cli-live-qemu-vm
          component=crucible-cli
          selftest=production-process-three-live-qemu-gates
          guest_kernel=unmodified-stock-linux
          corpus_manifest=true
          dependencies=$DEPENDENCY_COUNT
          RESULT
        '';
      }
    ];
  }
