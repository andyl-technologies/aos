{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase5.cliSearchFuzzWorkflow",
  dependencies ? [],
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
  networkInitramfs = import ./phase2-qemu-live-network-io-guest.nix {inherit pkgs;};
  fuzzGuest = import ./phase5-cli-fuzz-guest.nix {inherit pkgs;};
  liveFixtures = pkgs.mkDerivation {
    pname = "crucible-phase5-cli-search-fuzz-live-fixtures";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    src = crucibleSrc;
    buildDeps = [pkgs.coreutils pkgs.pkg-config pkgs.rust pkgs.sed pkgs.sqlite];
    runtimeDeps = [pkgs.sqlite];

    phases = [
      {
        name = "unpack";
        script = ''
          set -eu
          cp -R "$src" source
          chmod -R u+w source
          cd source
        '';
      }
      {
        name = "configure";
        script = ''
          set -eu
          export CARGO_HOME="$TMPDIR/cargo"
          export CARGO_TARGET_DIR="$TMPDIR/phase5-live-fixtures-target"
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
        name = "materialize-live-fixtures";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          cd crates
          cargo test --frozen --offline -p crucible-engine \
            --example phase5_live_asset_fixture -- --test-threads=1
          cargo run --frozen --offline -p crucible-engine \
            --example phase5_live_asset_fixture -- \
            ${pkgs.linux-crucible}/boot/vmlinuz-${pkgs.linux-crucible.version} \
            ${fuzzGuest}/fuzz-guest.elf \
            ${pkgs.crucible-fixtures}/share/crucible/fixtures/root/aos-minimal-root.ext4 \
            ${networkInitramfs}/initrd.img \
            "$out"
        '';
      }
    ];
  };
  searchFixture = "${liveFixtures}/search.scenario.toml";
  fuzzFixture = "${liveFixtures}/fuzz.family.toml";

  sourceChecks = pkgs.mkDerivation {
    pname = "crucible-phase5-cli-search-fuzz-source-checks";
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

    phases = [
      {
        name = "unpack";
        script = ''
          set -eu
          cp -R "$src" source
          chmod -R u+w source
          cd source
        '';
      }
      {
        name = "configure";
        script = ''
          set -eu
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
        name = "run-cli-search-fuzz-workflow";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          cd crates
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-search-fuzz-workflow-target" \
            -p crucible-cli \
            cli_search_fuzz \
            -- --test-threads=1
          if ! cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-search-fuzz-workflow-target" \
            -p crucible-cli \
            --features test-double \
            cli_exit_machine_readable_search_fuzz_jsonl_reports_final_outcome \
            -- --test-threads=1 \
            > "$TMPDIR/machine-readable-search-fuzz-test.log" 2>&1; then
            cat "$TMPDIR/machine-readable-search-fuzz-test.log"
            exit 1
          fi
          named_test_count="$(
            sed -n \
              '/^test cli_exit_machine_readable_search_fuzz_jsonl_reports_final_outcome \.\.\. ok$/p' \
              "$TMPDIR/machine-readable-search-fuzz-test.log" \
              | wc -l
          )"
          if [ "$named_test_count" -ne 1 ]; then
            cat "$TMPDIR/machine-readable-search-fuzz-test.log"
            exit 1
          fi
        '';
      }
      {
        name = "write-result";
        script = ''
          set -eu
          mkdir -p "$out"
          touch "$out/passed"
        '';
      }
    ];
  };

  deployment = builtins.toFile "search-fuzz-packaged-executor.toml" ''
    schema = "crucible.campaign-packaged-executor"
    version = 2
    cgroup_root = "/sys/fs/cgroup/crucible"
    run_root = "/tmp/attempts/run"
    attempt_namespace = "cli-search-fuzz"
    first_project_id = 33000
    project_id_count = 1
    child_user_id = 65534
    child_group_id = 65534
    maximum_tasks = 64
    maximum_inodes = 4096
    finish_timeout_ms = 15000
    maximum_slots = 1
    maximum_vcpus = 2
    maximum_resident_bytes = 2147483648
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
    name = "crucible-phase5-cli-search-fuzz-live-qemu";
    memory = 4096;
    rootfsDeps = [
      deployment
      liveFixtures
      fuzzGuest
      networkInitramfs
      pkgs.coreutils
      pkgs.crucible
      pkgs.e2fsprogs
      pkgs.grep
      pkgs.sed
      pkgs.util-linux
    ];
    testScript = ''
      set -eu

      cleanup_attempt_mount() {
        status="$?"
        if [ "$status" -ne 0 ]; then
          for log in \
            /tmp/production-search.jsonl \
            /tmp/production-search.stderr \
            /tmp/production-fuzz.jsonl; do
            if [ -f "$log" ]; then
              echo "==> Tail of $log"
              ${pkgs.coreutils}/bin/tail -c 16384 "$log"
            fi
          done
        fi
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
      mkdir -m 700 /tmp/attempts/run /tmp/run-state
      install -m 600 ${deployment} /tmp/executor.toml

      export CRUCIBLE_CAMPAIGN_DEPLOYMENT=/tmp/executor.toml

      mkdir -p \
        "/tmp/crucible-cli-search-artifacts" \
        "/tmp/crucible-cli-search-store" \
        "/tmp/crucible-cli-fuzz-artifacts" \
        "/tmp/crucible-cli-fuzz-store" \
        "/tmp/crucible-cli-fuzz-corpus"
      CRUCIBLE_INITRD="${networkInitramfs}/initrd.img" \
        CRUCIBLE_RUN_STATE_ROOT="/tmp/crucible-cli-search-state" \
        "${pkgs.crucible}/bin/crucible" \
        --backend qemu \
        --seed 42 \
        --format jsonl \
        --artifact-dir "/tmp/crucible-cli-search-artifacts" \
        --store "/tmp/crucible-cli-search-store" \
        search \
        ${searchFixture} \
        --max-states 2 \
        --max-virtual-time 1500ms \
        --max-quanta 16 \
        --on-violation collect \
        > "/tmp/production-search.jsonl" \
        2> "/tmp/production-search.stderr"
      CRUCIBLE_KERNEL="${fuzzGuest}/fuzz-guest.elf" \
        CRUCIBLE_INITRD="${networkInitramfs}/initrd.img" \
        CRUCIBLE_RUN_STATE_ROOT="/tmp/crucible-cli-fuzz-state" \
        "${pkgs.crucible}/bin/crucible" \
        --backend qemu \
        --seed 42 \
        --format jsonl \
        --artifact-dir "/tmp/crucible-cli-fuzz-artifacts" \
        --store "/tmp/crucible-cli-fuzz-store" \
        fuzz \
        ${fuzzFixture} \
        --runs 1 \
        --max-virtual-time 51000000ticks \
        --max-quanta 1024 \
        --corpus "/tmp/crucible-cli-fuzz-corpus" \
        > "/tmp/production-fuzz.jsonl"

      test -n "$(
        sed -n \
          '/"kind":"search_campaign_execution".*observations=2 branch_requests=[1-9][0-9]*.*backend=live"/p' \
          "/tmp/production-search.jsonl"
      )"
      test -n "$(
        sed -n \
          '/"kind":"search_campaign_branch".*maximum_attempts=[1-9][0-9]* backend=live"/p' \
          "/tmp/production-search.jsonl"
      )"
      test -n "$(
        sed -n \
          '/"kind":"live_backend_execution".*"operation=search-campaign/p' \
          "/tmp/production-search.jsonl"
      )"
      test -n "$(
        sed -n \
          '/"kind":"final_outcome".*"subcommand=search status=passed exit_code=0/p' \
          "/tmp/production-search.jsonl"
      )"
      test -n "$(
        sed -n \
          '/"kind":"fuzz_coverage_feedback".*blocks=[1-9][0-9]*/p' \
          "/tmp/production-fuzz.jsonl"
      )"
      test -n "$(
        sed -n \
          '/"kind":"fuzz_campaign_execution".*branch_requests=[1-9][0-9]* override_observations=[1-9][0-9]*/p' \
          "/tmp/production-fuzz.jsonl"
      )"
      test -n "$(
        sed -n \
          '/retained_entries=[1-9][0-9]*.*replay_oracle_validations=[1-9][0-9]*.*generated_mutants=[1-9][0-9]*.*store_puts=[1-9][0-9]*/p' \
          "/tmp/production-fuzz.jsonl"
      )"
      test -n "$(
        sed -n \
          '/"kind":"live_backend_execution".*"operation=fuzz-live-campaign/p' \
          "/tmp/production-fuzz.jsonl"
      )"
      test -n "$(
        sed -n \
          '/"kind":"final_outcome".*"subcommand=fuzz status=passed exit_code=0/p' \
          "/tmp/production-fuzz.jsonl"
      )"

      cat /tmp/production-search.jsonl
      cat /tmp/production-fuzz.jsonl
      ${pkgs.util-linux}/bin/umount /tmp/attempts
      trap - EXIT HUP INT TERM
    '';
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase5-cli-search-fuzz-workflow";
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
          contract=search-fuzz-workflow-complete
          process_search_fuzz=production-qemu-jsonl-final-outcome
          state_space=live-qemu-frontier-branch-realization
          fuzz_feedback=live-qemu-basic-block-coverage
          machine_readable_named_tests=1
          dependencies=$DEPENDENCY_COUNT
          RESULT
        '';
      }
    ];
  }
