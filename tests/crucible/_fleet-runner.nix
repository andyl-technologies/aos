# tests/crucible/_fleet-runner.nix — the shared Crucible VM/fleet check substrate.
#
# `gate:e2e-determinism` is wired as an AOS VM/fleet check that builds the
# *entire* Crucible closure hermetically and runs the representative multi-VM,
# fault-injected scenario end to end. This file is the reusable runner behind
# that check (and behind the real-VM performance checks that ride the same
# substrate): it assembles the whole Crucible closure — the patched QEMU
# (`qemu-crucible`), its co-packaged plugin (`crucible-qemu-plugin`), the
# `crucible` CLI, the stock fixture kernel (`linux-crucible`), and the
# root-image fixtures (`crucible-fixtures`) — inside a Firecracker VM with
# cgroup2 and ext4 prjquota guarded host authority, then executes the built
# `crucible` CLI binary running nested QEMU guests under TCG-only `sim` mode.
#
# The emitted `$out/result` records `tcg_only=true` for the nested Crucible
# guests (Crucible determinism forbids KVM inside the simulated guests).
#
# The runner is parameterized so a performance-measurement check reuses the exact
# same hermetic-closure + TCG-only substrate and supplies only its own CLI
# invocation and result lines:
#
#   mkCrucibleFleetCheck {
#     name;                 # fleet check attr name, e.g. "crucible-e2e-determinism"
#     checkPath ? ...;      # result identity when the canonical check lives
#                           #   outside checks.fleet and is aliased there.
#     runPhaseScript;       # bash executed with the whole closure on-hand; the
#                           #   built CLI is $CRUCIBLE/bin/crucible and the closure
#                           #   members are exported as env vars (see below).
#     extraClosure ? [];    # additional AOS packages pulled into the hermetic
#                           #   closure beyond crucible + kernel + fixtures.
#     gateResults ? [];     # phase7 gate result directories to assert `PASS` on.
#     resultLines ? [];     # extra `key=value` lines appended to $out/result.
#   }
#
# The `runPhaseScript` runs with these environment variables bound to the built
# store paths of the closure members:
#
#   CRUCIBLE           the crucible CLI package output ($CRUCIBLE/bin/crucible)
#   CRUCIBLE_QEMU      the patched qemu-crucible binary
#   CRUCIBLE_PLUGIN    the crucible-qemu-plugin cdylib
#   LINUX_CRUCIBLE     the stock fixture guest kernel package output
#   CRUCIBLE_FIXTURES  the root-image fixtures package output
#   FLEET_WORKDIR      a writable scratch directory (under $TMPDIR)
#   CRUCIBLE_SCRATCH   alias of FLEET_WORKDIR; a writable scratch directory a
#                      caller can redirect CLI stdout/stderr into for parsing
#   FLEET_STORE        a writable content-addressed store root for the CLI
#   FLEET_ARTIFACTS    a writable reproduction-artifact directory for the CLI
#   CRUCIBLE_RUN_STATE_ROOT
#                      writable durable process-recovery state for live QEMU
#
# Discovery note: the CLI resolves `qemu-crucible` + plugin through the
# compile-time `CRUCIBLE_AOS_QEMU` / `CRUCIBLE_AOS_PLUGIN` hints baked into
# `pkgs.crucible`; exporting `CRUCIBLE_QEMU` / `CRUCIBLE_PLUGIN` here lets a
# caller pin them explicitly and documents the matched pair in the closure.
{
  pkgs,
  lib,
  testing ? import ../../lib/testing {inherit pkgs lib;},
}: let
  crucible = pkgs.crucible;
  qemuCrucible = pkgs.qemu-crucible;
  cruciblePlugin = pkgs.crucible-qemu-plugin;
  linuxCrucible = pkgs.linux-crucible;
  crucibleFixtures = pkgs.crucible-fixtures;
  e2eNativeRunnerPackage = pkgs.writeTextFile {
    name = "crucible-e2e-determinism-native-runner";
    text = builtins.readFile ./_e2e-determinism-native-runner.sh;
    destination = "/share/crucible/e2e-determinism-native-runner.sh";
  };
  e2eNativeRunner = "${e2eNativeRunnerPackage}/share/crucible/e2e-determinism-native-runner.sh";

  qemuBinary = "${qemuCrucible}/bin/qemu-system-x86_64";
  pluginLibrary = "${cruciblePlugin}/lib/libcrucible_qemu_plugin.so";
  kernelImage = "${linuxCrucible}/boot/vmlinuz-${linuxCrucible.version}";
  rootImage = "${crucibleFixtures}/share/crucible/fixtures/root/aos-minimal-root.ext4";

  mkCrucibleFleetCheck = {
    name,
    runPhaseScript,
    checkPath ? "checks.fleet.${name}",
    extraClosure ? [],
    gateResults ? [],
    resultLines ? [],
    memory ? 4096,
    headlessVcpuCount ? 4,
    extraWritableMiB ? 12288,
    ...
  }: let
    extraResultText =
      lib.concatMapStrings (line: "            ${line}\n") resultLines;
    gateAssertions =
      lib.concatMapStrings (
        gate: ''
          grep -q '^PASS$' "${gate}/result"
        ''
      )
      gateResults;
    deployment = builtins.toFile "${name}-packaged-executor.toml" ''
      schema = "crucible.campaign-packaged-executor"
      version = 2
      cgroup_root = "/sys/fs/cgroup/crucible"
      run_root = "/tmp/attempts/run"
      attempt_namespace = "${name}"
      first_project_id = 34000
      project_id_count = 1
      child_user_id = 65534
      child_group_id = 65534
      maximum_tasks = 256
      maximum_inodes = 16384
      finish_timeout_ms = 30000
      maximum_slots = 1
      maximum_vcpus = 4
      maximum_resident_bytes = 2684354560
      maximum_disk_bytes = 4294967296
      maximum_execution_quanta = 500000
      maximum_checkpoint_bytes = 2147483648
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
    runtimeInputs = [
      pkgs.bash
      pkgs.coreutils
      pkgs.diffutils
      pkgs.e2fsprogs
      pkgs.grep
      pkgs.sed
      pkgs.util-linux
    ];
    runtimeClosures =
      [
        crucible
        qemuCrucible
        cruciblePlugin
        linuxCrucible
        crucibleFixtures
        e2eNativeRunnerPackage
        deployment
      ]
      ++ extraClosure;
    runtimeEnvironment = {
      CRUCIBLE = crucible;
      CRUCIBLE_QEMU = qemuBinary;
      CRUCIBLE_PLUGIN = pluginLibrary;
      CRUCIBLE_KERNEL = kernelImage;
      CRUCIBLE_ROOT_IMAGE = rootImage;
      CRUCIBLE_KERNEL_CMDLINE = "${linuxCrucible.passthru.crucibleFixtureKernelCmdline} init=/init";
      LINUX_CRUCIBLE = linuxCrucible;
      CRUCIBLE_FIXTURES = crucibleFixtures;
      CRUCIBLE_E2E_NATIVE_RUNNER = e2eNativeRunner;
    };
    vmTest = testing.mkVMTest {
      name = "${name}-live-qemu";
      inherit memory headlessVcpuCount extraWritableMiB;
      rootfsDeps = runtimeInputs ++ runtimeClosures;
      testScript = ''
        set -eu

        # Back /tmp with the sized ext4 rootfs rather than RAM tmpfs so
        # prjquota images and I/O pressure files do not exhaust guest memory.
        ${pkgs.util-linux}/bin/mount -o remount,rw /
        ${pkgs.util-linux}/bin/mount --bind /var/tmp /tmp
        chmod 1777 /tmp

        cleanup_attempt_mount() {
          ${pkgs.util-linux}/bin/umount /tmp/attempts > /dev/null 2>&1 || true
        }
        trap cleanup_attempt_mount EXIT HUP INT TERM

        mkdir -p /sys/fs/cgroup
        ${pkgs.util-linux}/bin/mount -t cgroup2 none /sys/fs/cgroup
        echo '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
        mkdir /sys/fs/cgroup/crucible
        echo '+cpu +memory +pids' > /sys/fs/cgroup/crucible/cgroup.subtree_control

        truncate -s 6G /tmp/attempts.img
        ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -F -O quota,project \
          -E quotatype=prjquota /tmp/attempts.img
        mkdir /tmp/attempts
        ${pkgs.util-linux}/bin/mount -o loop,prjquota \
          /tmp/attempts.img /tmp/attempts
        mkdir -m 700 /tmp/attempts/run
        install -m 600 ${deployment} /tmp/executor.toml
        export CRUCIBLE_CAMPAIGN_DEPLOYMENT=/tmp/executor.toml

        export TMPDIR=/tmp
        ${lib.concatStringsSep "\n" (lib.mapAttrsToList (envName: value: "export ${envName}=${lib.escapeShellArg (toString value)}") runtimeEnvironment)}

        FLEET_WORKDIR="$TMPDIR/crucible-fleet-workdir"
        CRUCIBLE_SCRATCH="$FLEET_WORKDIR"
        FLEET_STORE="$FLEET_WORKDIR/store"
        FLEET_ARTIFACTS="$FLEET_WORKDIR/artifacts"
        CRUCIBLE_RUN_STATE_ROOT="$FLEET_WORKDIR/run-state"
        mkdir -p "$FLEET_STORE" "$FLEET_ARTIFACTS" "$CRUCIBLE_RUN_STATE_ROOT"
        export FLEET_WORKDIR CRUCIBLE_SCRATCH FLEET_STORE FLEET_ARTIFACTS CRUCIBLE_RUN_STATE_ROOT

        test -x "$CRUCIBLE/bin/crucible"
        test -x "$CRUCIBLE_QEMU"
        test -e "$CRUCIBLE_PLUGIN"
        test -e "$CRUCIBLE_KERNEL"
        test -e "$CRUCIBLE_ROOT_IMAGE"
        test -e "$LINUX_CRUCIBLE"
        test -e "$CRUCIBLE_FIXTURES"
        test -f "$CRUCIBLE_E2E_NATIVE_RUNNER"

        ${runPhaseScript}

        ${pkgs.util-linux}/bin/umount /tmp/attempts
        trap - EXIT HUP INT TERM
      '';
    };
  in
    pkgs.mkDerivation {
      pname = name;
      version = "0";
      src = null;

      buildDeps = [pkgs.coreutils pkgs.grep vmTest] ++ gateResults;

      phases = [
        {
          name = "write-result";
          script = ''
            set -eu
            ${gateAssertions}
            mkdir -p "$out"
            cp "${vmTest}/serial.log" "$out/vm-serial.log"
            cat > "$out/result" <<RESULT
            PASS
            check=${checkPath}
            fleet_check_surface=checks.fleet.${name}
            vm_runner=tcg-only
            tcg_only=true
            hermetic_closure=crucible,qemu-crucible,crucible-qemu-plugin,linux-crucible,crucible-fixtures
            crucible_cli=${crucible}/bin/crucible
            qemu_crucible=${qemuBinary}
            crucible_plugin=${pluginLibrary}
            linux_crucible=${linuxCrucible}
            crucible_fixtures=${crucibleFixtures}
            ${extraResultText}RESULT
          '';
        }
      ];
    };
in {
  inherit mkCrucibleFleetCheck e2eNativeRunner;
}
