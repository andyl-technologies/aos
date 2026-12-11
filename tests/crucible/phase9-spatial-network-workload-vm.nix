# Runs a live two-node QEMU VM workload proving application-layer packet pacing
# and 2-class priority queueing over a 3D spatial fault_signal degraded link
# topology with hot-fork determinism against a cold reference and clear control.
{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase9.spatialNetworkWorkloadVm",
  testing ? import ../../lib/testing {inherit pkgs lib;},
}: let
  source = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
  guest = import ./_spatial-pacing-guest.nix {inherit pkgs;};
  flight = pkgs.mkDerivation {
    pname = "crucible-spatial-network-workload-flight";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    src = source;
    buildDeps = [
      pkgs.coreutils
      pkgs.jq
      pkgs.openssl
      pkgs.pkg-config
      pkgs.protobuf
      pkgs.rust
      pkgs.sed
      pkgs.sqlite
    ];
    runtimeDeps = [pkgs.openssl pkgs.sqlite];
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
        name = "build";
        script = ''
          set -eu
          export CARGO_HOME="$TMPDIR/cargo"
          mkdir -p "$CARGO_HOME" .cargo
          sed "s|@vendor@|${cargoDeps}|g" \
            "${cargoDeps}/.cargo/config.toml" > .cargo/config.toml
          cargo test --frozen --offline --release --no-run \
            --message-format=json-render-diagnostics \
            --manifest-path crates/Cargo.toml \
            --target-dir "$TMPDIR/target" \
            -p crucible-daemon --test spatial_network_workload_vm > "$TMPDIR/messages.jsonl"
          binary=$(jq -r \
            'select(.reason == "compiler-artifact" and .target.name == "spatial_network_workload_vm" and .profile.test == true and .executable != null) | .executable' \
            "$TMPDIR/messages.jsonl")
          test -f "$binary"
          mkdir -p "$out/bin"
          cp "$binary" "$out/bin/crucible-spatial-network-workload-flight"
        '';
      }
    ];
  };
  cgroupRoot = "/sys/fs/cgroup/crucible";
  resultPath = "/tmp/spatial-network-workload-result";
  runtimeScript = ''
    set -eu
    cleanup_attempt_mount() {
      ${pkgs.util-linux}/bin/umount /tmp/attempts > /dev/null 2>&1 || true
    }
    trap cleanup_attempt_mount EXIT HUP INT TERM

    for option in CFS_BANDWIDTH QUOTA QFMT_V2 QUOTACTL; do
      ${pkgs.grep}/bin/grep -Fxq "CONFIG_$option=y" ${pkgs.linux}/boot/config-*
    done
    mkdir -p /sys/fs/cgroup
    ${pkgs.util-linux}/bin/mount -t cgroup2 none /sys/fs/cgroup
    echo '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
    mkdir ${cgroupRoot}
    echo '+cpu +memory +pids' > ${cgroupRoot}/cgroup.subtree_control

    lanes="template-source hot-fork-iter-1 hot-fork-iter-2 hot-fork-iter-3 hot-fork-iter-4 clear-link-control cold-reference"
    for lane in $lanes; do
      mkdir "${cgroupRoot}/$lane"
      echo '+cpu +memory +pids' \
        > "${cgroupRoot}/$lane/cgroup.subtree_control"
    done

    truncate -s 8G /tmp/attempts.img
    ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -F -O quota,project \
      -E quotatype=prjquota /tmp/attempts.img
    mkdir /tmp/attempts
    ${pkgs.util-linux}/bin/mount -o loop,prjquota /tmp/attempts.img /tmp/attempts
    mkdir -m 700 /tmp/attempts/run /tmp/run-state /tmp/artifacts
    for lane in $lanes; do
      mkdir -m 700 "/tmp/attempts/run/$lane"
    done

    for kernel in ${pkgs.linux}/boot/vmlinuz-*; do
      export CRUCIBLE_SPATIAL_WORKLOAD_KERNEL="$kernel"
    done
    export CRUCIBLE_SPATIAL_WORKLOAD_QEMU=${pkgs.qemu-crucible}/bin/qemu-system-x86_64
    export CRUCIBLE_SPATIAL_WORKLOAD_PLUGIN=${pkgs.crucible-qemu-plugin}/lib/libcrucible_qemu_plugin.so
    export CRUCIBLE_SPATIAL_WORKLOAD_INITRD=${guest}/initrd.img
    export CRUCIBLE_SPATIAL_WORKLOAD_ROOT=${guest}/empty-root.raw
    export CRUCIBLE_SPATIAL_WORKLOAD_ARTIFACTS=/tmp/artifacts
    export CRUCIBLE_SPATIAL_WORKLOAD_CGROUP=${cgroupRoot}
    export CRUCIBLE_SPATIAL_WORKLOAD_STORAGE=/tmp/attempts/run
    export CRUCIBLE_SPATIAL_WORKLOAD_RUN_STATE=/tmp/run-state
    export CRUCIBLE_SPATIAL_WORKLOAD_UID=65534
    export CRUCIBLE_SPATIAL_WORKLOAD_GID=65534

    run_case() {
      name="$1"
      log="/tmp/$name.log"
      if listing=$(${flight}/bin/crucible-spatial-network-workload-flight \
        --ignored --exact "$name" --list 2>&1); then
        :
      else
        printf '%s\n' "$listing" >&2
        exit 1
      fi
      count=$(printf '%s\n' "$listing" \
        | ${pkgs.grep}/bin/grep -Fxc "$name: test" || true)
      if [ "$count" -ne 1 ]; then
        printf '%s\n' "$listing" >&2
        echo "expected exactly one ignored integration test named $name, found $count" >&2
        exit 1
      fi

      if ! ${pkgs.coreutils}/bin/timeout -k 30 1800 \
        ${flight}/bin/crucible-spatial-network-workload-flight \
        --ignored --exact "$name" --nocapture > "$log" 2>&1; then
        cat "$log"
        ${pkgs.util-linux}/bin/dmesg | tail -n 60
        exit 1
      fi
      cat "$log"
      summary_count=$(${pkgs.grep}/bin/grep -Ec \
        '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(\.[0-9]+)?s$' \
        "$log" || true)
      [ "$summary_count" -eq 1 ]
    }

    # Libtest attaches a test's first printed marker to its status prefix.
    require_case_marker() {
      case_name="$1"
      marker="$2"
      case_log="/tmp/$case_name.log"
      standalone_count=$(${pkgs.grep}/bin/grep -Fxc "$marker" "$case_log" || true)
      prefixed_count=$(${pkgs.grep}/bin/grep -Fxc \
        "test $case_name ... $marker" "$case_log" || true)
      if [ "$((standalone_count + prefixed_count))" -ne 1 ]; then
        echo "expected one exact marker for $case_name: $marker" >&2
        return 1
      fi
    }

    workload_case=spatial_network_pacing_hot_fork_determinism
    run_case "$workload_case"
    for evidence in \
      'spatial_network_fault_signal_active=true' \
      'spatial_network_qos_priority_preserved=true' \
      'spatial_network_hot_fork_identical=true' \
      'spatial_network_cold_reference_identical=true'; do
      require_case_marker "$workload_case" "$evidence"
    done

    printf '%s\n' \
      'PASS' \
      'gate=gate:spatial-network-workload' \
      'topology=two-node-sat-tx-ground-rx' \
      'spatial_artifacts=regular-grid-loss,regular-grid-attenuation' \
      'hot_fork_iterations=4' \
      'spatial_network_fault_signal_active=true' \
      'spatial_network_qos_priority_preserved=true' \
      'spatial_network_hot_fork_identical=true' \
      'spatial_network_cold_reference_identical=true' \
      'check=${attrPath}' \
      > ${resultPath}
    cat ${resultPath}
    ${pkgs.util-linux}/bin/umount /tmp/attempts
    trap - EXIT HUP INT TERM
  '';
in
  testing.mkVMTest {
    name = "crucible-spatial-network-workload";
    memory = 8192;
    headlessVcpuCount = 6;
    rootfsDeps = [
      flight
      guest
      pkgs.qemu-crucible
      pkgs.crucible-qemu-plugin
      pkgs.linux
      pkgs.e2fsprogs
      pkgs.coreutils
      pkgs.util-linux
      pkgs.grep
    ];
    testScript = runtimeScript;
  }
