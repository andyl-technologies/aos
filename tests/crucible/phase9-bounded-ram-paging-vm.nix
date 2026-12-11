# Verifies live 2-node QEMU bounded-RAM paging, MADV_DONTNEED eviction,
# page-granular BLAKE3-256 deduplication, and bit-identical fingerprints vs an
# unpaged baseline run.
{
  pkgs,
  lib,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase9.boundedRamPagingVm",
  testing ? import ../../lib/testing {inherit pkgs lib;},
}: let
  source = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
  guest = import ./phase2-qemu-live-network-io-guest.nix {inherit pkgs;};
  flight = pkgs.mkDerivation {
    pname = "crucible-bounded-ram-paging-flight";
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
            -p crucible-daemon --test bounded_ram_paging_vm > "$TMPDIR/messages.jsonl"
          binary=$(jq -r \
            'select(.reason == "compiler-artifact" and .target.name == "bounded_ram_paging_vm" and .profile.test == true and .executable != null) | .executable' \
            "$TMPDIR/messages.jsonl")
          test -f "$binary"
          mkdir -p "$out/bin"
          cp "$binary" "$out/bin/crucible-bounded-ram-paging-flight"
          truncate -s 1M "$out/root.raw"
        '';
      }
    ];
  };
  cgroupRoot = "/sys/fs/cgroup/crucible";
  resultPath = "/tmp/bounded-ram-paging-result";
  runtimeScript = ''
    set -eu
    cleanup_attempt_mount() {
      ${pkgs.util-linux}/bin/umount /tmp/attempts > /dev/null 2>&1 || true
    }
    trap cleanup_attempt_mount EXIT HUP INT TERM

    # Place attempt storage, exact checkpoints, backing files, and the on-disk
    # page-granular RAM store on the writable ext4 rootfs rather than tmpfs.
    ${pkgs.util-linux}/bin/mount -o remount,rw /
    ${pkgs.util-linux}/bin/mount --bind /var/tmp /tmp
    chmod 1777 /tmp

    for option in CFS_BANDWIDTH QUOTA QFMT_V2 QUOTACTL; do
      ${pkgs.grep}/bin/grep -Fxq "CONFIG_$option=y" ${pkgs.linux}/boot/config-*
    done

    mkdir -p /sys/fs/cgroup
    ${pkgs.util-linux}/bin/mount -t cgroup2 none /sys/fs/cgroup
    echo '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
    mkdir ${cgroupRoot}
    echo '+cpu +memory +pids' > ${cgroupRoot}/cgroup.subtree_control
    for lane in admission-rejected baseline paged; do
      mkdir "${cgroupRoot}/$lane"
      echo '+cpu +memory +pids' \
        > "${cgroupRoot}/$lane/cgroup.subtree_control"
    done

    truncate -s 4G /tmp/attempts.img
    ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -F -O quota,project \
      -E quotatype=prjquota /tmp/attempts.img
    mkdir /tmp/attempts
    ${pkgs.util-linux}/bin/mount -o loop,prjquota /tmp/attempts.img /tmp/attempts
    mkdir -m 700 /tmp/attempts/run /tmp/run-state /tmp/ram-page-store
    for lane in admission-rejected baseline paged; do
      mkdir -m 700 "/tmp/attempts/run/$lane"
    done

    for kernel in ${pkgs.linux}/boot/vmlinuz-*; do
      export CRUCIBLE_BOUNDED_RAM_KERNEL="$kernel"
    done
    export CRUCIBLE_BOUNDED_RAM_QEMU=${pkgs.qemu-crucible}/bin/qemu-system-x86_64
    export CRUCIBLE_BOUNDED_RAM_PLUGIN=${pkgs.crucible-qemu-plugin}/lib/libcrucible_qemu_plugin.so
    export CRUCIBLE_BOUNDED_RAM_ROOT=${flight}/root.raw
    export CRUCIBLE_BOUNDED_RAM_INITRD=${guest}/initrd.img
    export CRUCIBLE_BOUNDED_RAM_CGROUP=${cgroupRoot}
    export CRUCIBLE_BOUNDED_RAM_STORAGE=/tmp/attempts/run
    export CRUCIBLE_BOUNDED_RAM_RUN_STATE=/tmp/run-state
    export CRUCIBLE_BOUNDED_RAM_PAGE_STORE=/tmp/ram-page-store
    export CRUCIBLE_BOUNDED_RAM_FORMAL_TRACE=/tmp/live-ram-paging.ndjson
    export CRUCIBLE_BOUNDED_RAM_UID=65534
    export CRUCIBLE_BOUNDED_RAM_GID=65534

    run_case() {
      name="$1"
      log="/tmp/$name.log"
      if listing=$(${flight}/bin/crucible-bounded-ram-paging-flight \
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
        echo "expected exactly one integration test named $name, found $count" >&2
        exit 1
      fi

      if ! ${pkgs.coreutils}/bin/timeout -k 30 900 \
        ${flight}/bin/crucible-bounded-ram-paging-flight \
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

    case_name=live_two_node_bounded_ram_paging_matches_unpaged_baseline
    run_case "$case_name"
    for evidence in \
      'bounded_ram_budget_enforced=true' \
      'bounded_ram_eviction_and_restore_exercised=true' \
      'bounded_ram_store_dedup_verified=true' \
      'bounded_ram_bit_identical_to_unpaged=true'; do
      require_case_marker "$case_name" "$evidence"
    done

    # verify-formal-ram-paging: validate the live 2-node bounded-RAM-paging
    # NDJSON trace against the proven Lean 4 `ram-paging` oracle (plus
    # fail-closed negative controls for unbacked eviction, eviction while
    # running, and shared MemoryBudget permit overshoot).
    ${pkgs.python3}/bin/python3 - \
      /tmp/live-ram-paging.ndjson \
      ${crucibleModel}/bin/crucible-model <<'PY'
    import json
    import subprocess
    import sys
    from pathlib import Path

    trace_path = Path(sys.argv[1])
    model_bin = sys.argv[2]

    def run_check_trace(ndjson_text):
        return subprocess.run(
            [model_bin, "check-trace", "ram-paging"],
            input=ndjson_text,
            text=True,
            capture_output=True,
            check=False,
        )

    def encode_ndjson(events):
        return "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"

    # 1. Positive trace captured directly from the live 2-node paged QEMU run.
    live_ndjson = trace_path.read_text()
    live_events = [json.loads(line) for line in live_ndjson.splitlines() if line.strip()]
    kinds = {ev.get("kind") for ev in live_events}
    assert "ram_paging_pass" in kinds, f"missing ram_paging_pass in live trace: {kinds}"
    assert "memory_budget_delta" in kinds, f"missing memory_budget_delta in live trace: {kinds}"

    pos_proc = run_check_trace(live_ndjson)
    assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
    pos_verdict = json.loads(pos_proc.stdout)
    assert pos_verdict["ok"] is True, pos_verdict

    # 2. Fail-closed negative control: unbacked eviction (backing_written=false).
    unbacked_eviction = [
        {
            "kind": "ram_paging_pass",
            "node_id": "node-a",
            "paused": True,
            "backing_written": False,
            "evicted_pages": 16,
            "resident_pages": 0,
        },
    ]
    unbacked_proc = run_check_trace(encode_ndjson(unbacked_eviction))
    assert unbacked_proc.returncode != 0, "unbacked eviction must fail closed"
    assert json.loads(unbacked_proc.stdout)["ok"] is False

    # 3. Fail-closed negative control: eviction while running (paused=false).
    running_eviction = [
        {
            "kind": "ram_paging_pass",
            "node_id": "node-a",
            "paused": False,
            "backing_written": True,
            "evicted_pages": 16,
            "resident_pages": 0,
        },
    ]
    running_proc = run_check_trace(encode_ndjson(running_eviction))
    assert running_proc.returncode != 0, "eviction while running must fail closed"
    assert json.loads(running_proc.stdout)["ok"] is False

    # 4. Fail-closed negative control: shared MemoryBudget permit overshoot.
    permit_overshoot = [
        {
            "kind": "memory_budget_delta",
            "node_id": "node-a",
            "used_permits": 335544321,
            "max_permits": 335544320,
        },
    ]
    overshoot_proc = run_check_trace(encode_ndjson(permit_overshoot))
    assert overshoot_proc.returncode != 0, "permit overshoot must fail closed"
    assert json.loads(overshoot_proc.stdout)["ok"] is False
    PY

    printf '%s\n' \
      'PASS' \
      'gate=gate:bounded-ram-paging' \
      'bounded_ram_budget_enforced=true' \
      'bounded_ram_eviction_and_restore_exercised=true' \
      'bounded_ram_store_dedup_verified=true' \
      'bounded_ram_bit_identical_to_unpaged=true' \
      'formal_ram_paging_trace_verified=true' \
      'formal_ram_paging_negative_controls_failed_closed=true' \
      'check=${attrPath}' \
      > ${resultPath}
    cat ${resultPath}
    ${pkgs.util-linux}/bin/umount /tmp/attempts
    trap - EXIT HUP INT TERM
  '';
in
  testing.mkVMTest {
    name = "crucible-bounded-ram-paging";
    memory = 4096;
    headlessVcpuCount = 4;
    extraWritableMiB = 4096;
    rootfsDeps = [
      crucibleModel
      flight
      guest
      pkgs.qemu-crucible
      pkgs.crucible-qemu-plugin
      pkgs.linux
      pkgs.e2fsprogs
      pkgs.coreutils
      pkgs.util-linux
      pkgs.grep
      pkgs.python3
    ];
    testScript = runtimeScript;
  }
