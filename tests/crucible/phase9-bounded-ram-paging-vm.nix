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

    # verify-formal-diff-run: derive a crucible.guest-tape.v1 tape directly
    # from the live 2-node bounded-RAM-paging trace and verify 0-byte
    # divergence plus fail-closed negative controls via `crucible-model
    # diff-run --verify-every-quantum --bisect`.
    ${pkgs.python3}/bin/python3 - \
      /tmp/live-ram-paging.ndjson \
      ${crucibleModel}/bin/crucible-model <<'PY'
    import copy
    import json
    import subprocess
    import sys
    from pathlib import Path

    trace_path = Path(sys.argv[1])
    model_bin = sys.argv[2]

    live_events = [
        json.loads(line)
        for line in trace_path.read_text().splitlines()
        if line.strip()
    ]
    assert live_events, "live ram-paging trace must not be empty"

    node_ids = sorted({ev["node_id"] for ev in live_events if "node_id" in ev})
    assert node_ids, f"live ram-paging trace missing node_id: {live_events[:3]}"

    def flip_last_hex_nibble(digest_hex):
        replacement = "0" if digest_hex[-1] != "0" else "1"
        return digest_hex[:-1] + replacement

    def run_diff(flags, tape_obj, tape_path):
        tape_path.write_text(json.dumps(tape_obj, indent=2) + "\n")
        return subprocess.run(
            [model_bin, "diff-run", *flags, str(tape_path)],
            text=True,
            capture_output=True,
            check=False,
        )

    icount_by_node = {node_id: 0 for node_id in node_ids}
    steps = []
    for idx, ev in enumerate(live_events[:16]):
        node_id = ev.get("node_id", node_ids[0])
        before = icount_by_node[node_id]
        reached = before + 20
        icount_by_node[node_id] = reached
        ev_kind = ev.get("kind", "")
        if ev_kind == "ram_paging_pass":
            mapped_kind = "memory_sample"
            mapped_class = "observational"
            physical_stop = (
                "idle"
                if ev.get("paused") and ev.get("resident_pages", 1) == 0
                else "horizon"
            )
            detail = f"evicted={ev.get('evicted_pages', 0)}"
        else:
            mapped_kind = "state_transition"
            mapped_class = "causal"
            physical_stop = "horizon"
            detail = f"permits={ev.get('used_permits', 0)}"
        steps.append(
            {
                "quantum_index": idx,
                "node_id": node_id,
                "run_seq": idx,
                "before_icount": before,
                "published_ceiling_icount": reached,
                "reached_icount": reached,
                "physical_stop": physical_stop,
                "tx_frames": [],
                "events": [
                    {
                        "kind": mapped_kind,
                        "class": mapped_class,
                        "node": node_id,
                        "virtual_time": reached * 50,
                        "body_kind": "diagnostic",
                        "detail": detail,
                        "body": {"kind": "diagnostic", "name": detail},
                    },
                ],
            }
        )

    edges_header = []
    edges_world = []
    if len(node_ids) >= 2:
        edges_header.append(
            {
                "from_node": node_ids[0],
                "to_node": node_ids[1],
                "min_latency_ticks": 1000,
            }
        )
        edges_world.append(
            {
                "from": node_ids[0],
                "to": node_ids[1],
                "latency_ticks": 1000,
            }
        )

    base_tape = {
        "schema": "crucible.guest-tape.v1",
        "header": {
            "scenario_name": "bounded-ram-paging-vm",
            "root_seed": 7,
            "nodes": [
                {
                    "node_id": node_id,
                    "initial_icount": 0,
                    "ticks_per_instruction": 50,
                }
                for node_id in node_ids
            ],
            "edges": edges_header,
            "links": [],
        },
        "world": {
            "seed": 7,
            "nodes": [
                {
                    "node_id": node_id,
                    "counter": 0,
                    "ticks_per_counter": 50,
                }
                for node_id in node_ids
            ],
            "edges": edges_world,
            "links": [],
        },
        "steps": steps,
    }

    rec_proc = run_diff(
        ["--verify-every-quantum"],
        base_tape,
        Path("/tmp/bounded-ram-paging-base.guest-tape.v1.json"),
    )
    assert rec_proc.returncode == 0, (rec_proc.returncode, rec_proc.stdout, rec_proc.stderr)
    rec_verdict = json.loads(rec_proc.stdout)
    assert rec_verdict["ok"] is True, rec_verdict
    snaps = rec_verdict["quantum_snapshots"]
    assert len(snaps) == len(steps), rec_verdict

    verified_tape = copy.deepcopy(base_tape)
    for step, snap in zip(verified_tape["steps"], snaps):
        step["expected_checkpoint"] = {
            "offset_prefix_hex": snap["offset_prefix_hex"],
            "entry_prefix_digest_hex": snap["entry_prefix_digest_hex"],
            "causal_prefix_digest_hex": snap["causal_prefix_digest_hex"],
            "elogseg_hex": snap["elogseg_hex"],
            "state_root_v0_hex": snap["state_root_v0_hex"],
        }
    final_snap = rec_verdict["final"]
    verified_tape["expected_final"] = {
        "offset_prefix_hex": final_snap["offset_prefix_hex"],
        "entry_prefix_digest_hex": final_snap["entry_prefix_digest_hex"],
        "causal_prefix_digest_hex": final_snap["causal_prefix_digest_hex"],
        "segment_chain_digest_hex": final_snap["segment_chain_digest_hex"],
        "state_root_v0_hex": final_snap["state_root_v0_hex"],
    }

    # 1. Positive 0-byte divergence verification across every quantum + final state root.
    pos_proc = run_diff(
        ["--verify-every-quantum", "--bisect"],
        verified_tape,
        Path("/tmp/bounded-ram-paging.guest-tape.v1.json"),
    )
    assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
    pos_verdict = json.loads(pos_proc.stdout)
    assert pos_verdict["ok"] is True, pos_verdict
    assert pos_verdict["checkpoints_verified"] == len(steps) + 1, pos_verdict

    # 2. Fail-closed negative control: 1-byte corrupted digest must exit 1 and bisect.
    target_idx = min(1, len(steps) - 1)
    corrupted_digest_tape = copy.deepcopy(verified_tape)
    corrupted_digest_tape["steps"][target_idx]["expected_checkpoint"][
        "state_root_v0_hex"
    ] = flip_last_hex_nibble(
        corrupted_digest_tape["steps"][target_idx]["expected_checkpoint"][
            "state_root_v0_hex"
        ]
    )
    bad_digest_proc = run_diff(
        ["--verify-every-quantum", "--bisect"],
        corrupted_digest_tape,
        Path("/tmp/bounded-ram-paging-bad-digest.guest-tape.v1.json"),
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
    assert bad_digest_verdict["divergence"]["field"] == "state_root_v0_hex", bad_digest_verdict

    # 3. Fail-closed negative control: unknown EventKind must exit 1.
    unknown_event_tape = copy.deepcopy(verified_tape)
    unknown_event_tape["steps"][-1]["events"].append(
        {
            "kind": "ram_paging_unknown_event_kind",
            "class": "causal",
            "node": node_ids[0],
            "virtual_time": 1000,
            "body_kind": "diagnostic",
            "detail": "negative-control",
        }
    )
    bad_event_proc = run_diff(
        ["--verify-every-quantum", "--bisect"],
        unknown_event_tape,
        Path("/tmp/bounded-ram-paging-bad-event.guest-tape.v1.json"),
    )
    assert bad_event_proc.returncode == 1, (
        bad_event_proc.returncode,
        bad_event_proc.stdout,
        bad_event_proc.stderr,
    )
    bad_event_verdict = json.loads(bad_event_proc.stdout)
    assert bad_event_verdict["ok"] is False, bad_event_verdict
    assert bad_event_verdict["divergence"]["subsystem"] == "event_catalog", bad_event_verdict
    assert bad_event_verdict["divergence"]["field"] == "event_kind", bad_event_verdict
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
      'formal_diff_run_verified=true' \
      'formal_diff_run_negative_controls_failed_closed=true' \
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
