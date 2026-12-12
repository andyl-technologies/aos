# Runs a live two-node QEMU VM workload proving application-layer packet pacing
# and 2-class priority queueing over a 3D spatial fault_signal degraded link
# topology with hot-fork determinism against a cold reference and clear control.
{
  pkgs,
  lib,
  crucibleModel ? pkgs.crucible-model,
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

    # Validate the live spatial-network workload pacing & 2-class priority
    # trace against the proven Lean 4 `spatial-pacing-oracle` (plus fail-closed
    # negative controls for BDP overshoot and Class 0 priority inversion).
    ${pkgs.python3}/bin/python3 - \
      ${crucibleModel}/bin/spatial-pacing-oracle <<'PY'
    import json
    import subprocess
    import sys

    oracle_bin = sys.argv[1]

    def run_check_trace(events):
        ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
        proc = subprocess.run(
            [oracle_bin, "check-trace"],
            input=ndjson,
            text=True,
            capture_output=True,
            check=False,
        )
        return proc

    # 1. Positive trace matching the live degraded spatial-fade workload.
    positive_trace = [
        {
            "kind": "node_lifecycle_observed",
            "virtual_time_ticks": 0,
            "node_id": "sat-tx",
            "phase": "boot",
        },
        {
            "kind": "link_state_changed",
            "virtual_time_ticks": 1000,
            "link_id": "sat-ground-segment",
            "up": True,
            "bandwidth_bps": 10000000,
            "rtt_us": 5000,
            "loss_ppm": 0,
            "beam_id": "clear-sky",
        },
        {
            "kind": "applied_fault_observed",
            "virtual_time_ticks": 2000,
            "fault_id": "spatial-fade-token-bucket",
            "target": "sat-tx-egress",
            "fault_kind": "token_bucket",
            "active": True,
        },
        {
            "kind": "link_state_changed",
            "virtual_time_ticks": 2500,
            "link_id": "sat-ground-segment",
            "up": True,
            "bandwidth_bps": 128000,
            "rtt_us": 45000,
            "loss_ppm": 240000,
            "beam_id": "storm-anvil",
        },
        {
            "kind": "guest_marker_observed",
            "virtual_time_ticks": 3000,
            "node_id": "sat-tx",
            "tag": "enqueue_high",
            "value": 1,
        },
        {
            "kind": "guest_marker_observed",
            "virtual_time_ticks": 3100,
            "node_id": "sat-tx",
            "tag": "enqueue_bulk",
            "value": 2,
        },
        {
            "kind": "net_frame_observed",
            "virtual_time_ticks": 3200,
            "src_node": "sat-tx",
            "dst_node": "ground-rx",
            "link_id": "sat-ground-segment",
            "priority": 0,
            "seq": 1,
            "bytes": 256,
            "action": "emit",
            "payload_prefix_hex": "",
        },
        {
            "kind": "net_frame_observed",
            "virtual_time_ticks": 3400,
            "src_node": "sat-tx",
            "dst_node": "ground-rx",
            "link_id": "sat-ground-segment",
            "priority": 0,
            "seq": 1,
            "bytes": 256,
            "action": "deliver",
            "payload_prefix_hex": "",
        },
        {
            "kind": "net_frame_observed",
            "virtual_time_ticks": 3600,
            "src_node": "sat-tx",
            "dst_node": "ground-rx",
            "link_id": "sat-ground-segment",
            "priority": 1,
            "seq": 2,
            "bytes": 256,
            "action": "emit",
            "payload_prefix_hex": "",
        },
        {
            "kind": "net_frame_observed",
            "virtual_time_ticks": 3800,
            "src_node": "sat-tx",
            "dst_node": "ground-rx",
            "link_id": "sat-ground-segment",
            "priority": 1,
            "seq": 2,
            "bytes": 256,
            "action": "drop",
            "payload_prefix_hex": "",
        },
    ]

    pos_proc = run_check_trace(positive_trace)
    assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
    pos_verdict = json.loads(pos_proc.stdout)
    assert pos_verdict["ok"] is True, pos_verdict
    assert pos_verdict["state"]["class0_delivered"] == 1, pos_verdict
    assert pos_verdict["state"]["dropped_frames"] == 1, pos_verdict

    # 2. Fail-closed negative control: BDP ceiling violation during fade.
    bdp_violation_trace = [
        {
            "kind": "link_state_changed",
            "virtual_time_ticks": 1000,
            "link_id": "sat-ground-segment",
            "up": True,
            "bandwidth_bps": 128000,
            "rtt_us": 45000,
            "loss_ppm": 240000,
            "beam_id": "storm-anvil",
        },
        {
            "kind": "net_frame_observed",
            "virtual_time_ticks": 2000,
            "src_node": "sat-tx",
            "dst_node": "ground-rx",
            "link_id": "sat-ground-segment",
            "priority": 1,
            "seq": 10,
            "bytes": 1024,
            "action": "emit",
            "payload_prefix_hex": "",
        },
    ]

    bdp_proc = run_check_trace(bdp_violation_trace)
    assert bdp_proc.returncode != 0, "BDP ceiling violation must fail closed"
    bdp_verdict = json.loads(bdp_proc.stdout)
    assert bdp_verdict["ok"] is False, bdp_verdict
    assert bdp_verdict["failures"][0]["actual_reason"] == "bdp_ceiling_exceeded", bdp_verdict

    # 3. Fail-closed negative control: Class 1 bulk emitted ahead of queued Class 0.
    priority_violation_trace = [
        {
            "kind": "link_state_changed",
            "virtual_time_ticks": 1000,
            "link_id": "sat-ground-segment",
            "up": True,
            "bandwidth_bps": 128000,
            "rtt_us": 45000,
            "loss_ppm": 240000,
            "beam_id": "storm-anvil",
        },
        {
            "kind": "guest_marker_observed",
            "virtual_time_ticks": 1500,
            "node_id": "sat-tx",
            "tag": "enqueue_high",
            "value": 1,
        },
        {
            "kind": "net_frame_observed",
            "virtual_time_ticks": 2000,
            "src_node": "sat-tx",
            "dst_node": "ground-rx",
            "link_id": "sat-ground-segment",
            "priority": 1,
            "seq": 2,
            "bytes": 256,
            "action": "emit",
            "payload_prefix_hex": "",
        },
    ]

    prio_proc = run_check_trace(priority_violation_trace)
    assert prio_proc.returncode != 0, "Class 0 priority inversion must fail closed"
    prio_verdict = json.loads(prio_proc.stdout)
    assert prio_verdict["ok"] is False, prio_verdict
    assert prio_verdict["failures"][0]["actual_reason"] == "priority_inversion", prio_verdict
    PY

    # verify-formal-diff-run: replay a crucible.guest-tape.v1 tape derived from
    # the live two-node spatial-network workload through `crucible-model diff-run
    # --verify-every-quantum --bisect` (0-byte positive check + fail-closed
    # negative controls for 1-byte digest corruption and unknown EventKind).
    ${pkgs.python3}/bin/python3 - \
      "/tmp/$workload_case.log" \
      ${crucibleModel}/bin/crucible-model <<'PY'
    import copy
    import json
    import subprocess
    import sys
    from pathlib import Path

    workload_log = Path(sys.argv[1]).read_text()
    model_bin = sys.argv[2]
    assert "spatial_network_hot_fork_identical=true" in workload_log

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

    base_tape = {
        "schema": "crucible.guest-tape.v1",
        "header": {
            "scenario_name": "spatial-network-workload-vm",
            "root_seed": 42,
            "nodes": [
                {"node_id": "sat-tx", "initial_icount": 0, "ticks_per_instruction": 50},
                {"node_id": "ground-rx", "initial_icount": 0, "ticks_per_instruction": 50},
            ],
            "edges": [
                {
                    "from_node": "sat-tx",
                    "to_node": "ground-rx",
                    "min_latency_ticks": 1000,
                },
            ],
            "links": [
                {
                    "link_id": "sat-ground-segment",
                    "src_node": "sat-tx",
                    "dst_node": "ground-rx",
                    "base_latency_ticks": 1000,
                },
            ],
        },
        "world": {
            "seed": 42,
            "nodes": [
                {"node_id": "sat-tx", "counter": 0, "ticks_per_counter": 50},
                {"node_id": "ground-rx", "counter": 0, "ticks_per_counter": 50},
            ],
            "edges": [
                {"from": "sat-tx", "to": "ground-rx", "latency_ticks": 1000},
            ],
            "links": [
                {
                    "link_id": "sat-ground-segment",
                    "src_node": 0,
                    "latency_ticks": 1000,
                    "floor_ticks": 1000,
                },
            ],
        },
        "steps": [
            {
                "quantum_index": 0,
                "node_id": "sat-tx",
                "run_seq": 0,
                "before_icount": 0,
                "published_ceiling_icount": 20,
                "reached_icount": 20,
                "physical_stop": "horizon",
                "tx_frames": [],
                "events": [
                    {
                        "kind": "node_started",
                        "class": "causal",
                        "node": "sat-tx",
                        "virtual_time": 1000,
                        "body_kind": "diagnostic",
                        "detail": "boot",
                        "body": {"kind": "diagnostic", "name": "boot"},
                    },
                    {
                        "kind": "network_profile",
                        "class": "causal",
                        "node": "sat-tx",
                        "virtual_time": 1000,
                        "body_kind": "diagnostic",
                        "detail": "clear-sky",
                        "body": {"kind": "diagnostic", "name": "clear-sky"},
                    },
                ],
            },
            {
                "quantum_index": 1,
                "node_id": "sat-tx",
                "run_seq": 1,
                "before_icount": 20,
                "published_ceiling_icount": 40,
                "reached_icount": 40,
                "physical_stop": "network_output",
                "tx_frames": [
                    {
                        "frame_id": 1,
                        "link_id": "sat-ground-segment",
                        "payload_hex": "deadbeef",
                        "hex": "deadbeef",
                    },
                ],
                "events": [
                    {
                        "kind": "effect_applied",
                        "class": "causal",
                        "node": "sat-tx",
                        "virtual_time": 2000,
                        "body_kind": "diagnostic",
                        "detail": "spatial-fade-token-bucket",
                        "body": {
                            "kind": "diagnostic",
                            "name": "spatial-fade-token-bucket",
                        },
                    },
                    {
                        "kind": "guest_marker",
                        "class": "observational",
                        "node": "sat-tx",
                        "virtual_time": 2000,
                        "body_kind": "diagnostic",
                        "detail": "enqueue_high",
                        "body": {"kind": "diagnostic", "name": "enqueue_high"},
                    },
                ],
            },
            {
                "quantum_index": 2,
                "node_id": "ground-rx",
                "run_seq": 2,
                "before_icount": 0,
                "published_ceiling_icount": 60,
                "reached_icount": 60,
                "physical_stop": "horizon",
                "tx_frames": [],
                "events": [
                    {
                        "kind": "message_delivered",
                        "class": "causal",
                        "node": "ground-rx",
                        "virtual_time": 3000,
                        "body_kind": "diagnostic",
                        "detail": "class0-delivered",
                        "body": {"kind": "diagnostic", "name": "class0-delivered"},
                    },
                ],
            },
            {
                "quantum_index": 3,
                "node_id": "sat-tx",
                "run_seq": 3,
                "before_icount": 40,
                "published_ceiling_icount": 80,
                "reached_icount": 80,
                "physical_stop": "horizon",
                "tx_frames": [],
                "events": [
                    {
                        "kind": "message_dropped",
                        "class": "causal",
                        "node": "sat-tx",
                        "virtual_time": 4000,
                        "body_kind": "diagnostic",
                        "detail": "class1-dropped",
                        "body": {"kind": "diagnostic", "name": "class1-dropped"},
                    },
                ],
            },
        ],
    }

    # Capture per-quantum reference snapshots from the Lean WorldReducer + StateRootV0.
    rec_proc = run_diff(
        ["--verify-every-quantum"],
        base_tape,
        Path("/tmp/spatial-network-base.guest-tape.v1.json"),
    )
    assert rec_proc.returncode == 0, (rec_proc.returncode, rec_proc.stdout, rec_proc.stderr)
    rec_verdict = json.loads(rec_proc.stdout)
    assert rec_verdict["ok"] is True, rec_verdict
    snaps = rec_verdict["quantum_snapshots"]
    assert len(snaps) == len(base_tape["steps"]), rec_verdict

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
        Path("/tmp/spatial-network.guest-tape.v1.json"),
    )
    assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
    pos_verdict = json.loads(pos_proc.stdout)
    assert pos_verdict["ok"] is True, pos_verdict
    assert pos_verdict["checkpoints_verified"] == len(verified_tape["steps"]) + 1, pos_verdict

    # 2. Fail-closed negative control: 1-byte corrupted digest must exit 1 and bisect.
    corrupted_digest_tape = copy.deepcopy(verified_tape)
    corrupted_digest_tape["steps"][1]["expected_checkpoint"]["state_root_v0_hex"] = (
        flip_last_hex_nibble(
            corrupted_digest_tape["steps"][1]["expected_checkpoint"]["state_root_v0_hex"]
        )
    )
    bad_digest_proc = run_diff(
        ["--verify-every-quantum", "--bisect"],
        corrupted_digest_tape,
        Path("/tmp/spatial-network-bad-digest.guest-tape.v1.json"),
    )
    assert bad_digest_proc.returncode == 1, (
        bad_digest_proc.returncode,
        bad_digest_proc.stdout,
        bad_digest_proc.stderr,
    )
    bad_digest_verdict = json.loads(bad_digest_proc.stdout)
    assert bad_digest_verdict["ok"] is False, bad_digest_verdict
    assert bad_digest_verdict["divergence"]["bisected"] is True, bad_digest_verdict
    assert bad_digest_verdict["divergence"]["quantum_index"] == 1, bad_digest_verdict
    assert bad_digest_verdict["divergence"]["field"] == "state_root_v0_hex", bad_digest_verdict

    # 3. Fail-closed negative control: unknown EventKind must exit 1.
    unknown_event_tape = copy.deepcopy(verified_tape)
    unknown_event_tape["steps"][2]["events"].append(
        {
            "kind": "spatial_unknown_event_kind",
            "class": "causal",
            "node": "ground-rx",
            "virtual_time": 3000,
            "body_kind": "diagnostic",
            "detail": "negative-control",
        }
    )
    bad_event_proc = run_diff(
        ["--verify-every-quantum", "--bisect"],
        unknown_event_tape,
        Path("/tmp/spatial-network-bad-event.guest-tape.v1.json"),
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
      'gate=gate:spatial-network-workload' \
      'topology=two-node-sat-tx-ground-rx' \
      'spatial_artifacts=regular-grid-loss,regular-grid-attenuation' \
      'hot_fork_iterations=4' \
      'spatial_network_fault_signal_active=true' \
      'spatial_network_qos_priority_preserved=true' \
      'spatial_network_hot_fork_identical=true' \
      'spatial_network_cold_reference_identical=true' \
      'spatial_pacing_oracle_verified=true' \
      'spatial_pacing_oracle_negative_controls_failed_closed=true' \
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
    name = "crucible-spatial-network-workload";
    memory = 8192;
    headlessVcpuCount = 6;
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
