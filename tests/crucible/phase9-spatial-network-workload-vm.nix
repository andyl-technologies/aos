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
    export CRUCIBLE_SPATIAL_WORKLOAD_FORMAL_TRACE=/tmp/live-spatial-pacing.ndjson
    export CRUCIBLE_SPATIAL_WORKLOAD_GUEST_TAPE=/tmp/live-spatial-workload.guest-tape.v1.json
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
    # NDJSON trace captured directly from the live degraded QEMU run against
    # the proven Lean 4 `spatial-pacing-oracle` (plus fail-closed negative
    # controls mutated from copies of that live trace).
    ${pkgs.python3}/bin/python3 - \
      /tmp/live-spatial-pacing.ndjson \
      ${crucibleModel}/bin/spatial-pacing-oracle <<'PY'
    import copy
    import json
    import subprocess
    import sys
    from pathlib import Path

    trace_path = Path(sys.argv[1])
    oracle_bin = sys.argv[2]

    def run_check_trace(events):
        ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
        return subprocess.run(
            [oracle_bin, "check-trace"],
            input=ndjson,
            text=True,
            capture_output=True,
            check=False,
        )

    # 1. Positive trace captured directly from the live degraded spatial-fade QEMU run.
    live_ndjson = trace_path.read_text()
    live_events = [json.loads(line) for line in live_ndjson.splitlines() if line.strip()]
    kinds = {ev.get("kind") for ev in live_events}
    for required_kind in (
        "node_lifecycle_observed",
        "link_state_changed",
        "applied_fault_observed",
        "guest_marker_observed",
        "net_frame_observed",
    ):
        assert required_kind in kinds, f"missing {required_kind} in live spatial trace: {kinds}"

    pos_proc = run_check_trace(live_events)
    assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
    pos_verdict = json.loads(pos_proc.stdout)
    assert pos_verdict["ok"] is True, pos_verdict
    assert pos_verdict["state"]["class0_delivered"] > 0, pos_verdict
    assert pos_verdict["state"]["dropped_frames"] > 0, pos_verdict

    # 2. Fail-closed negative control: mutate a live faded emit frame to exceed the 720 B BDP ceiling.
    bdp_violation = copy.deepcopy(live_events)
    first_emit_idx = next(
        idx
        for idx, ev in enumerate(bdp_violation)
        if ev.get("kind") == "net_frame_observed" and ev.get("action") == "emit"
    )
    bdp_violation[first_emit_idx]["bytes"] = 1024
    bdp_proc = run_check_trace(bdp_violation)
    assert bdp_proc.returncode != 0, "BDP ceiling violation must fail closed"
    bdp_verdict = json.loads(bdp_proc.stdout)
    assert bdp_verdict["ok"] is False, bdp_verdict
    assert bdp_verdict["failures"][0]["actual_reason"] == "bdp_ceiling_exceeded", bdp_verdict

    # 3. Fail-closed negative control: inject a queued Class 0 marker ahead of a live Class 1 bulk emit.
    priority_violation = copy.deepcopy(live_events)
    first_bulk_emit_idx = next(
        idx
        for idx, ev in enumerate(priority_violation)
        if ev.get("kind") == "net_frame_observed"
        and ev.get("action") == "emit"
        and ev.get("priority") == 1
    )
    bulk_tick = priority_violation[first_bulk_emit_idx]["virtual_time_ticks"]
    priority_violation.insert(
        first_bulk_emit_idx,
        {
            "kind": "guest_marker_observed",
            "virtual_time_ticks": bulk_tick,
            "node_id": "sat-tx",
            "tag": "enqueue_high",
            "value": 9999,
        },
    )
    prio_proc = run_check_trace(priority_violation)
    assert prio_proc.returncode != 0, "Class 0 priority inversion must fail closed"
    prio_verdict = json.loads(prio_proc.stdout)
    assert prio_verdict["ok"] is False, prio_verdict
    assert prio_verdict["failures"][0]["actual_reason"] == "priority_inversion", prio_verdict
    PY

    # verify-formal-diff-run: validate the live Rust-computed crucible.guest-tape.v1
    # tape captured directly from GuestTapeRecorder on the live two-node spatial
    # workload via `crucible-model diff-run --verify-every-quantum --bisect`
    # at BOTH `--resolution event` and `--resolution fault-boundary`
    # (0-byte Rust-vs-Lean check + state_root_v0_hex + tx_frames + fail-closed
    # mutated negative controls).
    ${pkgs.python3}/bin/python3 - \
      /tmp/live-spatial-workload.guest-tape.v1.json \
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
    # Require live captured network tx_frames on at least one step when the spatial run
    # observed live frames on the degraded two-node link.
    assert any(len(step.get("tx_frames") or []) > 0 for step in steps), (
        "expected at least one step with non-empty tx_frames in live spatial workload tape"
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

    # 1. Positive 0-byte Rust-vs-Lean differential verification at BOTH event and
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
        assert pos_verdict["checkpoints_verified"] == len(steps) + 1, (resolution, pos_verdict)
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
    bad_digest_path = Path("/tmp/spatial-network-bad-digest.guest-tape.v1.json")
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
    assert bad_digest_verdict["divergence"]["field"] == "offset_prefix_hex", bad_digest_verdict

    # 2b. Fail-closed negative control: corrupt 1 nibble of live state_root_v0_hex.
    corrupted_sr_tape = copy.deepcopy(live_tape)
    corrupted_sr_tape["steps"][target_idx]["expected_checkpoint"][
        "state_root_v0_hex"
    ] = flip_last_hex_nibble(
        corrupted_sr_tape["steps"][target_idx]["expected_checkpoint"][
            "state_root_v0_hex"
        ]
    )
    bad_sr_path = Path("/tmp/spatial-network-bad-state-root.guest-tape.v1.json")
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
            "kind": "spatial_unknown_event_kind",
            "class": "causal",
            "node": node_id,
            "virtual_time": unknown_event_tape["steps"][-1]["reached_icount"] * 50,
            "body_kind": "diagnostic",
            "detail": "negative-control",
        }
    )
    bad_event_path = Path("/tmp/spatial-network-bad-event.guest-tape.v1.json")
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
