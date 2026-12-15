"""Exercise exact QEMU preemption before retirement and across VMState restore."""

import argparse
import copy
import json
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path


class Qmp:
    def __init__(self, path):
        connection = socket.socket(socket.AF_UNIX)
        connection.connect(path)
        self.connection = connection
        self.stream = connection.makefile("rwb", buffering=0)
        self._read()
        self.command("qmp_capabilities")

    def _read(self):
        while True:
            line = self.stream.readline()
            if not line:
                raise RuntimeError("QMP connection closed")
            message = json.loads(line)
            if "event" not in message:
                return message

    def command(self, name, arguments=None):
        request = {"execute": name}
        if arguments is not None:
            request["arguments"] = arguments
        self.stream.write((json.dumps(request) + "\r\n").encode())
        response = self._read()
        if "error" in response:
            raise RuntimeError(f"QMP {name} failed: {response['error']}")
        return response["return"]

    def close(self):
        self.stream.close()
        self.connection.close()


def common_command(binary, plugin, architecture):
    machine = "pc" if architecture == "x86" else "virt"
    command = [
        str(binary), "-machine", machine, "-m", "64M", "-smp", "2",
        "-accel", "sim", "-icount",
        "shift=0,align=off,sleep=off,rr_switch_quantum=256",
        "-nographic", "-no-reboot", "-serial", "none", "-monitor", "none",
    ]
    if architecture == "arm":
        command.extend(["-cpu", "max,pmu=off"])
    command.extend(["-plugin", str(plugin)])
    return command


def require_handoff(output, tick):
    expected = f"PREEMPTION_HANDOFF from=0 to=1 raw=1 tick={tick} retired=1"
    if expected not in output or output.count("PREEMPTION_HANDOFF") != 1:
        raise AssertionError(f"missing unique exact handoff {expected}:\n{output}")


def require_rejections(output, tick):
    names = (
        ("before-deadline", -2),
        ("beyond-ceiling", -2),
        ("invalid-window", -2),
        ("unpublished-ceiling", -2),
        ("invalid-kind", -6),
        ("invalid-switch", -4),
        ("invalid-interrupt", -5),
        ("duplicate-pending", -3),
    )
    for name, status in names:
        marker = f"PREEMPTION_REJECT name={name} rc={status} raw=0 tick={tick}"
        if output.count(marker) != 1:
            raise AssertionError(f"missing unique rejection {marker}:\n{output}")


def wait_for_socket(path, process):
    for _ in range(200):
        if path.exists():
            return
        if process.poll() is not None:
            raise RuntimeError("QEMU exited before QMP socket was ready")
        time.sleep(0.025)
    raise TimeoutError("QMP socket was not ready")


def wait_for_migration(qmp, label):
    for _ in range(200):
        status = qmp.command("query-migrate")["status"]
        if status == "completed":
            return
        if status in {"failed", "cancelled"}:
            raise RuntimeError(f"{label} migration ended with {status}")
        time.sleep(0.025)
    raise TimeoutError(f"{label} migration did not complete")


def snapshot_and_restore(arm_binary, plugin, directory):
    socket_path = directory / "source.sock"
    vmstate_path = directory / "pending.vmstate"
    source_command = common_command(arm_binary, plugin, "arm")
    source_command[-1] += ",mode=snapshot-source"
    source_command.extend([
        "-qmp", f"unix:{socket_path},server=on,wait=off",
    ])
    source = subprocess.Popen(
        source_command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_for_socket(socket_path, source)
        qmp = Qmp(str(socket_path))
        try:
            for _ in range(200):
                if qmp.command("query-status")["status"] == "paused":
                    break
                time.sleep(0.025)
            else:
                raise TimeoutError("source did not pause at tick 7")
            qmp.command("migrate", {"uri": f"file:{vmstate_path}"})
            wait_for_migration(qmp, "source")
            qmp.command("quit")
        finally:
            qmp.close()
        output, _ = source.communicate(timeout=10)
        if source.returncode != 0:
            raise AssertionError(f"snapshot source exited {source.returncode}:\n{output}")
        for marker in (
            "PREEMPTION_ADVANCE status=0 time=7 raw=0 tick=7",
            "PREEMPTION_SUBMIT rc=0 raw=0 tick=7",
            "PREEMPTION_VMSTOP rc=0 raw=0 tick=7",
            "PREEMPTION_REJECT name=past-current rc=-2 raw=0 tick=7",
        ):
            if marker not in output:
                raise AssertionError(f"missing {marker}:\n{output}")
        require_rejections(output, 7)
    finally:
        if source.poll() is None:
            source.kill()
            source.communicate()

    destination_command = common_command(arm_binary, plugin, "arm")
    destination_command[-1] += ",mode=snapshot-destination"
    destination_socket = directory / "destination.sock"
    destination_command.extend([
        "-incoming", f"file:{vmstate_path}",
        "-qmp", f"unix:{destination_socket},server=on,wait=off",
    ])
    destination = subprocess.Popen(
        destination_command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_for_socket(destination_socket, destination)
        qmp = Qmp(str(destination_socket))
        try:
            # The QMP socket can accept commands before incoming VMState loads.
            wait_for_migration(qmp, "destination")
            qmp.command("cont")
        finally:
            qmp.close()
        try:
            destination_output, _ = destination.communicate(timeout=10)
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(f"destination timed out; output={error.output!r}") from error
    finally:
        if destination.poll() is None:
            destination.kill()
            destination.communicate()
    if destination.returncode != 0:
        raise AssertionError(
            f"snapshot destination exited {destination.returncode}:\n"
            f"{destination_output}"
        )
    require_handoff(destination_output, 57)
    return output, destination_output


def interrupt_at_exact_tick(x86_binary, plugin, directory):
    socket_path = directory / "interrupt.sock"
    command = common_command(x86_binary, plugin, "x86")
    command[-1] += ",mode=interrupt"
    command.extend(["-qmp", f"unix:{socket_path},server=on,wait=off"])

    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_for_socket(socket_path, process)
        qmp = Qmp(str(socket_path))
        try:
            for _ in range(200):
                if qmp.command("query-status")["status"] == "paused":
                    break
                time.sleep(0.025)
            else:
                raise TimeoutError("commanded interrupt did not pause at tick 50")

            lapic = qmp.command(
                "human-monitor-command", {"command-line": "info lapic 1"}
            )
            if "IRR\t 32 " not in lapic:
                raise AssertionError(f"vCPU 1 LAPIC did not receive vector 32:\n{lapic}")
            qmp.command("quit")
        finally:
            qmp.close()
        output, _ = process.communicate(timeout=10)
        if process.returncode != 0:
            raise AssertionError(f"interrupt run exited {process.returncode}:\n{output}")
        require_rejections(output, 0)
        for marker in (
            "PREEMPTION_SUBMIT rc=0 raw=0 tick=0",
            "PREEMPTION_CONTROL_REQUEST rc=0",
            "PREEMPTION_INTERRUPT_BOUNDARY vcpu=0 raw=1 tick=50 vmstop=0",
        ):
            if marker not in output:
                raise AssertionError(f"missing interrupt marker {marker}:\n{output}")
        return output
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()


def extract_rr_events(node_name, outputs):
    events = []
    switch_quantum = 256
    cursor = 0
    last_raw = 0
    last_idle = 0
    seq = 0

    def emit(op, vcpu, raw_retired, idle_bias, sequence=None):
        nonlocal cursor
        ev = {
            "kind": "rr_machine_transition",
            "node": node_name,
            "op": op,
            "current_vcpu": vcpu,
            "cursor_position": cursor,
            "switch_quantum": switch_quantum,
            "raw_retired": raw_retired,
            "idle_bias": idle_bias,
        }
        if sequence is not None:
            ev["sequence"] = sequence
        events.append(ev)
        cursor += 1

    for text in outputs:
        for line in text.splitlines():
            m_adv = re.search(
                r"PREEMPTION_ADVANCE status=0 time=(\d+) raw=(\d+) tick=(\d+)",
                line,
            )
            if m_adv:
                adv_time = int(m_adv.group(1))
                raw_val = int(m_adv.group(2))
                last_raw = max(last_raw, raw_val)
                if adv_time > last_idle:
                    last_idle = adv_time
                    emit("advance_idle", 0, last_raw, last_idle)
                continue

            m_sub = re.search(
                r"PREEMPTION_SUBMIT rc=0 raw=(\d+) tick=(\d+)",
                line,
            )
            if m_sub:
                raw_val = int(m_sub.group(1))
                last_raw = max(last_raw, raw_val)
                seq += 1
                emit("publish_preemption", 1, last_raw, last_idle, sequence=seq)
                continue

            m_ho = re.search(
                r"PREEMPTION_HANDOFF from=(\d+) to=(\d+) raw=(\d+) tick=(\d+) retired=(\d+)",
                line,
            )
            if m_ho:
                from_vcpu = int(m_ho.group(1))
                to_vcpu = int(m_ho.group(2))
                raw_val = int(m_ho.group(3))
                if raw_val > last_raw:
                    last_raw = raw_val
                    emit("retire", from_vcpu, last_raw, last_idle)
                emit("consume_preemption", to_vcpu, last_raw, last_idle, sequence=seq)
                continue

            m_irq = re.search(
                r"PREEMPTION_INTERRUPT_BOUNDARY vcpu=(\d+) raw=(\d+) tick=(\d+) vmstop=0",
                line,
            )
            if m_irq:
                vcpu = int(m_irq.group(1))
                raw_val = int(m_irq.group(2))
                if raw_val > last_raw:
                    last_raw = raw_val
                    emit("retire", vcpu, last_raw, last_idle)
                emit("consume_preemption", vcpu, last_raw, last_idle, sequence=seq)

    return events


def verify_formal_rr_clock(model_bin, events, trace_dir):
    def run_check_trace(trace):
        ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in trace) + "\n"
        return subprocess.run(
            [str(model_bin), "check-trace", "rr-clock"],
            input=ndjson,
            text=True,
            capture_output=True,
            check=False,
        )

    ops = {ev["op"] for ev in events}
    for required in ("publish_preemption", "retire", "consume_preemption", "advance_idle"):
        if required not in ops:
            raise AssertionError(f"missing {required} in live preemption trace: {ops}")

    if trace_dir is not None:
        trace_dir.mkdir(parents=True, exist_ok=True)
        (trace_dir / "live-exact-preemption-rr.ndjson").write_text(
            "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
        )

    pos_proc = run_check_trace(events)
    if pos_proc.returncode != 0:
        raise AssertionError(
            f"crucible-model check-trace rr-clock rejected live trace: "
            f"rc={pos_proc.returncode} stdout={pos_proc.stdout} stderr={pos_proc.stderr}"
        )
    pos_verdict = json.loads(pos_proc.stdout)
    if pos_verdict.get("ok") is not True:
        raise AssertionError(f"unexpected positive verdict: {pos_verdict}")
    if trace_dir is not None:
        (trace_dir / "formal-rr-clock-verdict.json").write_text(pos_proc.stdout)

    # Negative control 1: duplicate publish before consume must fail closed.
    bad_dup = copy.deepcopy(events)
    first_pub_idx = next(
        idx for idx, ev in enumerate(bad_dup) if ev["op"] == "publish_preemption"
    )
    dup_ev = copy.deepcopy(bad_dup[first_pub_idx])
    dup_ev["sequence"] = dup_ev["sequence"] + 1
    bad_dup.insert(first_pub_idx + 1, dup_ev)
    bad_dup_proc = run_check_trace(bad_dup)
    if bad_dup_proc.returncode == 0 or json.loads(bad_dup_proc.stdout).get("ok") is not False:
        raise AssertionError("duplicate pending preemption must fail closed")

    # Negative control 2: wrong consume sequence must fail closed.
    bad_seq = copy.deepcopy(events)
    first_cons_idx = next(
        idx for idx, ev in enumerate(bad_seq) if ev["op"] == "consume_preemption"
    )
    bad_seq[first_cons_idx]["sequence"] = 99
    bad_seq_proc = run_check_trace(bad_seq)
    if bad_seq_proc.returncode == 0 or json.loads(bad_seq_proc.stdout).get("ok") is not False:
        raise AssertionError("mismatched preemption consume sequence must fail closed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--x86", type=Path, required=True)
    parser.add_argument("--arm", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=None)
    parser.add_argument("--trace-dir", type=Path, default=None)
    args = parser.parse_args()

    direct = subprocess.run(
        common_command(args.x86, args.plugin, "x86"),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=10, check=False,
    )
    if direct.returncode != 0:
        raise AssertionError(f"direct preemption exited {direct.returncode}:\n{direct.stdout}")
    require_handoff(direct.stdout, 50)
    if "PREEMPTION_SUBMIT rc=0 raw=0 tick=0" not in direct.stdout:
        raise AssertionError(f"direct command was not accepted at raw zero:\n{direct.stdout}")
    require_rejections(direct.stdout, 0)

    with tempfile.TemporaryDirectory(prefix="crucible-exact-preemption-") as path:
        snap_src, snap_dst = snapshot_and_restore(args.arm, args.plugin, Path(path))
        irq_out = interrupt_at_exact_tick(args.x86, args.plugin, Path(path))

    if args.model is not None:
        rr_events = []
        rr_events.extend(extract_rr_events("x86-direct", [direct.stdout]))
        rr_events.extend(extract_rr_events("arm-snapshot-restore", [snap_src, snap_dst]))
        rr_events.extend(extract_rr_events("x86-interrupt", [irq_out]))
        verify_formal_rr_clock(args.model, rr_events, args.trace_dir)

    print("PASS exact preemption at 50 ps with 1 retirement, restored pending command at 57 ps, and LAPIC interrupt")
    if args.model is not None:
        print("formal_trace_verified=true")
        print("formal_negative_controls_failed_closed=true")


if __name__ == "__main__":
    main()
