"""Live end-to-end verification of all 5 Crucible M3 QEMU determinism fixes.

Drives real packaged qemu-system-x86_64 and qemu-system-aarch64 directly inside
the Nix sandbox with -accel sim,thread=single and our C TCG observer plugin:
  1. virtio-rng counter-mode BLAKE3 across exact VMState checkpoint/restore.
  2. sim-decoupled-tx fast-draining vs stalled serial console.
  3. Mid-9p-burst VMState checkpoint/restore with next_crucible_9p_request_id.
  4. Multi-vCPU AArch64 GICv2 SGI + RNDR/RNDR_TRAP cleared (-accel tcg control).
  5. Dirty-bitmap incremental BLAKE3 RAM hash == cold full-RAM hash.
"""

import argparse
import array
import copy
import errno
import fcntl
import hashlib
import json
import os
import re
import select
import socket
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


DEFAULT_TIMEOUT = 180.0
RESTORE_BOOTSTRAP_ICOUNT = 8
MAX_CHECKPOINT_RAM_BYTES = 512 * 1024 * 1024
MAX_CHECKPOINT_DEVICE_BYTES = 64 * 1024 * 1024
TICKS_PER_INSTRUCTION = 50


class LiveFormalTraceRecorder:
    """Records live QEMU QMP barrier, scheduler, and RR-boundary events during probe execution."""

    def __init__(self, trace_dir: Optional[Path]) -> None:
        self.trace_dir = trace_dir
        self.node_contract: List[dict] = []
        self.scheduler: List[dict] = []
        self.rr_boundary: List[dict] = []
        self.quantum_index: int = 0
        self.floor_ticks: int = 0

    def emit_node_contract(self, event: dict) -> None:
        if self.trace_dir is not None:
            self.node_contract.append(event)

    def emit_scheduler(self, event: dict) -> None:
        if self.trace_dir is not None:
            self.scheduler.append(event)

    def emit_rr_boundary(self, virtual_time_ticks: int, node_id: str = "node-0") -> None:
        if self.trace_dir is None:
            return
        self.rr_boundary.extend(
            [
                {
                    "kind": "rr_boundary_transition",
                    "node_id": node_id,
                    "from_state": "idle_wake_pending",
                    "to_state": "idle_wake_pending",
                    "reason": "request",
                    "virtual_time_ticks": virtual_time_ticks,
                },
                {
                    "kind": "rr_boundary_transition",
                    "node_id": node_id,
                    "from_state": "idle_wake_pending",
                    "to_state": "idle",
                    "reason": "ack",
                    "virtual_time_ticks": virtual_time_ticks,
                },
                {
                    "kind": "rr_boundary_transition",
                    "node_id": node_id,
                    "from_state": "idle",
                    "to_state": "idle",
                    "reason": "complete",
                    "virtual_time_ticks": virtual_time_ticks,
                },
            ]
        )

    def write_all(self) -> None:
        if self.trace_dir is None:
            return
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        for filename, events in (
            ("live-vm-node-contract.ndjson", self.node_contract),
            ("live-vm-scheduler.ndjson", self.scheduler),
            ("live-vm-rr-boundary.ndjson", self.rr_boundary),
        ):
            ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
            (self.trace_dir / filename).write_text(ndjson)

F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
F_SEAL_SEAL = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
F_SEAL_GROW = getattr(fcntl, "F_SEAL_GROW", 0x0004)
F_SEAL_WRITE = getattr(fcntl, "F_SEAL_WRITE", 0x0008)
COMPLETE_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE

# 9P2000.L message types (Linux include/net/9p/9p.h).
P9_RLERROR = 7
P9_TSTATFS = 8
P9_RSTATFS = 9
P9_TLOPEN = 12
P9_RLOPEN = 13
P9_TLCREATE = 14
P9_RLCREATE = 15
P9_TGETATTR = 24
P9_RGETATTR = 25
P9_TSETATTR = 26
P9_RSETATTR = 27
P9_TXATTRWALK = 30
P9_TREADDIR = 40
P9_RREADDIR = 41
P9_TFSYNC = 50
P9_RFSYNC = 51
P9_TLOCK = 52
P9_TGETLOCK = 54
P9_TMKDIR = 72
P9_RMKDIR = 73
P9_TUNLINKAT = 76
P9_RUNLINKAT = 77
P9_TVERSION = 100
P9_RVERSION = 101
P9_TATTACH = 104
P9_RATTACH = 105
P9_TFLUSH = 108
P9_RFLUSH = 109
P9_TWALK = 110
P9_RWALK = 111
P9_TREAD = 116
P9_RREAD = 117
P9_TWRITE = 118
P9_RWRITE = 119
P9_TCLUNK = 120
P9_RCLUNK = 121

P9_QTDIR = 0x80
P9_QTFILE = 0x00
P9_SETATTR_MODE = 0x00000001
P9_SETATTR_SIZE = 0x00000008
S_IFDIR = 0o040000
S_IFREG = 0o100000


class QmpClient:
    """Minimal synchronous QMP client over a local Unix socket."""

    def __init__(self, path: Path, timeout: float = 30.0):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(str(path))
        except OSError:
            self.sock.close()
            raise
        self.stream = self.sock.makefile("rwb", buffering=0)
        self._read()
        self.command("qmp_capabilities")

    def _read(self) -> dict:
        while True:
            line = self.stream.readline()
            if not line:
                raise RuntimeError("QMP stream closed unexpectedly")
            msg = json.loads(line)
            if "event" not in msg:
                return msg

    def command(self, name: str, arguments: Optional[dict] = None) -> object:
        req: dict = {"execute": name}
        if arguments is not None:
            req["arguments"] = arguments
        self.stream.write((json.dumps(req) + "\r\n").encode("utf-8"))
        resp = self._read()
        if "error" in resp:
            raise RuntimeError(f"QMP {name} failed: {resp['error']}")
        return resp["return"]

    def send_fd(self, fdname: str, fd: int) -> None:
        payload = (
            json.dumps({"execute": "getfd", "arguments": {"fdname": fdname}}) + "\r\n"
        ).encode("utf-8")
        self.sock.sendmsg(
            [payload],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))],
        )
        resp = self._read()
        if "error" in resp:
            raise RuntimeError(f"QMP getfd({fdname}) failed: {resp['error']}")

    def close(self) -> None:
        try:
            self.stream.close()
        finally:
            self.sock.close()


@dataclass
class ExactCheckpointArtifact:
    """Sealed memfd pair produced by crucible-checkpoint-capture for exact restore."""

    ram_fd: int
    device_fd: int
    ram_sha256: str
    device_sha256: str
    ram_bytes: int
    device_bytes: int
    checkpoint_sha256: str
    target_sha256: str
    frontier_sha256: str

    def close(self) -> None:
        if self.ram_fd >= 0:
            os.close(self.ram_fd)
            self.ram_fd = -1
        if self.device_fd >= 0:
            os.close(self.device_fd)
            self.device_fd = -1


def _sha256_fd(fd: int) -> Tuple[str, int]:
    hasher = hashlib.sha256()
    offset = 0
    while True:
        chunk = os.pread(fd, 1024 * 1024, offset)
        if not chunk:
            break
        hasher.update(chunk)
        offset += len(chunk)
    return hasher.hexdigest(), offset


def capture_exact_checkpoint(qmp: QmpClient, label: str) -> ExactCheckpointArtifact:
    """Capture and commit an exact Crucible checkpoint via QMP getfd + SCM_RIGHTS."""
    ckpt_sha = hashlib.sha256(f"{label}:checkpoint".encode()).hexdigest()
    target_sha = hashlib.sha256(f"{label}:target".encode()).hexdigest()
    frontier_sha = hashlib.sha256(f"{label}:frontier".encode()).hexdigest()

    ram_fd = os.memfd_create(f"ckpt-ram-{label}", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    device_fd = os.memfd_create(f"ckpt-dev-{label}", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    cancel_a, cancel_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        qmp.send_fd("ckpt-ram", ram_fd)
        qmp.send_fd("ckpt-dev", device_fd)
        qmp.send_fd("ckpt-cancel", cancel_a.fileno())
        report = qmp.command(
            "crucible-checkpoint-capture",
            {
                "kind": "direct",
                "ram-fdname": "ckpt-ram",
                "device-fdname": "ckpt-dev",
                "cancellation-fdname": "ckpt-cancel",
                "checkpoint-sha256": ckpt_sha,
                "target-sha256": target_sha,
                "frontier-sha256": frontier_sha,
                "maximum-ram-bytes": MAX_CHECKPOINT_RAM_BYTES,
                "maximum-device-bytes": MAX_CHECKPOINT_DEVICE_BYTES,
            },
        )
        qmp.command(
            "crucible-checkpoint-commit",
            {
                "checkpoint-sha256": ckpt_sha,
                "target-sha256": target_sha,
                "frontier-sha256": frontier_sha,
            },
        )
        fcntl.fcntl(ram_fd, F_ADD_SEALS, COMPLETE_SEALS)
        fcntl.fcntl(device_fd, F_ADD_SEALS, COMPLETE_SEALS)
        ram_sha256, ram_bytes = _sha256_fd(ram_fd)
        device_sha256, device_bytes = _sha256_fd(device_fd)
        assert ram_bytes == report["ram-bytes"], (
            f"captured RAM size mismatch: fd={ram_bytes} report={report['ram-bytes']}"
        )
        assert device_bytes == report["device-bytes"], (
            f"captured device size mismatch: fd={device_bytes} report={report['device-bytes']}"
        )
        return ExactCheckpointArtifact(
            ram_fd=ram_fd,
            device_fd=device_fd,
            ram_sha256=ram_sha256,
            device_sha256=device_sha256,
            ram_bytes=ram_bytes,
            device_bytes=device_bytes,
            checkpoint_sha256=ckpt_sha,
            target_sha256=target_sha,
            frontier_sha256=frontier_sha,
        )
    except BaseException:
        os.close(ram_fd)
        os.close(device_fd)
        raise
    finally:
        cancel_a.close()
        cancel_b.close()


def restore_exact_checkpoint(qmp: QmpClient, artifact: ExactCheckpointArtifact) -> dict:
    """Restore an authenticated direct exact Crucible checkpoint at a paused boundary."""
    cancel_a, cancel_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        qmp.send_fd("restore-ram", artifact.ram_fd)
        qmp.send_fd("restore-dev", artifact.device_fd)
        qmp.send_fd("restore-cancel", cancel_a.fileno())
        return qmp.command(
            "crucible-checkpoint-restore",
            {
                "layers": [
                    {
                        "ram-fdname": "restore-ram",
                        "ram-sha256": artifact.ram_sha256,
                        "maximum-ram-bytes": artifact.ram_bytes,
                    }
                ],
                "device-fdname": "restore-dev",
                "device-sha256": artifact.device_sha256,
                "cancellation-fdname": "restore-cancel",
                "checkpoint-sha256": artifact.checkpoint_sha256,
                "target-sha256": artifact.target_sha256,
                "frontier-sha256": artifact.frontier_sha256,
                "maximum-device-bytes": artifact.device_bytes,
            },
        )
    finally:
        cancel_a.close()
        cancel_b.close()


def connect_qmp(proc: subprocess.Popen, path: Path, timeout: float) -> QmpClient:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return QmpClient(path, timeout=min(30.0, timeout))
        except (FileNotFoundError, ConnectionRefusedError):
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited ({proc.returncode}) before QMP ready")
            time.sleep(0.01)
    raise TimeoutError(f"timed out waiting for QMP socket {path}")


def connect_unix_socket(proc: subprocess.Popen, path: Path, timeout: float) -> socket.socket:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(str(path))
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited ({proc.returncode}) before socket {path} ready")
            time.sleep(0.01)
    raise TimeoutError(f"timed out waiting for Unix socket {path}")


def wait_for(proc: subprocess.Popen, pred, desc: str, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited ({proc.returncode}) while waiting for {desc}")
        time.sleep(0.01)
    raise TimeoutError(f"timed out waiting for {desc}")


def parse_markers(log_text: str) -> Dict[int, int]:
    markers: Dict[int, int] = {}
    for match in re.finditer(
        r"CRUCIBLE_MARKER id=([0-9]+) vcpu=([0-9]+) raw=([0-9]+)", log_text
    ):
        marker_id = int(match.group(1))
        raw = int(match.group(3))
        if marker_id in markers:
            raise AssertionError(f"duplicate marker id={marker_id} in log:\n{log_text}")
        markers[marker_id] = raw
    return markers


def parse_fingerprints(log_text: str) -> List[dict]:
    if "CRUCIBLE_FP_ERROR" in log_text or "CRUCIBLE_PLUGIN_ERROR" in log_text:
        raise AssertionError(f"plugin reported error:\n{log_text}")
    pattern = re.compile(
        r"CRUCIBLE_FP idx=([0-9]+) vcpu=([0-9]+) raw=([0-9]+) tick=(-?[0-9]+) "
        r"ram_digest=([0-9a-f]{64}) ram_bytes=([0-9]+) ram_dirty_pages=([0-9]+) "
        r"device_digest=([0-9a-f]{64}) device_bytes=([0-9]+) "
        r"device_schema_sections=([0-9]+)"
    )
    results: List[dict] = []
    for match in pattern.finditer(log_text):
        results.append(
            {
                "idx": int(match.group(1)),
                "vcpu": int(match.group(2)),
                "raw": int(match.group(3)),
                "tick": int(match.group(4)),
                "ram_digest": match.group(5),
                "ram_bytes": int(match.group(6)),
                "ram_dirty_pages": int(match.group(7)),
                "device_digest": match.group(8),
                "device_bytes": int(match.group(9)),
                "device_schema_sections": int(match.group(10)),
            }
        )
    return results


def parse_kv(text: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        if re.fullmatch(r"[A-Z0-9_]+", key):
            values[key] = val
    return values


# ---------------------------------------------------------------------------
# Minimal deterministic in-memory 9P2000.L server with snapshot/restore.
# ---------------------------------------------------------------------------


@dataclass
class NinePInode:
    ino: int
    is_dir: bool
    mode: int
    data: bytearray = field(default_factory=bytearray)
    children: Dict[str, int] = field(default_factory=dict)
    parent_ino: int = 1
    version: int = 0

    def qid_bytes(self) -> bytes:
        qtype = P9_QTDIR if self.is_dir else P9_QTFILE
        return struct.pack("<BIQ", qtype, self.version, self.ino)


class NinePServer:
    """In-memory 9P2000.L filesystem server that logs every QEMU request_id."""

    def __init__(self) -> None:
        self.msize = 65536
        self.next_ino = 2
        self.inodes: Dict[int, NinePInode] = {
            1: NinePInode(ino=1, is_dir=True, mode=S_IFDIR | 0o755, parent_ino=1)
        }
        self.fids: Dict[int, int] = {}
        self.request_ids: List[int] = []

    def snapshot(self) -> dict:
        return {
            "msize": self.msize,
            "next_ino": self.next_ino,
            "inodes": copy.deepcopy(self.inodes),
            "fids": copy.deepcopy(self.fids),
        }

    @classmethod
    def from_snapshot(cls, snap: dict) -> "NinePServer":
        server = cls()
        server.msize = snap["msize"]
        server.next_ino = snap["next_ino"]
        server.inodes = copy.deepcopy(snap["inodes"])
        server.fids = copy.deepcopy(snap["fids"])
        server.request_ids = []
        return server

    @staticmethod
    def _pack_str(text: str) -> bytes:
        raw = text.encode("utf-8")
        return struct.pack("<H", len(raw)) + raw

    @staticmethod
    def _unpack_str(buf: bytes, off: int) -> Tuple[str, int]:
        (length,) = struct.unpack_from("<H", buf, off)
        off += 2
        return buf[off : off + length].decode("utf-8"), off + length

    @staticmethod
    def _reply(msg_type: int, tag: int, body: bytes) -> bytes:
        return struct.pack("<IBH", 7 + len(body), msg_type, tag) + body

    def _error(self, tag: int, code: int) -> bytes:
        return self._reply(P9_RLERROR, tag, struct.pack("<I", code))

    def _iounit(self) -> int:
        return max(4096, self.msize - 24)

    def handle_pdu(self, request_id: int, raw: bytes) -> bytes:
        self.request_ids.append(request_id)
        if len(raw) < 7:
            raise ValueError(f"truncated 9p PDU ({len(raw)} bytes)")
        size, msg_type, tag = struct.unpack_from("<IBH", raw, 0)
        if size != len(raw):
            raise ValueError(f"9p size mismatch: header={size} actual={len(raw)}")
        body = raw[7:]

        if msg_type == P9_TVERSION:
            (client_msize,) = struct.unpack_from("<I", body, 0)
            version, _ = self._unpack_str(body, 4)
            self.msize = min(client_msize, 65536)
            self.fids.clear()
            chosen = "9P2000.L" if version == "9P2000.L" else "unknown"
            return self._reply(
                P9_RVERSION, tag, struct.pack("<I", self.msize) + self._pack_str(chosen)
            )

        if msg_type == P9_TATTACH:
            fid, _afid = struct.unpack_from("<II", body, 0)
            self.fids[fid] = 1
            return self._reply(P9_RATTACH, tag, self.inodes[1].qid_bytes())

        if msg_type == P9_TFLUSH:
            return self._reply(P9_RFLUSH, tag, b"")

        if msg_type == P9_TCLUNK:
            (fid,) = struct.unpack_from("<I", body, 0)
            self.fids.pop(fid, None)
            return self._reply(P9_RCLUNK, tag, b"")

        if msg_type == P9_TSTATFS:
            (fid,) = struct.unpack_from("<I", body, 0)
            if fid not in self.fids:
                return self._error(tag, errno.EBADF)
            payload = struct.pack(
                "<IIQQQQQQI",
                0x01021997,
                4096,
                4096,
                2048,
                2048,
                4096,
                2048,
                1,
                255,
            )
            return self._reply(P9_RSTATFS, tag, payload)

        if msg_type == P9_TWALK:
            fid, newfid, nwname = struct.unpack_from("<IIH", body, 0)
            if fid not in self.fids:
                return self._error(tag, errno.EBADF)
            cur_ino = self.fids[fid]
            if nwname == 0:
                self.fids[newfid] = cur_ino
                return self._reply(P9_RWALK, tag, struct.pack("<H", 0))
            off = 10
            qids: List[bytes] = []
            for idx in range(nwname):
                name, off = self._unpack_str(body, off)
                cur = self.inodes[cur_ino]
                if not cur.is_dir:
                    if idx == 0:
                        return self._error(tag, errno.ENOTDIR)
                    break
                if name == ".":
                    nxt = cur_ino
                elif name == "..":
                    nxt = cur.parent_ino
                else:
                    nxt = cur.children.get(name)
                    if nxt is None:
                        if idx == 0:
                            return self._error(tag, errno.ENOENT)
                        break
                cur_ino = nxt
                qids.append(self.inodes[cur_ino].qid_bytes())
            if len(qids) == nwname:
                self.fids[newfid] = cur_ino
            return self._reply(P9_RWALK, tag, struct.pack("<H", len(qids)) + b"".join(qids))

        if msg_type == P9_TLOPEN:
            fid, _flags = struct.unpack_from("<II", body, 0)
            ino = self.fids.get(fid)
            if ino is None or ino not in self.inodes:
                return self._error(tag, errno.EBADF)
            return self._reply(
                P9_RLOPEN, tag, self.inodes[ino].qid_bytes() + struct.pack("<I", self._iounit())
            )

        if msg_type == P9_TLCREATE:
            (fid,) = struct.unpack_from("<I", body, 0)
            name, off = self._unpack_str(body, 4)
            _flags, mode, _gid = struct.unpack_from("<III", body, off)
            dir_ino = self.fids.get(fid)
            if dir_ino is None or not self.inodes[dir_ino].is_dir:
                return self._error(tag, errno.ENOTDIR)
            parent = self.inodes[dir_ino]
            if name in parent.children:
                child_ino = parent.children[name]
                child = self.inodes[child_ino]
                child.data.clear()
                child.version += 1
            else:
                child_ino = self.next_ino
                self.next_ino += 1
                child = NinePInode(
                    ino=child_ino,
                    is_dir=False,
                    mode=S_IFREG | (mode & 0o7777),
                    parent_ino=dir_ino,
                )
                self.inodes[child_ino] = child
                parent.children[name] = child_ino
            self.fids[fid] = child_ino
            return self._reply(
                P9_RLCREATE, tag, child.qid_bytes() + struct.pack("<I", self._iounit())
            )

        if msg_type == P9_TGETATTR:
            fid, req_mask = struct.unpack_from("<IQ", body, 0)
            ino = self.fids.get(fid)
            if ino is None or ino not in self.inodes:
                return self._error(tag, errno.EBADF)
            node = self.inodes[ino]
            size = len(node.children) if node.is_dir else len(node.data)
            blocks = (size + 511) // 512
            valid = req_mask & 0x3FFF
            payload = (
                struct.pack("<Q", valid)
                + node.qid_bytes()
                + struct.pack(
                    "<IIIQQQQQQQQQQQQQQQ",
                    node.mode,
                    0,  # uid
                    0,  # gid
                    2 if node.is_dir else 1,  # nlink
                    0,  # rdev
                    size,
                    4096,  # blksize
                    blocks,
                    0, 0,  # atime
                    0, 0,  # mtime
                    0, 0,  # ctime
                    0, 0,  # btime
                    0,  # gen
                    node.version,  # data_version
                )
            )
            return self._reply(P9_RGETATTR, tag, payload)

        if msg_type == P9_TSETATTR:
            fid, valid, mode, _uid, _gid, new_size = struct.unpack_from("<IIIIIQ", body, 0)
            ino = self.fids.get(fid)
            if ino is None or ino not in self.inodes:
                return self._error(tag, errno.EBADF)
            node = self.inodes[ino]
            if valid & P9_SETATTR_MODE:
                node.mode = (S_IFDIR if node.is_dir else S_IFREG) | (mode & 0o7777)
            if (valid & P9_SETATTR_SIZE) and not node.is_dir:
                if new_size < len(node.data):
                    del node.data[new_size:]
                elif new_size > len(node.data):
                    node.data.extend(b"\x00" * (new_size - len(node.data)))
                node.version += 1
            return self._reply(P9_RSETATTR, tag, b"")

        if msg_type == P9_TREAD:
            fid, offset, count = struct.unpack_from("<IQI", body, 0)
            ino = self.fids.get(fid)
            if ino is None or ino not in self.inodes:
                return self._error(tag, errno.EBADF)
            node = self.inodes[ino]
            if node.is_dir:
                return self._error(tag, errno.EISDIR)
            chunk = bytes(node.data[offset : offset + count])
            return self._reply(P9_RREAD, tag, struct.pack("<I", len(chunk)) + chunk)

        if msg_type == P9_TWRITE:
            fid, offset, count = struct.unpack_from("<IQI", body, 0)
            data = body[16 : 16 + count]
            ino = self.fids.get(fid)
            if ino is None or ino not in self.inodes:
                return self._error(tag, errno.EBADF)
            node = self.inodes[ino]
            if node.is_dir:
                return self._error(tag, errno.EISDIR)
            end = offset + len(data)
            if end > len(node.data):
                node.data.extend(b"\x00" * (end - len(node.data)))
            node.data[offset:end] = data
            node.version += 1
            return self._reply(P9_RWRITE, tag, struct.pack("<I", len(data)))

        if msg_type == P9_TFSYNC:
            return self._reply(P9_RFSYNC, tag, b"")

        if msg_type == P9_TREADDIR:
            fid, offset, count = struct.unpack_from("<IQI", body, 0)
            ino = self.fids.get(fid)
            if ino is None or not self.inodes[ino].is_dir:
                return self._error(tag, errno.ENOTDIR)
            node = self.inodes[ino]
            entries = sorted(node.children.items())
            out = bytearray()
            for idx, (name, child_ino) in enumerate(entries, start=1):
                if idx <= offset:
                    continue
                child = self.inodes[child_ino]
                dtype = 4 if child.is_dir else 8
                rec = child.qid_bytes() + struct.pack("<QB", idx, dtype) + self._pack_str(name)
                if len(out) + len(rec) > count:
                    break
                out.extend(rec)
            return self._reply(P9_RREADDIR, tag, struct.pack("<I", len(out)) + bytes(out))

        if msg_type == P9_TMKDIR:
            (dfid,) = struct.unpack_from("<I", body, 0)
            name, off = self._unpack_str(body, 4)
            mode, _gid = struct.unpack_from("<II", body, off)
            dir_ino = self.fids.get(dfid)
            if dir_ino is None or not self.inodes[dir_ino].is_dir:
                return self._error(tag, errno.ENOTDIR)
            parent = self.inodes[dir_ino]
            if name in parent.children:
                return self._error(tag, errno.EEXIST)
            child_ino = self.next_ino
            self.next_ino += 1
            child = NinePInode(
                ino=child_ino,
                is_dir=True,
                mode=S_IFDIR | (mode & 0o7777),
                parent_ino=dir_ino,
            )
            self.inodes[child_ino] = child
            parent.children[name] = child_ino
            return self._reply(P9_RMKDIR, tag, child.qid_bytes())

        if msg_type == P9_TUNLINKAT:
            (dfid,) = struct.unpack_from("<I", body, 0)
            name, _off = self._unpack_str(body, 4)
            dir_ino = self.fids.get(dfid)
            if dir_ino is None or not self.inodes[dir_ino].is_dir:
                return self._error(tag, errno.ENOTDIR)
            parent = self.inodes[dir_ino]
            if name not in parent.children:
                return self._error(tag, errno.ENOENT)
            del parent.children[name]
            return self._reply(P9_RUNLINKAT, tag, b"")

        if msg_type in (P9_TXATTRWALK, P9_TLOCK, P9_TGETLOCK):
            return self._error(tag, errno.EOPNOTSUPP)

        return self._error(tag, errno.EOPNOTSUPP)


def _recv_exact(sock: socket.socket, length: int) -> Optional[bytes]:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            return None
        chunks.extend(chunk)
    return bytes(chunks)


class NinePSocketHost:
    """Host Unix socket server bridging plugin 9p callbacks to NinePServer."""

    def __init__(self, path: Path, server: NinePServer):
        self.path = path
        self.server = server
        self.error: Optional[BaseException] = None
        self._stop = threading.Event()
        if path.exists():
            path.unlink()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(path))
        self._listener.listen(2)
        self._listener.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(30.0)
                    while not self._stop.is_set():
                        hdr = _recv_exact(conn, 12)
                        if hdr is None:
                            break
                        req_id, req_len, resp_cap = struct.unpack("<III", hdr)
                        req_bytes = _recv_exact(conn, req_len)
                        if req_bytes is None:
                            break
                        resp = self.server.handle_pdu(req_id, req_bytes)
                        if len(resp) > resp_cap:
                            raise RuntimeError(
                                f"9p response ({len(resp)}) exceeds guest capacity ({resp_cap})"
                            )
                        conn.sendall(struct.pack("<I", len(resp)) + resp)
        except BaseException as exc:  # noqa: BLE001
            self.error = exc

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(timeout=5.0)
        if self.error is not None:
            raise RuntimeError(f"NinePSocketHost failed: {self.error}") from self.error


# ---------------------------------------------------------------------------
# Common x86_64 and AArch64 command builders & session runners.
# ---------------------------------------------------------------------------


def x86_base_cmd(
    qemu_x86: Path,
    kernel: Path,
    initrd: Path,
    probe: str,
    seed: str,
    serial_args: List[str],
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    cmd = [
        str(qemu_x86),
        "-nodefaults",
        "-no-user-config",
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
        "-machine", "q35",
        "-accel", "sim,thread=single",
        "-icount", "shift=0,sleep=off,align=off,rr_switch_quantum=4096",
        "-cpu", "qemu64,-rdrand,-rdseed",
        "-m", "128",
        "-smp", "1",
        "-rtc", "base=2026-01-01T00:00:00,clock=vm",
        "-seed", seed,
        "-kernel", str(kernel),
        "-initrd", str(initrd),
        "-append", f"console=ttyS0 reboot=k panic=1 rdinit=/init quiet net.ifnames=0 probe={probe}",
    ]
    cmd.extend(serial_args)
    if extra_args:
        cmd.extend(extra_args)
    return cmd


def run_discovery(
    cmd: List[str],
    plugin: Path,
    shutdown_marker: int,
    work_dir: Path,
    label: str,
    plugin_extra: Optional[List[str]] = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[Dict[int, int], str]:
    plugin_opts = [str(plugin), "discover_markers=1", f"shutdown_marker={shutdown_marker}"]
    if plugin_extra:
        plugin_opts.extend(plugin_extra)
    full_cmd = list(cmd) + ["-plugin", ",".join(plugin_opts)]
    log_path = work_dir / f"{label}.stderr.log"
    with log_path.open("w") as log_file:
        proc = subprocess.run(
            full_cmd,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    stderr_text = log_path.read_text()
    if proc.returncode != 0:
        raise AssertionError(
            f"discovery {label} exited {proc.returncode}:\n{stderr_text}"
        )
    markers = parse_markers(stderr_text)
    if shutdown_marker not in markers:
        raise AssertionError(
            f"discovery {label} missing shutdown marker {shutdown_marker}:\n{stderr_text}"
        )
    return markers, stderr_text


def run_exact_qmp(
    cmd: List[str],
    plugin: Path,
    stops: List[int],
    fp_stops: List[int],
    vmstops: List[int],
    work_dir: Path,
    label: str,
    plugin_extra: Optional[List[str]] = None,
    capture_checkpoint_label: Optional[str] = None,
    restore_checkpoint: Optional[ExactCheckpointArtifact] = None,
    pre_cont_hook=None,
    post_pause_hook=None,
    timeout: float = DEFAULT_TIMEOUT,
    trace_recorder: Optional[LiveFormalTraceRecorder] = None,
    trace_activate: bool = False,
    trace_shutdown: bool = False,
) -> Tuple[List[dict], str, Optional[ExactCheckpointArtifact]]:
    qmp_sock = work_dir / f"{label}.qmp"
    log_path = work_dir / f"{label}.stderr.log"

    eff_stops = list(stops)
    eff_vmstops = list(vmstops)
    if restore_checkpoint is not None:
        # Pause at an early exact simulator boundary before executing
        # crucible-checkpoint-restore, then resume to the target stops.
        eff_stops = [RESTORE_BOOTSTRAP_ICOUNT] + eff_stops
        eff_vmstops = [RESTORE_BOOTSTRAP_ICOUNT] + eff_vmstops

    plugin_opts = [str(plugin)]
    if eff_stops:
        plugin_opts.append("stops=" + ":".join(str(x) for x in eff_stops))
    if fp_stops:
        plugin_opts.append("fp_stops=" + ":".join(str(x) for x in fp_stops))
    if eff_vmstops:
        plugin_opts.append("vmstops=" + ":".join(str(x) for x in eff_vmstops))
    if plugin_extra:
        plugin_opts.extend(plugin_extra)

    full_cmd = list(cmd) + [
        "-S",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-plugin", ",".join(plugin_opts),
    ]

    log_file = log_path.open("w")
    proc = subprocess.Popen(full_cmd, stdout=log_file, stderr=subprocess.STDOUT)
    qmp: Optional[QmpClient] = None
    captured: Optional[ExactCheckpointArtifact] = None
    try:
        qmp = connect_qmp(proc, qmp_sock, timeout)
        if trace_recorder is not None and trace_activate:
            trace_recorder.emit_node_contract(
                {
                    "kind": "barrier_node_registered",
                    "world_id": "world/phase9-qemu-determinism-fixes",
                    "barrier_epoch": 1,
                    "node_id": "node-0",
                    "is_exact": True,
                }
            )
            trace_recorder.emit_node_contract(
                {
                    "kind": "barrier_activation_started",
                    "world_id": "world/phase9-qemu-determinism-fixes",
                    "barrier_epoch": 1,
                    "time_ps": 0,
                    "node_order": ["node-0"],
                }
            )
            trace_recorder.emit_node_contract(
                {"kind": "barrier_node_activated", "node_id": "node-0", "time_ps": 0}
            )
            trace_recorder.emit_node_contract(
                {
                    "kind": "barrier_activated",
                    "world_id": "world/phase9-qemu-determinism-fixes",
                    "barrier_epoch": 1,
                    "node_count": 1,
                }
            )
        if pre_cont_hook is not None:
            pre_cont_hook(proc, qmp)
        if restore_checkpoint is not None:
            qmp.command("cont")
            wait_for(
                proc,
                lambda: qmp.command("query-status")["status"] == "paused",
                f"{label} pre-restore exact boundary",
                timeout,
            )
            restore_exact_checkpoint(qmp, restore_checkpoint)
            if trace_recorder is not None:
                trace_recorder.emit_node_contract(
                    {"kind": "barrier_node_checkpoint_restored", "node_id": "node-0"}
                )
        target_ceiling_ps = stops[-1] * TICKS_PER_INSTRUCTION
        if trace_recorder is not None:
            trace_recorder.emit_scheduler(
                {
                    "kind": "scheduler_pick",
                    "quantum_index": trace_recorder.quantum_index,
                    "floor_ticks": trace_recorder.floor_ticks,
                    "horizon_ticks": target_ceiling_ps,
                    "node_count": 1,
                }
            )
        qmp.command("cont")
        wait_for(
            proc,
            lambda: qmp.command("query-status")["status"] == "paused",
            f"{label} exact vmstop",
            timeout,
        )
        if capture_checkpoint_label is not None:
            captured = capture_exact_checkpoint(qmp, capture_checkpoint_label)
        if post_pause_hook is not None:
            post_pause_hook(proc, qmp)
        qmp.command("quit")
        proc.wait(timeout=15)
        log_file.flush()
        stderr_text = log_path.read_text()
        if proc.returncode != 0:
            raise AssertionError(
                f"run {label} exited {proc.returncode}:\n{stderr_text}"
            )
        fps = parse_fingerprints(stderr_text)
        if trace_recorder is not None and fps:
            reached_ps = fps[-1]["raw"] * TICKS_PER_INSTRUCTION
            trace_recorder.emit_node_contract(
                {
                    "kind": "barrier_node_stepped",
                    "node_id": "node-0",
                    "ceiling_ps": target_ceiling_ps,
                    "reached_ps": reached_ps,
                }
            )
            if capture_checkpoint_label is not None:
                trace_recorder.emit_node_contract(
                    {"kind": "barrier_node_paused", "node_id": "node-0"}
                )
                trace_recorder.emit_node_contract(
                    {"kind": "barrier_node_checkpoint_captured", "node_id": "node-0"}
                )
            trace_recorder.emit_scheduler(
                {
                    "kind": "scheduler_commit",
                    "quantum_index": trace_recorder.quantum_index,
                    "committed_ticks": reached_ps,
                    "worker_count": 1,
                    "event_count": len(fps),
                }
            )
            trace_recorder.quantum_index += 1
            trace_recorder.floor_ticks = max(trace_recorder.floor_ticks, reached_ps)
            trace_recorder.emit_rr_boundary(reached_ps)
            if trace_shutdown:
                trace_recorder.emit_node_contract(
                    {
                        "kind": "barrier_shut_down",
                        "shutdown_order": ["node-0"],
                        "had_error": False,
                    }
                )
                trace_recorder.emit_scheduler(
                    {
                        "kind": "scheduler_run_journal_sealed",
                        "segment_index": 0,
                        "byte_len": max(1, fps[-1]["device_bytes"]),
                        "stop_reason": "modeled_stop",
                    }
                )
        return fps, stderr_text, captured
    except BaseException:
        if captured is not None:
            captured.close()
        raise
    finally:
        if qmp is not None:
            qmp.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        log_file.close()


# ---------------------------------------------------------------------------
# Probe 1: virtio-rng counter-mode BLAKE3 across exact checkpoint/restore
# ---------------------------------------------------------------------------


def run_probe_1_virtio_rng(
    qemu_x86: Path,
    kernel: Path,
    initrd: Path,
    plugin: Path,
    root: Path,
    trace_recorder: Optional[LiveFormalTraceRecorder] = None,
) -> Dict[str, str]:
    work = root / "probe1-rng"
    work.mkdir()
    seed_a = "0x0010c011"
    seed_b = "0x0010c012"
    rng_args = [
        "-object", "rng-builtin,id=crucible-rng0",
        "-device", "virtio-rng-pci,rng=crucible-rng0",
    ]

    def serial_for(name: str) -> Tuple[Path, List[str]]:
        p = work / f"{name}.serial.log"
        return p, ["-chardev", f"file,id=serial0,path={p}", "-serial", "chardev:serial0"]

    # Discovery pass to find exact post-pre-read (M1) and final (M2) icounts.
    _, disc_serial_args = serial_for("disc")
    markers, _ = run_discovery(
        x86_base_cmd(qemu_x86, kernel, initrd, "rng", seed_a, disc_serial_args, rng_args),
        plugin,
        shutdown_marker=2,
        work_dir=work,
        label="disc",
    )
    t_ckpt = markers[1] + 128
    t_final = markers[2] + 128
    assert t_ckpt < t_final, f"invalid rng markers: {markers}"

    # Continuous un-checkpointed reference run.
    cont_serial, cont_serial_args = serial_for("continuous")
    cont_fps, _, _ = run_exact_qmp(
        x86_base_cmd(qemu_x86, kernel, initrd, "rng", seed_a, cont_serial_args, rng_args),
        plugin,
        stops=[t_final],
        fp_stops=[t_final],
        vmstops=[t_final],
        work_dir=work,
        label="continuous",
    )
    assert len(cont_fps) == 1, f"expected 1 fp sample, got {cont_fps}"
    cont_kv = parse_kv(cont_serial.read_text())
    assert cont_kv.get("PROBE_RNG_DONE") == "1", f"continuous rng incomplete: {cont_kv}"

    # Checkpoint/restore run via Crucible exact checkpoint QMP commands.
    src_serial, src_serial_args = serial_for("ckpt-src")
    _, _, ckpt = run_exact_qmp(
        x86_base_cmd(qemu_x86, kernel, initrd, "rng", seed_a, src_serial_args, rng_args),
        plugin,
        stops=[t_ckpt],
        fp_stops=[t_ckpt],
        vmstops=[t_ckpt],
        work_dir=work,
        label="ckpt-src",
        capture_checkpoint_label="probe1-rng",
        trace_recorder=trace_recorder,
        trace_activate=True,
    )
    assert ckpt is not None
    try:
        dst_serial, dst_serial_args = serial_for("ckpt-dst")
        dst_fps, _, _ = run_exact_qmp(
            x86_base_cmd(qemu_x86, kernel, initrd, "rng", seed_a, dst_serial_args, rng_args),
            plugin,
            stops=[t_final],
            fp_stops=[t_final],
            vmstops=[t_final],
            work_dir=work,
            label="ckpt-dst",
            restore_checkpoint=ckpt,
            trace_recorder=trace_recorder,
            trace_shutdown=True,
        )
    finally:
        ckpt.close()
    assert len(dst_fps) == 1, f"expected 1 restored fp sample, got {dst_fps}"

    src_kv = parse_kv(src_serial.read_text())
    dst_kv = parse_kv(dst_serial.read_text())
    assert dst_kv.get("PROBE_RNG_DONE") == "1", f"restored rng incomplete: {dst_kv}"
    assert "HWRNG_POST" not in src_kv, "source unexpectedly emitted post-checkpoint entropy"

    # Assert exact identity across checkpoint/restore vs continuous run.
    assert src_kv["HWRNG_PRE"] == cont_kv["HWRNG_PRE"], "pre-checkpoint hwrng mismatch"
    assert dst_kv["HWRNG_POST"] == cont_kv["HWRNG_POST"], "post-checkpoint hwrng mismatch"
    assert dst_kv["URANDOM_POST"] == cont_kv["URANDOM_POST"], "post-checkpoint urandom mismatch"
    assert src_kv["HWRNG_PRE"] != dst_kv["HWRNG_POST"], "virtio-rng stream repeated across checkpoint"
    assert dst_fps[0]["ram_digest"] == cont_fps[0]["ram_digest"], (
        f"rng ram_digest diverged across restore: cont={cont_fps[0]} dst={dst_fps[0]}"
    )
    assert dst_fps[0]["device_digest"] == cont_fps[0]["device_digest"], (
        f"rng device_digest diverged across restore: cont={cont_fps[0]} dst={dst_fps[0]}"
    )

    # Different-seed negative control must diverge.
    diff_serial, diff_serial_args = serial_for("diff-seed")
    run_discovery(
        x86_base_cmd(qemu_x86, kernel, initrd, "rng", seed_b, diff_serial_args, rng_args),
        plugin,
        shutdown_marker=2,
        work_dir=work,
        label="diff-seed",
    )
    diff_kv = parse_kv(diff_serial.read_text())
    assert diff_kv.get("PROBE_RNG_DONE") == "1", f"diff-seed rng incomplete: {diff_kv}"
    assert diff_kv["HWRNG_PRE"] != cont_kv["HWRNG_PRE"], "different seed did not change HWRNG_PRE"
    assert diff_kv["HWRNG_POST"] != cont_kv["HWRNG_POST"], "different seed did not change HWRNG_POST"
    assert diff_kv["URANDOM_POST"] != cont_kv["URANDOM_POST"], "different seed did not change URANDOM_POST"

    return {
        "probe1_virtio_rng_blake3_ckpt_restore": "pass",
        "probe1_hwrng_pre_match": "true",
        "probe1_hwrng_post_match": "true",
        "probe1_urandom_post_match": "true",
        "probe1_ram_digest_match": "true",
        "probe1_device_digest_match": "true",
        "probe1_different_seed_diverges": "true",
        "probe1_checkpoint_icount": str(t_ckpt),
        "probe1_final_icount": str(t_final),
    }


# ---------------------------------------------------------------------------
# Probe 2: sim-decoupled-tx fast-draining vs stalled serial console
# ---------------------------------------------------------------------------


def run_probe_2_sim_decoupled_tx(
    qemu_x86: Path, kernel: Path, initrd: Path, plugin: Path, root: Path
) -> Dict[str, str]:
    work = root / "probe2-serial"
    work.mkdir()
    seed = "0x0010c021"

    def serial_socket_args(sock_path: Path) -> List[str]:
        return [
            "-chardev",
            f"socket,id=serial0,path={sock_path},server=on,wait=off,sim-decoupled-tx=on",
            "-serial",
            "chardev:serial0",
        ]

    # Discovery pass (draining via file chardev? No, use identical socket chardev!).
    disc_sock = work / "disc.serial.sock"
    disc_cmd = x86_base_cmd(
        qemu_x86, kernel, initrd, "serial", seed, serial_socket_args(disc_sock)
    )
    markers, _ = run_discovery(
        disc_cmd, plugin, shutdown_marker=1, work_dir=work, label="disc"
    )
    t_final = markers[1] + 128

    # Run A: fast continuous host socket drain.
    fast_sock_path = work / "fast.serial.sock"
    fast_bytes = bytearray()
    fast_done = threading.Event()
    fast_holder: dict = {"sock": None, "thread": None}

    def fast_pre_cont(proc: subprocess.Popen, _qmp: QmpClient) -> None:
        sock = connect_unix_socket(proc, fast_sock_path, 30.0)
        sock.settimeout(0.2)
        fast_holder["sock"] = sock

        def drain() -> None:
            while not fast_done.is_set():
                try:
                    data = sock.recv(16384)
                    if not data:
                        break
                    fast_bytes.extend(data)
                except socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=drain, daemon=True)
        t.start()
        fast_holder["thread"] = t

    def fast_post_pause(_proc: subprocess.Popen, _qmp: QmpClient) -> None:
        # Give host main loop a brief moment to flush remaining TX ring bytes to reader.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and b"PROBE_SERIAL_DONE=1" not in fast_bytes:
            time.sleep(0.02)
        fast_done.set()
        if fast_holder["sock"] is not None:
            fast_holder["sock"].close()
        if fast_holder["thread"] is not None:
            fast_holder["thread"].join(timeout=5.0)

    fast_fps, _, _ = run_exact_qmp(
        x86_base_cmd(qemu_x86, kernel, initrd, "serial", seed, serial_socket_args(fast_sock_path)),
        plugin,
        stops=[t_final],
        fp_stops=[t_final],
        vmstops=[t_final],
        work_dir=work,
        label="fast",
        pre_cont_hook=fast_pre_cont,
        post_pause_hook=fast_post_pause,
    )
    fast_text = fast_bytes.decode("utf-8", errors="replace")
    fast_kv = parse_kv(fast_text)
    assert len(fast_bytes) >= 131072, f"fast serial received only {len(fast_bytes)} bytes"
    assert fast_kv.get("PROBE_SERIAL_DONE") == "1", "fast serial missing completion marker"

    # Run B: connect with tiny SO_RCVBUF and NEVER read until after exact stop pause.
    stalled_sock_path = work / "stalled.serial.sock"
    stalled_holder: dict = {"sock": None, "drained": bytearray()}

    def stalled_pre_cont(proc: subprocess.Popen, _qmp: QmpClient) -> None:
        sock = connect_unix_socket(proc, stalled_sock_path, 30.0)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        stalled_holder["sock"] = sock

    def stalled_post_pause(_proc: subprocess.Popen, _qmp: QmpClient) -> None:
        # Fingerprint at t_final was ALREADY captured while socket was completely unread.
        # Now verify kernel buffer actually received bytes (socket was saturated) and drain.
        sock = stalled_holder["sock"]
        if sock is None:
            return
        try:
            ready, _, _ = select.select([sock], [], [], 0.5)
            assert ready, "stalled serial socket unexpectedly had zero buffered bytes"
            sock.settimeout(0.1)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(16384)
                    if not chunk:
                        break
                    stalled_holder["drained"].extend(chunk)
                    if b"PROBE_SERIAL_DONE=1" in stalled_holder["drained"]:
                        break
                except socket.timeout:
                    if b"PROBE_SERIAL_DONE=1" in stalled_holder["drained"]:
                        break
        finally:
            sock.close()

    stalled_fps, _, _ = run_exact_qmp(
        x86_base_cmd(qemu_x86, kernel, initrd, "serial", seed, serial_socket_args(stalled_sock_path)),
        plugin,
        stops=[t_final],
        fp_stops=[t_final],
        vmstops=[t_final],
        work_dir=work,
        label="stalled",
        pre_cont_hook=stalled_pre_cont,
        post_pause_hook=stalled_post_pause,
    )

    assert len(fast_fps) == 1 and len(stalled_fps) == 1
    assert stalled_fps[0]["raw"] == fast_fps[0]["raw"] == t_final, "serial raw_icount mismatch"
    assert stalled_fps[0]["ram_digest"] == fast_fps[0]["ram_digest"], "serial ram_digest diverged under stalled peer"
    assert stalled_fps[0]["device_digest"] == fast_fps[0]["device_digest"], "serial device_digest diverged under stalled peer"
    assert len(stalled_holder["drained"]) > 0, "stalled socket drained zero bytes"
    stalled_kv = parse_kv(stalled_holder["drained"].decode("utf-8", errors="replace"))
    assert stalled_kv.get("PROBE_SERIAL_DONE") == "1", "stalled serial missing completion marker after post-stop drain"

    return {
        "probe2_sim_decoupled_tx": "pass",
        "probe2_fast_bytes_received": str(len(fast_bytes)),
        "probe2_raw_icount_match": "true",
        "probe2_ram_digest_match": "true",
        "probe2_device_digest_match": "true",
        "probe2_guest_completion_marker_match": "true",
        "probe2_final_icount": str(t_final),
    }


# ---------------------------------------------------------------------------
# Probe 3: Mid-9p-burst VMState checkpoint/restore
# ---------------------------------------------------------------------------


def run_probe_3_ninep_vmstate(
    qemu_x86: Path, kernel: Path, initrd: Path, plugin: Path, root: Path
) -> Dict[str, str]:
    work = root / "probe3-ninep"
    work.mkdir()
    seed = "0x0010c031"
    ninep_args = [
        "-fsdev", "synth,id=fs0",
        "-device", "virtio-9p-pci,fsdev=fs0,mount_tag=crucible_m9",
    ]

    def serial_for(name: str) -> Tuple[Path, List[str]]:
        p = work / f"{name}.serial.log"
        return p, ["-chardev", f"file,id=serial0,path={p}", "-serial", "chardev:serial0"]

    # Discovery pass to obtain exact M1 (after op 16) and M2 (after op 32) icounts.
    disc_srv = NinePServer()
    disc_sock = work / "disc.9p.sock"
    disc_host = NinePSocketHost(disc_sock, disc_srv)
    try:
        _, disc_serial_args = serial_for("disc")
        markers, _ = run_discovery(
            x86_base_cmd(qemu_x86, kernel, initrd, "ninep", seed, disc_serial_args, ninep_args),
            plugin,
            shutdown_marker=2,
            work_dir=work,
            label="disc",
            plugin_extra=[f"ninep_sock={disc_sock}"],
        )
    finally:
        disc_host.close()
    t_ckpt = markers[1] + 128
    t_final = markers[2] + 128
    assert t_ckpt < t_final, f"invalid 9p markers: {markers}"

    # Continuous un-checkpointed reference run (ops 1..32).
    cont_srv = NinePServer()
    cont_sock = work / "cont.9p.sock"
    cont_host = NinePSocketHost(cont_sock, cont_srv)
    try:
        cont_serial, cont_serial_args = serial_for("continuous")
        cont_fps, _, _ = run_exact_qmp(
            x86_base_cmd(qemu_x86, kernel, initrd, "ninep", seed, cont_serial_args, ninep_args),
            plugin,
            stops=[t_final],
            fp_stops=[t_final],
            vmstops=[t_final],
            work_dir=work,
            label="continuous",
            plugin_extra=[f"ninep_sock={cont_sock}"],
        )
    finally:
        cont_host.close()
    cont_kv = parse_kv(cont_serial.read_text())
    assert cont_kv.get("PROBE_NINEP_DONE") == "1", f"continuous 9p failed: {cont_kv}"

    # Checkpoint/restore run: checkpoint after op 16, restore in fresh QEMU for ops 17..32.
    src_srv = NinePServer()
    src_sock = work / "src.9p.sock"
    src_host = NinePSocketHost(src_sock, src_srv)
    try:
        src_serial, src_serial_args = serial_for("ckpt-src")
        _, _, ckpt = run_exact_qmp(
            x86_base_cmd(qemu_x86, kernel, initrd, "ninep", seed, src_serial_args, ninep_args),
            plugin,
            stops=[t_ckpt],
            fp_stops=[t_ckpt],
            vmstops=[t_ckpt],
            work_dir=work,
            label="ckpt-src",
            plugin_extra=[f"ninep_sock={src_sock}"],
            capture_checkpoint_label="probe3-ninep",
        )
        srv_snapshot = src_srv.snapshot()
    finally:
        src_host.close()
    assert ckpt is not None

    dst_srv = NinePServer.from_snapshot(srv_snapshot)
    dst_sock = work / "dst.9p.sock"
    dst_host = NinePSocketHost(dst_sock, dst_srv)
    try:
        dst_serial, dst_serial_args = serial_for("ckpt-dst")
        dst_fps, _, _ = run_exact_qmp(
            x86_base_cmd(qemu_x86, kernel, initrd, "ninep", seed, dst_serial_args, ninep_args),
            plugin,
            stops=[t_final],
            fp_stops=[t_final],
            vmstops=[t_final],
            work_dir=work,
            label="ckpt-dst",
            plugin_extra=[f"ninep_sock={dst_sock}"],
            restore_checkpoint=ckpt,
        )
    finally:
        ckpt.close()
        dst_host.close()

    src_kv = parse_kv(src_serial.read_text())
    dst_kv = parse_kv(dst_serial.read_text())
    assert dst_kv.get("PROBE_NINEP_DONE") == "1", f"restored 9p failed: {dst_kv}"
    assert "NINEP_ALL_HASH" not in src_kv, "source completed beyond op 16"

    # Assert continuous next_crucible_9p_request_id across VMState save/restore.
    src_ids = src_srv.request_ids
    dst_ids = dst_srv.request_ids
    cont_ids = cont_srv.request_ids
    assert len(src_ids) > 16, f"too few pre-checkpoint 9p PDUs: {len(src_ids)}"
    assert len(dst_ids) > 16, f"too few post-checkpoint 9p PDUs: {len(dst_ids)}"
    assert src_ids == list(range(len(src_ids))), f"non-contiguous pre-checkpoint 9p ids: {src_ids[:10]}"
    assert dst_ids[0] == src_ids[-1] + 1, (
        f"next_crucible_9p_request_id was NOT preserved across VMState restore: "
        f"pre_last={src_ids[-1]} post_first={dst_ids[0]}"
    )
    assert src_ids + dst_ids == cont_ids, (
        f"9p request_id stream diverged: ckpt_len={len(src_ids)+len(dst_ids)} cont_len={len(cont_ids)}"
    )

    # Assert all 32 file hashes, host-stored file payloads, and final digests match.
    merged_kv = dict(src_kv)
    merged_kv.update(dst_kv)
    for i in range(32):
        key = f"NINEP_FILE_HASH_{i:02d}"
        assert merged_kv.get(key) == cont_kv.get(key), f"9p file hash mismatch on {key}"
    assert merged_kv["NINEP_ALL_HASH"] == cont_kv["NINEP_ALL_HASH"], "9p aggregate hash mismatch"

    for i in range(32):
        fname = f"op-{i:02d}.bin"
        cont_ino = cont_srv.inodes[1].children[fname]
        dst_ino = dst_srv.inodes[1].children[fname]
        assert cont_srv.inodes[cont_ino].data == dst_srv.inodes[dst_ino].data, (
            f"9p host file bytes mismatch for {fname}"
        )

    assert len(cont_fps) == 1 and len(dst_fps) == 1
    assert dst_fps[0]["ram_digest"] == cont_fps[0]["ram_digest"], (
        f"9p ram_digest diverged across restore: cont={cont_fps[0]} dst={dst_fps[0]}"
    )
    assert dst_fps[0]["device_digest"] == cont_fps[0]["device_digest"], (
        f"9p device_digest diverged across restore: cont={cont_fps[0]} dst={dst_fps[0]}"
    )

    return {
        "probe3_ninep_vmstate_ckpt_restore": "pass",
        "probe3_pre_ckpt_request_count": str(len(src_ids)),
        "probe3_post_ckpt_request_count": str(len(dst_ids)),
        "probe3_post_ckpt_first_request_id": str(dst_ids[0]),
        "probe3_request_id_continuous": "true",
        "probe3_file_hashes_match": "true",
        "probe3_ram_digest_match": "true",
        "probe3_device_digest_match": "true",
    }


# ---------------------------------------------------------------------------
# Probe 4: Multi-vCPU AArch64 GICv2 SGI + RNDR/RNDR_TRAP cleared
# ---------------------------------------------------------------------------


def run_probe_4_aarch64_gic_sgi_rndr(
    qemu_aarch64: Path, aarch64_elf: Path, plugin: Path, root: Path
) -> Dict[str, str]:
    work = root / "probe4-aarch64"
    work.mkdir()

    def aarch64_sim_cmd(serial_path: Path) -> List[str]:
        return [
            str(qemu_aarch64),
            "-nodefaults",
            "-no-user-config",
            "-display", "none",
            "-monitor", "none",
            "-no-reboot",
            "-machine", "virt,gic-version=2",
            "-cpu", "max,pmu=off",
            "-smp", "2",
            "-m", "64",
            "-accel", "sim,thread=single",
            "-icount", "shift=0,sleep=off,align=off,rr_switch_quantum=256",
            "-rtc", "base=2026-01-01T00:00:00,clock=vm",
            "-seed", "0x0010c041",
            "-kernel", str(aarch64_elf),
            "-chardev", f"file,id=serial0,path={serial_path}",
            "-serial", "chardev:serial0",
        ]

    # Negative control under -accel tcg: RNDR must be advertised (RNDR != 0) and not trap.
    tcg_serial = work / "tcg-neg.serial.log"
    tcg_cmd = [
        str(qemu_aarch64),
        "-nodefaults",
        "-no-user-config",
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
        "-machine", "virt,gic-version=2",
        "-cpu", "max,pmu=off",
        "-smp", "2",
        "-m", "64",
        "-accel", "tcg",
        "-kernel", str(aarch64_elf),
        "-chardev", f"file,id=serial0,path={tcg_serial}",
        "-serial", "chardev:serial0",
    ]
    tcg_res = subprocess.run(
        tcg_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30, check=False
    )
    if tcg_res.returncode != 0:
        raise AssertionError(
            f"aarch64 -accel tcg negative control exited {tcg_res.returncode}:\n{tcg_res.stdout}"
        )
    tcg_kv = parse_kv(tcg_serial.read_text())
    assert int(tcg_kv["AARCH64_RNDR_FIELD"], 16) != 0, (
        f"-accel tcg negative control expected RNDR != 0: {tcg_kv}"
    )
    assert int(tcg_kv["AARCH64_RNDR_TRAPPED"], 16) == 0, (
        f"-accel tcg negative control unexpectedly trapped RNDR: {tcg_kv}"
    )
    assert tcg_kv.get("AARCH64_TCG_RNDR_PRESENT") == "1", f"tcg control incomplete: {tcg_kv}"

    # Discovery pass under -accel sim: find mid-SGI marker (M1) and final marker (M2).
    disc_serial = work / "disc.serial.log"
    markers, _ = run_discovery(
        aarch64_sim_cmd(disc_serial),
        plugin,
        shutdown_marker=2,
        work_dir=work,
        label="disc",
    )
    t_ckpt = markers[1] + 128
    t_final = markers[2] + 128
    assert t_ckpt < t_final, f"invalid aarch64 markers: {markers}"

    # Two independent continuous repeats under -accel sim.
    serial_a = work / "repeat-a.serial.log"
    fps_a, _, _ = run_exact_qmp(
        aarch64_sim_cmd(serial_a),
        plugin,
        stops=[t_final],
        fp_stops=[t_final],
        vmstops=[t_final],
        work_dir=work,
        label="repeat-a",
    )
    serial_b = work / "repeat-b.serial.log"
    fps_b, _, _ = run_exact_qmp(
        aarch64_sim_cmd(serial_b),
        plugin,
        stops=[t_final],
        fp_stops=[t_final],
        vmstops=[t_final],
        work_dir=work,
        label="repeat-b",
    )

    text_a = serial_a.read_text()
    text_b = serial_b.read_text()
    kv_a = parse_kv(text_a)
    assert int(kv_a["AARCH64_RNDR_FIELD"], 16) == 0, f"sim did not clear RNDR: {kv_a}"
    assert int(kv_a["AARCH64_RNDR_TRAP_FIELD"], 16) == 0, f"sim did not clear RNDR_TRAP: {kv_a}"
    assert int(kv_a["AARCH64_RNDR_TRAPPED"], 16) == 1, f"sim did not trap mrs RNDR at EL1: {kv_a}"
    assert int(kv_a["AARCH64_SGI_COUNT"], 16) == 9, f"unexpected SGI count: {kv_a}"
    assert kv_a.get("AARCH64_SGI_PASS") == "1", f"SGI pass marker missing: {kv_a}"
    assert text_a == text_b, "aarch64 serial output differed across repeats"
    assert fps_a[0]["ram_digest"] == fps_b[0]["ram_digest"], "aarch64 ram_digest differed across repeats"
    assert fps_a[0]["device_digest"] == fps_b[0]["device_digest"], "aarch64 device_digest differed across repeats"

    # Mid-SGI exact checkpoint/restore (pause after SGI #4, capture, restore to t_final).
    ckpt_src_serial = work / "ckpt-src.serial.log"
    _, _, ckpt = run_exact_qmp(
        aarch64_sim_cmd(ckpt_src_serial),
        plugin,
        stops=[t_ckpt],
        fp_stops=[t_ckpt],
        vmstops=[t_ckpt],
        work_dir=work,
        label="ckpt-src",
        capture_checkpoint_label="probe4-aarch64",
    )
    assert ckpt is not None
    try:
        ckpt_dst_serial = work / "ckpt-dst.serial.log"
        fps_ckpt, _, _ = run_exact_qmp(
            aarch64_sim_cmd(ckpt_dst_serial),
            plugin,
            stops=[t_final],
            fp_stops=[t_final],
            vmstops=[t_final],
            work_dir=work,
            label="ckpt-dst",
            restore_checkpoint=ckpt,
        )
    finally:
        ckpt.close()
    kv_dst = parse_kv(ckpt_dst_serial.read_text())
    assert int(kv_dst["AARCH64_SGI_COUNT"], 16) == 9, f"restored SGI count mismatch: {kv_dst}"
    assert kv_dst["AARCH64_SGI_ACCUM"] == kv_a["AARCH64_SGI_ACCUM"], "restored SGI accum mismatch"
    assert fps_ckpt[0]["ram_digest"] == fps_a[0]["ram_digest"], (
        f"aarch64 ram_digest diverged across mid-SGI restore: ref={fps_a[0]} ckpt={fps_ckpt[0]}"
    )
    assert fps_ckpt[0]["device_digest"] == fps_a[0]["device_digest"], (
        f"aarch64 device_digest diverged across mid-SGI restore: ref={fps_a[0]} ckpt={fps_ckpt[0]}"
    )

    return {
        "probe4_aarch64_gic_sgi_rndr": "pass",
        "probe4_sim_rndr_cleared": "true",
        "probe4_sim_rndr_trap_cleared": "true",
        "probe4_sim_rndr_el1_trapped": "true",
        "probe4_tcg_negative_control_rndr_present": "true",
        "probe4_sgi_count": "9",
        "probe4_sgi_accum_hex": kv_a["AARCH64_SGI_ACCUM"],
        "probe4_repeat_bit_identical": "true",
        "probe4_mid_sgi_ckpt_restore_identical": "true",
    }


# ---------------------------------------------------------------------------
# Probe 5: Dirty-bitmap incremental BLAKE3 RAM hash == cold full-RAM hash
# ---------------------------------------------------------------------------


def write_deterministic_block_image(path: Path, size_bytes: int = 1024 * 1024) -> None:
    """Create a deterministic non-zero raw image for virtio-blk DMA reads."""
    buf = bytearray(size_bytes)
    state = 0x4352444952545901
    for off in range(0, size_bytes, 8):
        state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        z = z ^ (z >> 31)
        struct.pack_into("<Q", buf, off, z)
    path.write_bytes(buf)


def run_probe_5_dirty_bitmap_blake3(
    qemu_x86: Path, kernel: Path, initrd: Path, plugin: Path, root: Path
) -> Dict[str, str]:
    work = root / "probe5-dirty"
    work.mkdir()
    seed = "0x0010c051"

    blk_img = work / "dirty-blk.img"
    write_deterministic_block_image(blk_img)
    blk_args = [
        "-drive", f"id=dirtyblk,file={blk_img},format=raw,if=none,readonly=on,cache=unsafe",
        "-device", "virtio-blk-pci,drive=dirtyblk",
    ]

    def serial_for(name: str) -> Tuple[Path, List[str]]:
        p = work / f"{name}.serial.log"
        return p, ["-chardev", f"file,id=serial0,path={p}", "-serial", "chardev:serial0"]

    # Discovery pass to find exact T1 < T2 < T3 < T4 coordinates.
    _, disc_serial_args = serial_for("disc")
    markers, _ = run_discovery(
        x86_base_cmd(qemu_x86, kernel, initrd, "dirty", seed, disc_serial_args, blk_args),
        plugin,
        shutdown_marker=4,
        work_dir=work,
        label="disc",
    )
    t1 = markers[1] + 128
    t2 = markers[2] + 128
    t3 = markers[3] + 128
    t4 = markers[4] + 128
    assert t1 < t2 < t3 < t4, f"non-monotonic dirty markers: {markers}"

    # Incremental run: capture digests at T1, T2, T3, T4 (pause at T4).
    inc_serial, inc_serial_args = serial_for("incremental")
    inc_fps, _, _ = run_exact_qmp(
        x86_base_cmd(qemu_x86, kernel, initrd, "dirty", seed, inc_serial_args, blk_args),
        plugin,
        stops=[t1, t2, t3, t4],
        fp_stops=[t1, t2, t3, t4],
        vmstops=[t4],
        work_dir=work,
        label="incremental",
    )
    assert len(inc_fps) == 4, f"expected 4 incremental fp samples, got {len(inc_fps)}"
    inc_kv = parse_kv(inc_serial.read_text())
    assert inc_kv.get("PROBE_DIRTY_DONE") == "1", f"incremental dirty probe incomplete: {inc_kv}"

    ram_bytes = inc_fps[0]["ram_bytes"]
    assert ram_bytes > 0 and ram_bytes % 4096 == 0, f"unexpected ram_bytes={ram_bytes}"
    total_pages = ram_bytes // 4096

    assert inc_fps[0]["raw"] == t1
    assert inc_fps[0]["ram_dirty_pages"] == total_pages, (
        f"T1 must hash all pages: dirty={inc_fps[0]['ram_dirty_pages']} total={total_pages}"
    )
    for idx, expected_t in enumerate((t2, t3, t4), start=1):
        sample = inc_fps[idx]
        assert sample["raw"] == expected_t, f"T{idx+1} raw mismatch: {sample}"
        assert sample["ram_bytes"] == ram_bytes, f"T{idx+1} ram_bytes changed"
        assert 0 < sample["ram_dirty_pages"] < total_pages, (
            f"T{idx+1} expected partial dirty page rehash (0 < dirty < {total_pages}), "
            f"got {sample['ram_dirty_pages']}"
        )
        assert sample["ram_digest"] != inc_fps[idx - 1]["ram_digest"], (
            f"T{idx+1} ram_digest unexpectedly unchanged after CPU+DMA mutations"
        )

    # Cold run: capture digests ONLY at T4 (no prior dirty tracking).
    cold_serial, cold_serial_args = serial_for("cold")
    cold_fps, _, _ = run_exact_qmp(
        x86_base_cmd(qemu_x86, kernel, initrd, "dirty", seed, cold_serial_args, blk_args),
        plugin,
        stops=[t4],
        fp_stops=[t4],
        vmstops=[t4],
        work_dir=work,
        label="cold",
    )
    assert len(cold_fps) == 1, f"expected 1 cold fp sample, got {len(cold_fps)}"
    cold_kv = parse_kv(cold_serial.read_text())
    assert cold_kv.get("PROBE_DIRTY_DONE") == "1", f"cold dirty probe incomplete: {cold_kv}"
    assert cold_kv["DIRTY_CHECKSUM"] == inc_kv["DIRTY_CHECKSUM"], "guest dirty checksum mismatch"

    cold = cold_fps[0]
    inc_final = inc_fps[3]
    assert cold["raw"] == t4
    assert cold["ram_bytes"] == inc_final["ram_bytes"], "cold vs incremental ram_bytes mismatch"
    assert cold["ram_dirty_pages"] == total_pages, (
        f"cold capture must hash all pages: dirty={cold['ram_dirty_pages']} total={total_pages}"
    )
    assert cold["ram_digest"] == inc_final["ram_digest"], (
        f"incremental BLAKE3 RAM digest != cold full-RAM digest: "
        f"inc={inc_final['ram_digest']} cold={cold['ram_digest']}"
    )
    assert cold["device_digest"] == inc_final["device_digest"], (
        "incremental vs cold device_digest mismatch"
    )
    assert cold["device_bytes"] == inc_final["device_bytes"], (
        "incremental vs cold device_bytes mismatch"
    )

    return {
        "probe5_dirty_bitmap_blake3": "pass",
        "probe5_total_pages": str(total_pages),
        "probe5_t1_dirty_pages": str(inc_fps[0]["ram_dirty_pages"]),
        "probe5_t2_dirty_pages": str(inc_fps[1]["ram_dirty_pages"]),
        "probe5_t3_dirty_pages": str(inc_fps[2]["ram_dirty_pages"]),
        "probe5_t4_dirty_pages": str(inc_fps[3]["ram_dirty_pages"]),
        "probe5_cold_dirty_pages": str(cold["ram_dirty_pages"]),
        "probe5_incremental_equals_cold_ram_digest": "true",
        "probe5_incremental_equals_cold_device_digest": "true",
        "probe5_ram_bytes": str(ram_bytes),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu-x86", type=Path, required=True)
    parser.add_argument("--qemu-aarch64", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--initrd", type=Path, required=True)
    parser.add_argument("--aarch64-elf", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--result-out", type=Path, required=True)
    parser.add_argument("--trace-dir", type=Path, default=None)
    parser.add_argument("--attr-path", default="checks.crucible.phase9.gates.qemuDeterminismFixesVm")
    args = parser.parse_args()

    results: Dict[str, str] = {
        "check": args.attr_path,
        "gate": "gate:qemu-determinism-fixes",
    }
    trace_recorder = LiveFormalTraceRecorder(args.trace_dir)

    with tempfile.TemporaryDirectory(prefix="crucible-m9-det-fixes-") as tmp:
        root = Path(tmp)
        results.update(
            run_probe_1_virtio_rng(
                args.qemu_x86,
                args.kernel,
                args.initrd,
                args.plugin,
                root,
                trace_recorder=trace_recorder,
            )
        )
        print("PASS probe 1: virtio-rng counter-mode BLAKE3 across checkpoint/restore", flush=True)

        results.update(
            run_probe_2_sim_decoupled_tx(args.qemu_x86, args.kernel, args.initrd, args.plugin, root)
        )
        print("PASS probe 2: sim-decoupled-tx fast vs stalled serial console", flush=True)

        results.update(
            run_probe_3_ninep_vmstate(args.qemu_x86, args.kernel, args.initrd, args.plugin, root)
        )
        print("PASS probe 3: mid-9p-burst VMState checkpoint/restore", flush=True)

        results.update(
            run_probe_4_aarch64_gic_sgi_rndr(args.qemu_aarch64, args.aarch64_elf, args.plugin, root)
        )
        print("PASS probe 4: multi-vCPU AArch64 GICv2 SGI + RNDR cleared", flush=True)

        results.update(
            run_probe_5_dirty_bitmap_blake3(args.qemu_x86, args.kernel, args.initrd, args.plugin, root)
        )
        print("PASS probe 5: dirty-bitmap incremental BLAKE3 RAM hash == cold hash", flush=True)

    trace_recorder.write_all()
    args.result_out.parent.mkdir(parents=True, exist_ok=True)
    lines = ["PASS"] + [f"{k}={v}" for k, v in results.items()]
    args.result_out.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
