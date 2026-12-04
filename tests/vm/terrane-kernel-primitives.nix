##! Headless Firecracker KVM qualification test for Terrane kernel primitives.
##!
##! Exercises real Linux kernel features under the AOS kernel:
##!   1. ext4 `-O verity,project` mounted with `-o prjquota`
##!   2. `terrane-cached --setup-root` project-quota binding and setgid layout
##!   3. `terrane init` + `status` + `commit` + `checkout` round-trip
##!   4. Live `terrane-seal` + `terrane-cached` under `TSYNC` seccomp profiles
##!      sealing a real file via `FS_IOC_ENABLE_VERITY` + `FS_IOC_MEASURE_VERITY`
##!      and serving its `0440` `terrane-cache`-GID descriptor over `SCM_RIGHTS`
##!   5. `mkcomposefs --from-file` + EROFS + overlayfs `verity=require` + `userxattr`
{
  testing,
  pkgs,
}:
testing.mkVMTest {
  name = "terrane-kernel-primitives";
  memory = 1024;
  rootfsDeps = [
    pkgs.terrane
    pkgs.composefs
    pkgs.e2fsprogs
    pkgs.erofs-utils
    pkgs.util-linux
    pkgs.coreutils
    pkgs.python3
  ];
  testScript = ''
    set -eu

    mkdir -p /mnt/terrane-fs /mnt/cfs-meta /mnt/cfs-view /mnt/cfs-rw \
      /tmp/terrane-store /tmp/src-tree/sub /tmp/checkout-tree

    # 1. Create an ext4 filesystem with fs-verity and project-quota support.
    ${pkgs.coreutils}/bin/truncate -s 128M /tmp/terrane-cache.img
    ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -b 4096 -O verity,project,quota /tmp/terrane-cache.img
    ${pkgs.util-linux}/bin/mount -t ext4 -o loop,prjquota /tmp/terrane-cache.img /mnt/terrane-fs
    ${pkgs.util-linux}/bin/findmnt -no OPTIONS /mnt/terrane-fs | grep -Fq 'prjquota'

    # 2. Run real terrane-cached --setup-root to bind project quota and layout.
    ${pkgs.terrane}/bin/terrane-cached --setup-root \
      --root /mnt/terrane-fs/cache \
      --project-id 422 \
      --limit-bytes 67108864 \
      --max-inodes 65536 \
      --seal-uid 423 \
      --cache-uid 422 \
      --cache-gid 422

    # 3-5. Run CLI round-trip, live seccomp daemon IPC + verity sealing, and
    # composefs/EROFS/overlayfs mounts in Python for exact stat and CBOR checks.
    ${pkgs.python3}/bin/python3 - <<'PY'
    import array
    import json
    import os
    import pathlib
    import signal
    import socket
    import stat
    import struct
    import subprocess
    import time

    TERRANE_BIN = "${pkgs.terrane}/bin"
    COMPOSEFS_BIN = "${pkgs.composefs}/bin"
    MOUNT_BIN = "${pkgs.util-linux}/bin/mount"
    UMOUNT_BIN = "${pkgs.util-linux}/bin/umount"
    CACHE_ROOT = pathlib.Path("/mnt/terrane-fs/cache")
    IPC_DIR = pathlib.Path("/run/terrane")
    SEAL_SOCK = IPC_DIR / "seal.sock"
    CACHE_SOCK = IPC_DIR / "cache.sock"
    STORE_DIR = pathlib.Path("/tmp/terrane-store")
    SRC_TREE = pathlib.Path("/tmp/src-tree")
    CHECKOUT_TREE = pathlib.Path("/tmp/checkout-tree")

    # Verify --setup-root directory ownership and setgid permission bits.
    expected_dirs = [
        (CACHE_ROOT, 422, 422, 0o750),
        (CACHE_ROOT / "staging", 423, 422, 0o2700),
        (CACHE_ROOT / "sealed", 423, 422, 0o2750),
        (CACHE_ROOT / "sealed" / "00", 423, 422, 0o2750),
        (CACHE_ROOT / "sealed" / "ff", 423, 422, 0o2750),
        (CACHE_ROOT / "pending", 423, 422, 0o700),
        (CACHE_ROOT / "chunks", 422, 422, 0o700),
        (CACHE_ROOT / "quarantine", 422, 422, 0o700),
        (CACHE_ROOT / "state", 422, 422, 0o700),
    ]
    for path, uid, gid, mode in expected_dirs:
        st = os.stat(path)
        assert st.st_uid == uid and st.st_gid == gid, (str(path), st.st_uid, st.st_gid)
        assert stat.S_IMODE(st.st_mode) == mode, (str(path), oct(stat.S_IMODE(st.st_mode)), oct(mode))

    # Single-block BLAKE3-256 (verified against formal vector chunk-abc).
    IV = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]
    MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

    def rotr32(x, n):
        return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF

    def g(s, a, b, c, d, mx, my):
        s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
        s[d] = rotr32(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] = rotr32(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
        s[d] = rotr32(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] = rotr32(s[b] ^ s[c], 7)

    def blake3_single_block(data: bytes) -> bytes:
        assert len(data) <= 64
        m = list(struct.unpack("<16I", data.ljust(64, b"\x00")))
        s = list(IV) + IV[:4] + [0, 0, len(data), 1 | 2 | 8]
        for r in range(7):
            g(s, 0, 4, 8, 12, m[0], m[1])
            g(s, 1, 5, 9, 13, m[2], m[3])
            g(s, 2, 6, 10, 14, m[4], m[5])
            g(s, 3, 7, 11, 15, m[6], m[7])
            g(s, 0, 5, 10, 15, m[8], m[9])
            g(s, 1, 6, 11, 12, m[10], m[11])
            g(s, 2, 7, 8, 13, m[12], m[13])
            g(s, 3, 4, 9, 14, m[14], m[15])
            if r < 6:
                m = [m[i] for i in MSG_PERM]
        out = [(s[i] ^ s[i + 8]) & 0xFFFFFFFF for i in range(8)]
        return struct.pack("<8I", *out)

    payload = b"abc"
    chunk_id = blake3_single_block(b"terrane-chunk-v1\x00" + payload)
    assert chunk_id.hex() == "ef4e167f8bfa7b7a45e6d9a6e43db8884e6f319ca234e6fb0c139be1cd33678a"
    file_id = blake3_single_block(b"terrane-file-v1\x00" + payload)

    # 3. Exercise real terrane init + status + commit + checkout round-trip.
    (SRC_TREE / "hello.txt").write_bytes(payload)
    (SRC_TREE / "sub" / "data.txt").write_bytes(b"nested payload\n")
    store_url = f"file://{STORE_DIR}"

    def run_terrane(*args):
        return subprocess.run(
            [f"{TERRANE_BIN}/terrane", *args],
            check=True,
            capture_output=True,
            text=True,
        )

    init_out = json.loads(run_terrane("init", "--store", store_url, "--json").stdout)
    assert init_out["initialized"] is True, init_out

    status_before = json.loads(
        run_terrane("status", "--store", store_url, "--ref", "heads/main", "--json").stdout
    )
    assert status_before["record"] is None, status_before

    run_terrane(
        "commit",
        "--store",
        store_url,
        "--ref",
        "heads/main",
        "--message",
        "vm-test",
        str(SRC_TREE),
        "--json",
    )

    status_after = json.loads(
        run_terrane("status", "--store", store_url, "--ref", "heads/main", "--json").stdout
    )
    assert status_after["record"] is not None and status_after["record"]["seq"] == 1, status_after

    run_terrane("checkout", "--store", store_url, "heads/main", str(CHECKOUT_TREE))
    assert (CHECKOUT_TREE / "hello.txt").read_bytes() == payload
    assert (CHECKOUT_TREE / "sub" / "data.txt").read_bytes() == b"nested payload\n"

    # Allow terrane-cached (UID 422) to access and shard-lock the local FsStore.
    for root, dirs, files in os.walk(STORE_DIR):
        os.chown(root, 422, 422)
        os.chmod(root, 0o755)
        for name in dirs:
            p = os.path.join(root, name)
            os.chown(p, 422, 422)
            os.chmod(p, 0o755)
        for name in files:
            p = os.path.join(root, name)
            os.chown(p, 422, 422)
            os.chmod(p, 0o644)

    # Minimal canonical CBOR codec for terrane-host-ipc framing.
    def cbor_head(major: int, n: int) -> bytes:
        hi = major << 5
        if n < 24:
            return bytes([hi | n])
        if n < 0x100:
            return bytes([hi | 24, n])
        if n < 0x10000:
            return struct.pack(">BH", hi | 25, n)
        if n < 0x100000000:
            return struct.pack(">BI", hi | 26, n)
        return struct.pack(">BQ", hi | 27, n)

    def cbor_encode(obj) -> bytes:
        if isinstance(obj, int):
            return cbor_head(0, obj)
        if isinstance(obj, bytes):
            return cbor_head(2, len(obj)) + obj
        if isinstance(obj, str):
            raw = obj.encode("utf-8")
            return cbor_head(3, len(raw)) + raw
        if isinstance(obj, list):
            return cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
        raise TypeError(type(obj))

    def cbor_decode_at(buf: bytes, off: int):
        b = buf[off]
        major = b >> 5
        ai = b & 0x1F
        off += 1
        if ai < 24:
            val = ai
        elif ai == 24:
            val = buf[off]
            off += 1
        elif ai == 25:
            val = struct.unpack_from(">H", buf, off)[0]
            off += 2
        elif ai == 26:
            val = struct.unpack_from(">I", buf, off)[0]
            off += 4
        elif ai == 27:
            val = struct.unpack_from(">Q", buf, off)[0]
            off += 8
        else:
            raise ValueError(f"unsupported CBOR additional info {ai}")
        if major == 0:
            return val, off
        if major == 2:
            return buf[off : off + val], off + val
        if major == 3:
            return buf[off : off + val].decode("utf-8"), off + val
        if major == 4:
            items = []
            for _ in range(val):
                item, off = cbor_decode_at(buf, off)
                items.append(item)
            return items, off
        raise ValueError(f"unsupported CBOR major type {major}")

    def wait_for_socket(path: pathlib.Path, proc: subprocess.Popen, label: str):
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"{label} exited early ({proc.returncode}): {out!r} {err!r}")
            if path.exists():
                return
            time.sleep(0.05)
        raise TimeoutError(f"timed out waiting for {path}")

    def assert_seccomp_strict_filter(pid: int, check_all_threads: bool):
        task_dir = pathlib.Path(f"/proc/{pid}/task")
        statuses = (
            [p / "status" for p in task_dir.iterdir()]
            if check_all_threads
            else [pathlib.Path(f"/proc/{pid}/status")]
        )
        assert statuses, f"no status files for pid {pid}"
        for status_path in statuses:
            text = status_path.read_text()
            assert "\nSeccomp:\t2\n" in text, (str(status_path), text)

    # 4. Boot real terrane-seal + terrane-cached under live TSYNC seccomp.
    IPC_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(IPC_DIR, 422, 422)
    os.chmod(IPC_DIR, 0o3770)

    seal_proc = subprocess.Popen(
        [
            f"{TERRANE_BIN}/terrane-seal",
            "--root",
            str(CACHE_ROOT),
            "--socket",
            str(SEAL_SOCK),
            "--cache-uid",
            "422",
        ],
        user=423,
        group=423,
        extra_groups=[422],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    cache_proc = None
    try:
        wait_for_socket(SEAL_SOCK, seal_proc, "terrane-seal")
        # Wait briefly for seccomp installation right after bind/chmod.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if "\nSeccomp:\t2\n" in pathlib.Path(f"/proc/{seal_proc.pid}/status").read_text():
                break
            time.sleep(0.02)
        assert_seccomp_strict_filter(seal_proc.pid, check_all_threads=False)

        cache_proc = subprocess.Popen(
            [
                f"{TERRANE_BIN}/terrane-cached",
                "--socket",
                str(CACHE_SOCK),
                "--sealer-socket",
                str(SEAL_SOCK),
                "--root",
                str(CACHE_ROOT),
                "--limit-bytes",
                "67108864",
                "--grace-secs",
                "60",
                "--store",
                store_url,
                "--sealer-uid",
                "423",
                "--reader-uid",
                "424",
            ],
            user=422,
            group=422,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_socket(CACHE_SOCK, cache_proc, "terrane-cached")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if "\nSeccomp:\t2\n" in pathlib.Path(f"/proc/{cache_proc.pid}/status").read_text():
                break
            time.sleep(0.02)
        assert_seccomp_strict_filter(cache_proc.pid, check_all_threads=True)

        # Exercise reader IPC as UID 424 (terrane-fuse) to trigger real sealing.
        reader_code = f"""
    import array, json, os, socket, struct

    def cbor_head(major, n):
        hi = major << 5
        if n < 24:
            return bytes([hi | n])
        if n < 0x100:
            return bytes([hi | 24, n])
        if n < 0x10000:
            return struct.pack(">BH", hi | 25, n)
        if n < 0x100000000:
            return struct.pack(">BI", hi | 26, n)
        return struct.pack(">BQ", hi | 27, n)

    def cbor_encode(obj):
        if isinstance(obj, int):
            return cbor_head(0, obj)
        if isinstance(obj, bytes):
            return cbor_head(2, len(obj)) + obj
        if isinstance(obj, list):
            return cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
        raise TypeError(type(obj))

    def cbor_decode_at(buf, off):
        b = buf[off]
        major, ai = b >> 5, b & 0x1F
        off += 1
        if ai < 24:
            val = ai
        elif ai == 24:
            val, off = buf[off], off + 1
        elif ai == 25:
            val, off = struct.unpack_from(">H", buf, off)[0], off + 2
        elif ai == 26:
            val, off = struct.unpack_from(">I", buf, off)[0], off + 4
        elif ai == 27:
            val, off = struct.unpack_from(">Q", buf, off)[0], off + 8
        else:
            raise ValueError(ai)
        if major == 0:
            return val, off
        if major == 2:
            return buf[off:off + val], off + val
        if major == 3:
            return buf[off:off + val].decode("utf-8"), off + val
        if major == 4:
            out = []
            for _ in range(val):
                item, off = cbor_decode_at(buf, off)
                out.append(item)
            return out, off
        raise ValueError(major)

    def send_req(sock, req):
        body = cbor_encode(req)
        sock.sendall(struct.pack(">I", len(body)) + body)

    def recv_resp(sock):
        fds = array.array("i")
        head = b""
        while len(head) < 4:
            chunk, ancdata, _, _ = sock.recvmsg(4 - len(head), socket.CMSG_SPACE(fds.itemsize * 4))
            assert chunk, "EOF reading IPC header"
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
            head += chunk
        length = struct.unpack(">I", head)[0]
        body = b""
        while len(body) < length:
            chunk, ancdata, _, _ = sock.recvmsg(length - len(body), socket.CMSG_SPACE(fds.itemsize * 4))
            assert chunk, "EOF reading IPC body"
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
            body += chunk
        val, end = cbor_decode_at(body, 0)
        assert end == len(body)
        return val, list(fds)

    file_id = bytes.fromhex({file_id.hex()!r})
    chunk_id = bytes.fromhex({chunk_id.hex()!r})
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect({str(CACHE_SOCK)!r})
        send_req(s, [1, [file_id, chunk_id], 60])
        resp, fds = recv_resp(s)
        assert resp[0] == 1 and not fds, resp
        lease_id = resp[1]

        send_req(s, [3, lease_id, file_id, 0, chunk_id, 3])
        resp, fds = recv_resp(s)
        assert resp[0] == 3 and len(fds) == 1, (resp, fds)
        handle_id = resp[1]
        with os.fdopen(fds[0], "rb") as f:
            data = f.read()
        assert data == b"abc", data

        send_req(s, [6, file_id])
        resp, fds = recv_resp(s)
        assert resp[0] == 6 and len(resp[1]) == 32 and not fds, resp
        verity_hex = resp[1].hex()

        send_req(s, [4, handle_id])
        resp, _ = recv_resp(s)
        assert resp == [4], resp

        send_req(s, [2, lease_id])
        resp, _ = recv_resp(s)
        assert resp == [2], resp

    print(json.dumps({{"verity_hex": verity_hex}}))
    """
        reader_res = subprocess.run(
            ["${pkgs.python3}/bin/python3", "-c", reader_code],
            user=424,
            group=424,
            extra_groups=[422],
            capture_output=True,
            text=True,
        )
        if reader_res.returncode != 0:
            print(
                f"--- reader rc={reader_res.returncode} stdout={reader_res.stdout!r} stderr={reader_res.stderr!r} ---"
            )
            for name, proc in (("cache", cache_proc), ("seal", seal_proc)):
                if proc is not None and proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                if proc is not None:
                    try:
                        out, err = proc.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        out, err = proc.communicate(timeout=5)
                    print(f"--- {name} rc={proc.returncode} stdout={out!r} stderr={err!r} ---")
            raise RuntimeError(
                f"reader failed ({reader_res.returncode}): stdout={reader_res.stdout!r} stderr={reader_res.stderr!r}"
            )
        verity_hex = json.loads(reader_res.stdout)["verity_hex"]
        assert len(verity_hex) == 64 and verity_hex != "0" * 64, verity_hex

        # Verify sealed file ownership and mode: linkat preserved terrane-cache GID 422.
        sealed_rel = f"{file_id.hex()[:2]}/{file_id.hex()}"
        sealed_path = CACHE_ROOT / "sealed" / sealed_rel
        st = os.stat(sealed_path)
        assert st.st_uid == 423, st.st_uid
        assert st.st_gid == 422, st.st_gid
        assert stat.S_IMODE(st.st_mode) == 0o440, oct(stat.S_IMODE(st.st_mode))
    finally:
        for proc in (cache_proc, seal_proc):
            if proc is not None and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)

    # 5. Exercise real mkcomposefs --from-file + EROFS + overlayfs verity=require + userxattr.
    dump_path = pathlib.Path("/tmp/tree.dump")
    cfs_path = pathlib.Path("/tmp/tree.cfs")
    dump_path.write_text(
        "/ 0 40555 2 0 0 0 0.0 - - -\n"
        f"/hello.txt 3 100444 1 0 0 0 0.0 {sealed_rel} - {verity_hex}\n"
    )
    subprocess.run([f"{COMPOSEFS_BIN}/mkcomposefs", "--from-file", str(dump_path), str(cfs_path)], check=True)
    subprocess.run([f"{COMPOSEFS_BIN}/composefs-info", "ls", str(cfs_path)], check=True)

    subprocess.run([MOUNT_BIN, "-t", "erofs", "-o", "ro,loop", str(cfs_path), "/mnt/cfs-meta"], check=True)
    try:
        subprocess.run(
            [
                MOUNT_BIN,
                "-t",
                "overlay",
                "overlay",
                "-o",
                f"ro,lowerdir=/mnt/cfs-meta::{CACHE_ROOT / 'sealed'},metacopy=on,redirect_dir=follow,verity=require",
                "/mnt/cfs-view",
            ],
            check=True,
        )
        try:
            assert pathlib.Path("/mnt/cfs-view/hello.txt").read_bytes() == payload

            upper = pathlib.Path("/mnt/terrane-fs/upper")
            work = pathlib.Path("/mnt/terrane-fs/work")
            upper.mkdir(parents=True, exist_ok=True)
            work.mkdir(parents=True, exist_ok=True)

            subprocess.run(
                [
                    MOUNT_BIN,
                    "-t",
                    "overlay",
                    "overlay",
                    "-o",
                    f"lowerdir=/mnt/cfs-view,upperdir={upper},workdir={work},userxattr",
                    "/mnt/cfs-rw",
                ],
                check=True,
            )
            try:
                assert pathlib.Path("/mnt/cfs-rw/hello.txt").read_bytes() == payload
                pathlib.Path("/mnt/cfs-rw/added.txt").write_text("overlay-write\n")
                assert (upper / "added.txt").read_text() == "overlay-write\n"
                pathlib.Path("/mnt/cfs-rw/hello.txt").unlink()
                assert not pathlib.Path("/mnt/cfs-rw/hello.txt").exists()
                assert pathlib.Path("/mnt/cfs-view/hello.txt").read_bytes() == payload
            finally:
                subprocess.run([UMOUNT_BIN, "/mnt/cfs-rw"], check=True)
        finally:
            subprocess.run([UMOUNT_BIN, "/mnt/cfs-view"], check=True)
    finally:
        subprocess.run([UMOUNT_BIN, "/mnt/cfs-meta"], check=True)

    print("terrane kernel primitives VM qualification passed")
    PY

    ${pkgs.util-linux}/bin/umount /mnt/terrane-fs
  '';
}
