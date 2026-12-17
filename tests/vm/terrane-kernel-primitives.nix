##! Headless Firecracker KVM qualification test for Terrane kernel primitives.
##!
##! Exercises real Linux 7.2.3 kernel features under the AOS kernel:
##!   1. ext4 `-O verity,project,quota` mounted with `-o loop,prjquota`
##!   2. `terrane-cached --setup-root` project-quota binding, setgid layout,
##!      and live kernel `EDQUOT`/`ENOSPC` enforcement when exceeding quota
##!   3. `terrane init` + `status` + `commit` + `checkout` + `mount` index
##!      compilation (empty file, single-chunk, 256 KiB multi-chunk, executable,
##!      nested directory, symlink)
##!   4. Live `terrane-seal` + `terrane-cached` under `TSYNC` seccomp profiles
##!      sealing real files via `FS_IOC_ENABLE_VERITY` + `FS_IOC_MEASURE_VERITY`
##!      and serving `0440` `terrane-cache`-GID descriptors over `SCM_RIGHTS`
##!   5. Live `terrane-fuse --passthrough` running as UID 424 + GID 422 + ambient
##!      `CAP_SYS_ADMIN` over real `/dev/fuse` (`FUSE_DEV_IOC_BACKING_OPEN`,
##!      concurrent multi-open refcounting, `allow_other`, `EROFS` write denial,
##!      auto-lease acquisition, and clean `SIGTERM` unmount)
##!   6. Crash/restart recovery: `terrane-seal` startup cleanup of planted
##!      staging/pending residue and `terrane-cached` same-boot lease persistence
##!   7. `mkcomposefs --from-file` + EROFS + overlayfs `verity=require` + `userxattr`
{
  testing,
  pkgs,
}:
testing.mkVMTest {
  name = "terrane-kernel-primitives";
  memory = 1536;
  extraWritableMiB = 1536;
  timeout = 420;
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

    mkdir -p /mnt/terrane-fs /mnt/terrane-fuse /mnt/cfs-meta /mnt/cfs-view /mnt/cfs-rw \
      /tmp/terrane-store /tmp/src-tree/sub /tmp/src-tree/bin /tmp/checkout-tree

    # Standard udev mode for /dev/fuse (headless init runs without udevd).
    ${pkgs.coreutils}/bin/chmod 0666 /dev/fuse

    # 1. Create an ext4 filesystem with fs-verity and project-quota support.
    ${pkgs.coreutils}/bin/truncate -s 128M /tmp/terrane-cache.img
    ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -b 4096 -O verity,project,quota /tmp/terrane-cache.img
    ${pkgs.util-linux}/bin/mount -t ext4 -o loop,prjquota /tmp/terrane-cache.img /mnt/terrane-fs
    ${pkgs.util-linux}/bin/findmnt -no OPTIONS /mnt/terrane-fs | grep -Fq 'prjquota'

    # 2. Run real terrane-cached --setup-root to bind a 32 MiB project quota and layout.
    ${pkgs.terrane}/bin/terrane-cached --setup-root \
      --root /mnt/terrane-fs/cache \
      --project-id 422 \
      --limit-bytes 33554432 \
      --max-inodes 65536 \
      --seal-uid 423 \
      --cache-uid 422 \
      --cache-gid 422

    # 3-7. Exercise quota enforcement, CLI + index compilation, live seccomp daemons,
    # live /dev/fuse + FUSE_PASSTHROUGH, restart recovery, and composefs/overlayfs.
    ${pkgs.python3}/bin/python3 - <<'PY'
    import array
    import errno
    import hashlib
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
    FINDMNT_BIN = "${pkgs.util-linux}/bin/findmnt"
    SETPRIV_BIN = "${pkgs.util-linux}/bin/setpriv"
    CACHE_ROOT = pathlib.Path("/mnt/terrane-fs/cache")
    FUSE_MOUNT = pathlib.Path("/mnt/terrane-fuse")
    IPC_DIR = pathlib.Path("/run/terrane")
    SEAL_SOCK = IPC_DIR / "seal.sock"
    CACHE_SOCK = IPC_DIR / "cache.sock"
    STORE_DIR = pathlib.Path("/tmp/terrane-store")
    SRC_TREE = pathlib.Path("/tmp/src-tree")
    CHECKOUT_TREE = pathlib.Path("/tmp/checkout-tree")
    INDEX_PATH = pathlib.Path("/tmp/tree.idx")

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

    # Verify real kernel project-quota enforcement (32 MiB ceiling inside 128 MiB ext4)
    # as unprivileged UID 422 (root carries CAP_SYS_RESOURCE which bypasses hard quotas).
    quota_probe = CACHE_ROOT / "chunks" / "quota-probe.bin"
    quota_check = subprocess.run(
        [
            "${pkgs.python3}/bin/python3",
            "-c",
            (
                "import errno, os, sys\n"
                f"p = {str(quota_probe)!r}\n"
                "hit = False\n"
                "try:\n"
                "    with open(p, 'wb') as f:\n"
                "        blk = b'\\x5a' * (1024 * 1024)\n"
                "        for _ in range(48):\n"
                "            f.write(blk)\n"
                "            f.flush()\n"
                "            os.fsync(f.fileno())\n"
                "except OSError as exc:\n"
                "    assert exc.errno in (errno.EDQUOT, errno.ENOSPC), exc\n"
                "    hit = True\n"
                "finally:\n"
                "    if os.path.exists(p):\n"
                "        os.unlink(p)\n"
                "assert hit, 'expected ext4 project quota EDQUOT/ENOSPC for UID 422'\n"
            ),
        ],
        user=422,
        group=422,
        check=True,
    )
    assert quota_check.returncode == 0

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

    # 3. Commit a rich tree: small file, empty file, executable, 256 KiB multi-chunk file, symlink.
    big_payload = bytes((i * 131 + 17) & 0xFF for i in range(256 * 1024))
    big_sha256 = hashlib.sha256(big_payload).hexdigest()
    (SRC_TREE / "hello.txt").write_bytes(payload)
    (SRC_TREE / "empty.txt").write_bytes(b"")
    (SRC_TREE / "bin" / "run.sh").write_bytes(b"#!/bin/sh\necho ok\n")
    os.chmod(SRC_TREE / "bin" / "run.sh", 0o755)
    (SRC_TREE / "sub" / "data.txt").write_bytes(b"nested payload\n")
    (SRC_TREE / "sub" / "big.bin").write_bytes(big_payload)
    os.symlink("../hello.txt", SRC_TREE / "sub" / "link")
    store_url = f"file://{STORE_DIR}"

    def run_terrane(*args, extra_env=None):
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [f"{TERRANE_BIN}/terrane", *args],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )

    init_out = json.loads(run_terrane("init", "--store", store_url, "--json").stdout)
    assert init_out["initialized"] is True, init_out

    status_before = json.loads(
        run_terrane("status", "--store", store_url, "--ref", "heads/main", "--json").stdout
    )
    assert status_before["target"] is None and status_before["heads"] == [], status_before

    c1 = json.loads(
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
        ).stdout
    )
    assert c1["seq"] == 1 and c1["commit"].startswith("blake3:"), c1

    status_after = json.loads(
        run_terrane("status", "--store", store_url, "--ref", "heads/main", "--json").stdout
    )
    assert status_after["target"] == c1["commit"] and status_after["heads"] == [c1["commit"]], status_after

    run_terrane("checkout", "--store", store_url, "heads/main", str(CHECKOUT_TREE))
    assert (CHECKOUT_TREE / "hello.txt").read_bytes() == payload
    assert (CHECKOUT_TREE / "empty.txt").read_bytes() == b""
    assert (CHECKOUT_TREE / "sub" / "data.txt").read_bytes() == b"nested payload\n"
    assert (CHECKOUT_TREE / "sub" / "big.bin").read_bytes() == big_payload
    assert os.readlink(CHECKOUT_TREE / "sub" / "link") == "../hello.txt"
    assert stat.S_IMODE(os.stat(CHECKOUT_TREE / "bin" / "run.sh").st_mode) & 0o111 != 0

    # Compile and validate the Terrane binary mount index with real BLAKE3 file_ids.
    mount_meta = json.loads(
        run_terrane(
            "mount",
            "--store",
            store_url,
            "heads/main",
            str(FUSE_MOUNT),
            "--json",
            extra_env={
                "TERRANE_MOUNT_INDEX_ONLY": "1",
                "TERRANE_MOUNT_INDEX_OUT": str(INDEX_PATH),
            },
        ).stdout
    )
    assert mount_meta["indexBytes"] > 0 and INDEX_PATH.is_file(), mount_meta
    os.chmod(INDEX_PATH, 0o644)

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

    def wait_for_seccomp(pid: int, check_all_threads: bool):
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if "\nSeccomp:\t2\n" in pathlib.Path(f"/proc/{pid}/status").read_text():
                break
            time.sleep(0.02)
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

    def start_daemons():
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
        wait_for_socket(SEAL_SOCK, seal_proc, "terrane-seal")
        wait_for_seccomp(seal_proc.pid, check_all_threads=False)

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
                "33554432",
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
        wait_for_seccomp(cache_proc.pid, check_all_threads=True)
        return seal_proc, cache_proc

    def stop_proc(proc: subprocess.Popen, label: str):
        if proc is None:
            return
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=10)
        assert proc.returncode == 0, f"{label} exit={proc.returncode} out={out!r} err={err!r}"

    # 4. Boot real terrane-seal + terrane-cached under live TSYNC seccomp.
    IPC_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(IPC_DIR, 422, 422)
    os.chmod(IPC_DIR, 0o3770)

    seal_proc, cache_proc = start_daemons()
    fuse_proc = None
    try:
        # 5. Mount live terrane-fuse in --mode following with FUSE 7.40 passthrough
        #    and short --lease-ttl 3 so we verify automatic background lease renewal past 2 * --lease-ttl!
        fuse_proc = subprocess.Popen(
            [
                SETPRIV_BIN,
                "--reuid=424",
                "--regid=424",
                "--groups=422",
                "--inh-caps=+sys_admin",
                "--ambient-caps=+sys_admin",
                f"{TERRANE_BIN}/terrane-fuse",
                "--index",
                str(INDEX_PATH),
                "--mountpoint",
                str(FUSE_MOUNT),
                "--cache-socket",
                str(CACHE_SOCK),
                "--mode",
                "following",
                "--lease-ttl",
                "3",
                "--passthrough",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 15.0
        mounted = False
        while time.monotonic() < deadline:
            if fuse_proc.poll() is not None:
                out, err = fuse_proc.communicate()
                raise RuntimeError(f"terrane-fuse exited early ({fuse_proc.returncode}): {out!r} {err!r}")
            probe = subprocess.run(
                [FINDMNT_BIN, "-no", "FSTYPE", str(FUSE_MOUNT)],
                capture_output=True,
                text=True,
            )
            if probe.returncode == 0 and "fuse" in probe.stdout:
                mounted = True
                break
            time.sleep(0.05)
        assert mounted, "timed out waiting for terrane-fuse mount"

        # Exercise real VFS operations through /dev/fuse -> terrane-fuse -> terrane-cached -> terrane-seal.
        top_entries = sorted(os.listdir(FUSE_MOUNT))
        assert top_entries == ["bin", "empty.txt", "hello.txt", "sub"], top_entries
        sub_entries = sorted(os.listdir(FUSE_MOUNT / "sub"))
        assert sub_entries == ["big.bin", "data.txt", "link"], sub_entries

        assert os.readlink(FUSE_MOUNT / "sub" / "link") == "../hello.txt"
        assert (FUSE_MOUNT / "empty.txt").read_bytes() == b""
        assert (FUSE_MOUNT / "hello.txt").read_bytes() == payload
        assert stat.S_IMODE(os.stat(FUSE_MOUNT / "bin" / "run.sh").st_mode) & 0o111 != 0

        # Wait strictly past 2 * --lease-ttl (6s -> sleep 7s) BEFORE opening uncached
        # sub/data.txt and sub/big.bin, proving terrane-fuse's background LeaseRenewer
        # kept the lease alive without expiring!
        time.sleep(7.0)
        assert (FUSE_MOUNT / "sub" / "data.txt").read_bytes() == b"nested payload\n"
        assert (CACHE_ROOT / "state" / "leases.journal").exists() or (CACHE_ROOT / "state" / "leases").exists()

        # Multi-chunk 256 KiB file assembled on miss, sealed with fs-verity, served via FUSE passthrough.
        got_big = (FUSE_MOUNT / "sub" / "big.bin").read_bytes()
        assert len(got_big) == len(big_payload)
        assert hashlib.sha256(got_big).hexdigest() == big_sha256

        # Concurrent opens of the same inode must reuse refcounted backing_id without -EBUSY.
        with open(FUSE_MOUNT / "sub" / "big.bin", "rb") as f1, open(
            FUSE_MOUNT / "sub" / "big.bin", "rb"
        ) as f2:
            assert f1.read(4096) == big_payload[:4096]
            assert f2.read(4096) == big_payload[:4096]

        # Read-only mount MUST reject all write/mutation syscalls with EROFS.
        for op_name, fn in (
            ("create", lambda: open(FUSE_MOUNT / "forbidden.txt", "wb")),
            ("unlink", lambda: os.unlink(FUSE_MOUNT / "hello.txt")),
            ("mkdir", lambda: os.mkdir(FUSE_MOUNT / "newdir")),
        ):
            try:
                fn()
                raise AssertionError(f"{op_name} unexpectedly succeeded on read-only FUSE mount")
            except OSError as exc:
                assert exc.errno == errno.EROFS, (op_name, exc)

        # allow_other lets unprivileged UID 65534 read from the FUSE mount.
        nobody_read = subprocess.run(
            ["${pkgs.python3}/bin/python3", "-c", f"import pathlib; assert pathlib.Path({str(FUSE_MOUNT / 'hello.txt')!r}).read_bytes() == b'abc'"],
            user=65534,
            group=65534,
            check=True,
        )
        assert nobody_read.returncode == 0

        # Live following-mode reload: commit v2 modifying hello.txt AND adding
        # v2.txt, atomically replace the structural index, send SIGHUP, and
        # verify BOTH files update through the existing mountpoint (proving
        # MOVE_MOUNT_BENEATH replacement clears stale 136-year kernel caches).
        v2_hello = b"abc-v2"
        v2_payload = b"following-reload-v2\n"
        (SRC_TREE / "hello.txt").write_bytes(v2_hello)
        (SRC_TREE / "v2.txt").write_bytes(v2_payload)
        run_terrane(
            "commit",
            "--store",
            store_url,
            "--ref",
            "heads/main",
            "--message",
            "vm-test-v2",
            str(SRC_TREE),
            "--json",
        )
        for root, dirs, files in os.walk(STORE_DIR):
            os.chown(root, 422, 422)
            os.chmod(root, 0o775)
            for name in dirs:
                p = os.path.join(root, name)
                os.chown(p, 422, 422)
                os.chmod(p, 0o775)
            for name in files:
                p = os.path.join(root, name)
                os.chown(p, 422, 422)
                os.chmod(p, 0o664)

        index_tmp = INDEX_PATH.with_suffix(".idx.tmp")
        run_terrane(
            "mount",
            "--store",
            store_url,
            "heads/main",
            str(FUSE_MOUNT),
            "--json",
            extra_env={
                "TERRANE_MOUNT_INDEX_ONLY": "1",
                "TERRANE_MOUNT_INDEX_OUT": str(index_tmp),
            },
        )
        os.chmod(index_tmp, 0o644)
        os.replace(index_tmp, INDEX_PATH)
        fuse_proc.send_signal(signal.SIGHUP)

        v2_deadline = time.monotonic() + 10.0
        v2_seen = False
        while time.monotonic() < v2_deadline:
            try:
                if (
                    (FUSE_MOUNT / "v2.txt").read_bytes() == v2_payload
                    and (FUSE_MOUNT / "hello.txt").read_bytes() == v2_hello
                ):
                    v2_seen = True
                    break
            except FileNotFoundError:
                pass
            time.sleep(0.05)
        assert v2_seen, (
            "following-mode terrane-fuse did not serve updated hello.txt and v2.txt "
            "after SIGHUP MOVE_MOUNT_BENEATH index swap"
        )
        assert (FUSE_MOUNT / "hello.txt").read_bytes() == v2_hello
        assert (FUSE_MOUNT / "v2.txt").read_bytes() == v2_payload

        # Clean SIGTERM shutdown of terrane-fuse unmounts /mnt/terrane-fuse and exits 0.
        stop_proc(fuse_proc, "terrane-fuse")
        fuse_proc = None
        after_umount = subprocess.run([FINDMNT_BIN, str(FUSE_MOUNT)], capture_output=True)
        assert after_umount.returncode != 0, "terrane-fuse mountpoint still mounted after SIGTERM"

        # Exercise terrane mount --writable (FUSE lower + overlayfs upper on ext4) ->
        # edit/add/unlink -> terrane commit (upper-dir overlay merge) -> terrane unmount -> checkout.
        rw_parent = pathlib.Path("/mnt/terrane-fs/rw")
        rw_mount = rw_parent / "view"
        rw_mount.mkdir(parents=True, exist_ok=True)
        os.chown(rw_parent, 424, 424)
        os.chown(rw_mount, 424, 424)
        rw_env = os.environ.copy()
        rw_env["TERRANE_CACHE_SOCKET"] = str(CACHE_SOCK)
        rw_mount_res = subprocess.run(
            [
                SETPRIV_BIN,
                "--reuid=424",
                "--regid=424",
                "--groups=422",
                "--inh-caps=+sys_admin,+dac_override,+fowner,+chown",
                "--ambient-caps=+sys_admin,+dac_override,+fowner,+chown",
                f"{TERRANE_BIN}/terrane",
                "mount",
                "--writable",
                "--store",
                store_url,
                "heads/main",
                str(rw_mount),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=rw_env,
        )
        assert rw_mount_res.returncode == 0, (
            f"terrane mount --writable failed ({rw_mount_res.returncode}): "
            f"stdout={rw_mount_res.stdout!r} stderr={rw_mount_res.stderr!r}"
        )
        rw_mount_meta = json.loads(rw_mount_res.stdout)
        assert rw_mount_meta["writable"] is True, rw_mount_meta
        rw_state_path = rw_parent / "view.terrane-state" / "state.json"
        try:
            state_before = json.loads(rw_state_path.read_text())
            assert (rw_mount / "hello.txt").read_bytes() == v2_hello
            assert (rw_mount / "v2.txt").read_bytes() == v2_payload
            (rw_mount / "hello.txt").write_bytes(b"overlay-edited\n")
            (rw_mount / "rw-added.txt").write_bytes(b"written-in-overlay\n")
            (rw_mount / "empty.txt").unlink()

            rw_commit1 = json.loads(
                run_terrane(
                    "commit",
                    "--ref",
                    "heads/rw",
                    "--message",
                    "vm-writable-overlay",
                    str(rw_mount),
                    "--json",
                ).stdout
            )
            assert rw_commit1["seq"] == 3, rw_commit1
            state_after1 = json.loads(rw_state_path.read_text())
            assert state_after1["baseCommit"] == rw_commit1["commit"], (state_after1, rw_commit1)
            assert state_after1["baseCommit"] != state_before["baseCommit"], (state_before, state_after1)

            # Second edit + second commit on the same writable overlay verifies
            # state.json baseCommit advances cleanly across consecutive commits.
            (rw_mount / "hello.txt").write_bytes(b"overlay-edited-v2\n")
            (rw_mount / "rw-second.txt").write_bytes(b"second-overlay-commit\n")
            rw_commit2 = json.loads(
                run_terrane(
                    "commit",
                    "--ref",
                    "heads/rw",
                    "--message",
                    "vm-writable-overlay-2",
                    str(rw_mount),
                    "--json",
                ).stdout
            )
            assert rw_commit2["seq"] == rw_commit1["seq"] + 1, (rw_commit1, rw_commit2)
            state_after2 = json.loads(rw_state_path.read_text())
            assert state_after2["baseCommit"] == rw_commit2["commit"], (state_after2, rw_commit2)
            assert state_after2["baseCommit"] != rw_commit1["commit"], (rw_commit1, state_after2)
        finally:
            unmount_res = json.loads(run_terrane("unmount", str(rw_mount), "--json").stdout)
            assert unmount_res["writableOverlay"] is True, unmount_res

        rw_checkout = pathlib.Path("/tmp/terrane-rw-checkout")
        run_terrane("checkout", "--store", store_url, "heads/rw", str(rw_checkout))
        assert (rw_checkout / "hello.txt").read_bytes() == b"overlay-edited-v2\n"
        assert (rw_checkout / "rw-added.txt").read_bytes() == b"written-in-overlay\n"
        assert (rw_checkout / "rw-second.txt").read_bytes() == b"second-overlay-commit\n"
        assert (rw_checkout / "v2.txt").read_bytes() == v2_payload
        assert not (rw_checkout / "empty.txt").exists()

        # Query MeasureVerity over cache IPC as UID 424 and verify durable lease persistence.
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
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect({str(CACHE_SOCK)!r})
        send_req(s, [1, [file_id], 300])
        resp, fds = recv_resp(s)
        assert resp[0] == 1 and not fds, resp
        lease_id = resp[1]

        # Legacy unleased MeasureVerity ([6, file_id]) MUST be rejected fail-closed.
        send_req(s, [6, file_id])
        err_resp, err_fds = recv_resp(s)
        assert err_resp[0] == 7 and not err_fds, f"expected unleased MeasureVerity error, got {{err_resp}}"

        # Lease-gated MeasureVerity ([6, lease_id, file_id]) succeeds.
        send_req(s, [6, lease_id, file_id])
        resp, fds = recv_resp(s)
        assert resp[0] == 6 and len(resp[1]) == 32 and not fds, resp
        verity_hex = resp[1].hex()

    print(json.dumps({{"verity_hex": verity_hex, "lease_id": lease_id}}))
    """
        reader_res = subprocess.run(
            ["${pkgs.python3}/bin/python3", "-c", reader_code],
            user=424,
            group=424,
            extra_groups=[422],
            check=True,
            capture_output=True,
            text=True,
        )
        reader_info = json.loads(reader_res.stdout)
        verity_hex = reader_info["verity_hex"]
        persisted_lease_id = reader_info["lease_id"]
        assert len(verity_hex) == 64 and verity_hex != "0" * 64, verity_hex

        # Verify sealed file ownership and mode: linkat preserved terrane-cache GID 422.
        sealed_rel = f"{file_id.hex()[:2]}/{file_id.hex()}"
        sealed_path = CACHE_ROOT / "sealed" / sealed_rel
        st = os.stat(sealed_path)
        assert st.st_uid == 423, st.st_uid
        assert st.st_gid == 422, st.st_gid
        assert stat.S_IMODE(st.st_mode) == 0o440, oct(stat.S_IMODE(st.st_mode))

        # 6. Crash/restart recovery: plant residue, stop daemons, restart, verify recovery + lease survival.
        stop_proc(cache_proc, "terrane-cached")
        cache_proc = None
        stop_proc(seal_proc, "terrane-seal")
        seal_proc = None

        stale_stage = CACHE_ROOT / "staging" / "crash-leftover"
        stale_pending = CACHE_ROOT / "pending" / "pending-leftover"
        stale_stage.write_bytes(b"leftover")
        os.chown(stale_stage, 423, 422)
        stale_pending.write_bytes(b"leftover")
        os.chown(stale_pending, 423, 422)

        seal_proc, cache_proc = start_daemons()
        assert not stale_stage.exists(), "terrane-seal startup recovery failed to clean staging residue"
        assert not stale_pending.exists(), "terrane-seal startup recovery failed to clean pending residue"

        # Verify the lease persisted across same-boot restart still opens sealed hello.txt without re-sealing.
        reopen_code = f"""
    import array, os, socket, struct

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
            assert chunk
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
            head += chunk
        length = struct.unpack(">I", head)[0]
        body = b""
        while len(body) < length:
            chunk, ancdata, _, _ = sock.recvmsg(length - len(body), socket.CMSG_SPACE(fds.itemsize * 4))
            assert chunk
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
            body += chunk
        val, end = cbor_decode_at(body, 0)
        assert end == len(body)
        return val, list(fds)

    file_id = bytes.fromhex({file_id.hex()!r})
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect({str(CACHE_SOCK)!r})
        send_req(s, [3, {persisted_lease_id}, file_id])
        resp, fds = recv_resp(s)
        assert resp[0] == 3 and len(fds) == 1, (resp, fds)
        handle_id = resp[1]
        with os.fdopen(fds[0], "rb") as f:
            assert f.read() == b"abc"
        send_req(s, [4, handle_id])
        assert recv_resp(s)[0] == [4]
        send_req(s, [2, {persisted_lease_id}])
        assert recv_resp(s)[0] == [2]
    """
        subprocess.run(
            ["${pkgs.python3}/bin/python3", "-c", reopen_code],
            user=424,
            group=424,
            extra_groups=[422],
            check=True,
        )

        # 6b. Exercise terrane-seal with > 8 concurrent connections (12 idle connections held open
        #     while 4 additional worker connections actively seal files) + concurrent paginated
        #     SyncRecoverPage without corrupting any concurrent seal!
        seal_stress_code = f"""
    import array, concurrent.futures, os, pathlib, socket, struct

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

    def blake3_single_block(data):
        m = list(struct.unpack("<16I", data.ljust(64, b"\\x00")))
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
        return struct.pack("<8I", *[(s[i] ^ s[i + 8]) & 0xFFFFFFFF for i in range(8)])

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
        if isinstance(obj, str):
            b = obj.encode("utf-8")
            return cbor_head(3, len(b)) + b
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

    def send_req(sock, req, fd=None):
        body = cbor_encode(req)
        frame = struct.pack(">I", len(body)) + body
        if fd is not None:
            sock.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
        else:
            sock.sendall(frame)

    def recv_resp(sock):
        head = b""
        while len(head) < 4:
            c = sock.recv(4 - len(head))
            assert c, "EOF reading sealer header"
            head += c
        n = struct.unpack(">I", head)[0]
        body = b""
        while len(body) < n:
            c = sock.recv(n - len(body))
            assert c, "EOF reading sealer body"
            body += c
        val, end = cbor_decode_at(body, 0)
        assert end == len(body)
        return val

    SEAL_SOCK = {str(SEAL_SOCK)!r}
    CHUNKS_DIR = pathlib.Path({str(CACHE_ROOT / 'chunks')!r})
    SEALED_DIR = pathlib.Path({str(CACHE_ROOT / 'sealed')!r})

    # Hold 12 idle persistent connections open (> MAX_CONCURRENT_WORKERS = 8).
    idle_socks = []
    for _ in range(12):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(30.0)
        s.connect(SEAL_SOCK)
        idle_socks.append(s)

    def seal_worker(idx):
        results = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30.0)
            s.connect(SEAL_SOCK)
            for j in range(2):
                data = f"seal-stress-worker-{{idx}}-item-{{j}}".encode("utf-8")
                fid = blake3_single_block(b"terrane-file-v1\\x00" + data)
                tmp = CHUNKS_DIR / f"seal-stress-{{idx}}-{{j}}.bin"
                tmp.write_bytes(data)
                fd = os.open(tmp, os.O_RDONLY)
                try:
                    send_req(s, [1, fid, len(data)], fd=fd)
                finally:
                    os.close(fd)
                    tmp.unlink()
                resp = recv_resp(s)
                assert resp[0] == 1 and len(resp[1]) == 32, (idx, j, resp)
                results.append((fid.hex(), data))
        return results

    def recover_pages_worker():
        pages = 0
        seen = 0
        cursor = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30.0)
            s.connect(SEAL_SOCK)
            while True:
                send_req(s, [5, 0, cursor, 2])
                resp = recv_resp(s)
                assert resp[0] == 5, f"SyncRecoverPage failed: {{resp}}"
                pages += 1
                seen += len(resp[1])
                next_cur = resp[2]
                if not next_cur:
                    break
                cursor = next_cur
        assert pages >= 1 and seen >= 1, (pages, seen)
        return pages, seen

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            seal_futs = [ex.submit(seal_worker, w) for w in range(4)]
            rec_fut = ex.submit(recover_pages_worker)
            all_sealed = []
            for fut in seal_futs:
                all_sealed.extend(fut.result())
            rec_pages, rec_seen = rec_fut.result()
        for fid_hex, data in all_sealed:
            p = SEALED_DIR / fid_hex[:2] / fid_hex
            assert p.read_bytes() == data, (str(p), data)
    finally:
        for s in idle_socks:
            s.close()
    print(f"SEAL_CONCURRENT_OK sealed={{len(all_sealed)}} recover_pages={{rec_pages}} recover_seen={{rec_seen}}")
    """
        seal_stress_res = subprocess.run(
            ["${pkgs.python3}/bin/python3", "-c", seal_stress_code],
            user=422,
            group=422,
            check=True,
            capture_output=True,
            text=True,
        )
        assert "SEAL_CONCURRENT_OK" in seal_stress_res.stdout, (seal_stress_res.stdout, seal_stress_res.stderr)
    except Exception:
        for label, proc in (("terrane-fuse", fuse_proc), ("terrane-cached", cache_proc), ("terrane-seal", seal_proc)):
            if proc is not None:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                try:
                    out, err = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, err = proc.communicate(timeout=5)
                print(f"=== {label} (rc={proc.returncode}) ===\nSTDOUT: {out}\nSTDERR: {err}", flush=True)
        raise
    finally:
        for label, proc in (("terrane-fuse", fuse_proc), ("terrane-cached", cache_proc), ("terrane-seal", seal_proc)):
            if proc is not None:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    # 7. Exercise real mkcomposefs --from-file + EROFS + overlayfs verity=require + userxattr,
    #    including negative verification that mismatched fs-verity digests fail with EIO.
    dump_path = pathlib.Path("/tmp/tree.dump")
    cfs_path = pathlib.Path("/tmp/tree.cfs")
    wrong_verity_hex = ("ff" if not verity_hex.startswith("ff") else "00") + verity_hex[2:]
    dump_path.write_text(
        "/ 0 40555 2 0 0 0 0.0 - - -\n"
        f"/hello.txt 3 100444 1 0 0 0 0.0 {sealed_rel} - {verity_hex}\n"
        f"/bad-verity.txt 3 100444 1 0 0 0 0.0 {sealed_rel} - {wrong_verity_hex}\n"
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
            try:
                pathlib.Path("/mnt/cfs-view/bad-verity.txt").read_bytes()
                raise AssertionError("overlayfs verity=require unexpectedly permitted mismatched fs-verity digest")
            except OSError as exc:
                assert exc.errno == errno.EIO, f"expected EIO on mismatched composefs verity digest, got {exc}"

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

    # 8. Exercise terrane-cached eviction past > 512 items under tight prjquota
    #    with > 256 items permanently pinned (proving zero scan_limit=256 QuotaExceeded livelock).
    EVICT_ROOT = pathlib.Path("/mnt/terrane-fs/evict-cache")
    EVICT_IPC = pathlib.Path("/run/terrane-evict")
    EVICT_IPC.mkdir(parents=True, exist_ok=True)
    os.chown(EVICT_IPC, 422, 422)
    os.chmod(EVICT_IPC, 0o3770)
    EVICT_SEAL_SOCK = EVICT_IPC / "seal.sock"
    EVICT_CACHE_SOCK = EVICT_IPC / "cache.sock"

    subprocess.run(
        [
            f"{TERRANE_BIN}/terrane-cached",
            "--setup-root",
            "--root", str(EVICT_ROOT),
            "--project-id", "429",
            "--limit-bytes", "9437184",
            "--max-inodes", "65536",
            "--seal-uid", "423",
            "--cache-uid", "422",
            "--cache-gid", "422",
        ],
        check=True,
    )

    EVICT_STORE = pathlib.Path("/var/work/evict-store")
    EVICT_SRC = pathlib.Path("/var/work/evict-src")
    EVICT_STORE.mkdir(parents=True, exist_ok=True)
    EVICT_SRC.mkdir(parents=True, exist_ok=True)
    evict_items = []
    for i in range(700):
        item_data = f"evict-item-{i:04d}-padded-payload-40bytes!".encode("utf-8")
        assert len(item_data) <= 47
        (EVICT_SRC / f"f_{i:04d}.txt").write_bytes(item_data)
        cid = blake3_single_block(b"terrane-chunk-v1\x00" + item_data)
        fid = blake3_single_block(b"terrane-file-v1\x00" + item_data)
        evict_items.append((fid.hex(), cid.hex(), len(item_data), item_data.decode("utf-8")))

    evict_store_url = f"file://{EVICT_STORE}"
    run_terrane("init", "--store", evict_store_url, "--json")
    run_terrane("commit", "--store", evict_store_url, "--ref", "heads/evict", "--message", "evict-600", str(EVICT_SRC), "--json")
    for root, dirs, files in os.walk(EVICT_STORE):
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

    evict_manifest_path = pathlib.Path("/var/work/evict-items.json")
    evict_manifest_path.write_text(json.dumps(evict_items))
    os.chmod(evict_manifest_path, 0o644)

    evict_seal = subprocess.Popen(
        [
            f"{TERRANE_BIN}/terrane-seal",
            "--root", str(EVICT_ROOT),
            "--socket", str(EVICT_SEAL_SOCK),
            "--cache-uid", "422",
        ],
        user=423,
        group=423,
        extra_groups=[422],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_socket(EVICT_SEAL_SOCK, evict_seal, "terrane-seal-evict")
    evict_cache = subprocess.Popen(
        [
            f"{TERRANE_BIN}/terrane-cached",
            "--socket", str(EVICT_CACHE_SOCK),
            "--sealer-socket", str(EVICT_SEAL_SOCK),
            "--root", str(EVICT_ROOT),
            "--limit-bytes", "6291456",
            "--grace-secs", "0",
            "--store", evict_store_url,
            "--sealer-uid", "423",
            "--reader-uid", "424",
        ],
        user=422,
        group=422,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_socket(EVICT_CACHE_SOCK, evict_cache, "terrane-cached-evict")
    try:
        evict_driver = f"""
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
            assert chunk, "EOF"
            for lvl, typ, data in ancdata:
                if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                    fds.frombytes(data[:len(data) - (len(data) % fds.itemsize)])
            head += chunk
        length = struct.unpack(">I", head)[0]
        body = b""
        while len(body) < length:
            chunk, ancdata, _, _ = sock.recvmsg(length - len(body), socket.CMSG_SPACE(fds.itemsize * 4))
            assert chunk, "EOF"
            for lvl, typ, data in ancdata:
                if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                    fds.frombytes(data[:len(data) - (len(data) % fds.itemsize)])
            body += chunk
        val, end = cbor_decode_at(body, 0)
        assert end == len(body)
        return val, list(fds)

    items = json.loads(open({str(evict_manifest_path)!r}).read())
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(60.0)
        s.connect({str(EVICT_CACHE_SOCK)!r})

        # Pin first 280 items (> old scan_limit=256) in one active lease!
        pinned_keys = [bytes.fromhex(fid_hex) for fid_hex, _, _, _ in items[:280]]
        send_req(s, [1, pinned_keys, 300])
        resp, _ = recv_resp(s)
        assert resp[0] == 1, resp
        pin_lease = resp[1]
        for idx, (fid_hex, cid_hex, sz, expected_txt) in enumerate(items[:280]):
            send_req(s, [3, pin_lease, bytes.fromhex(fid_hex), 0, bytes.fromhex(cid_hex), sz])
            resp, fds = recv_resp(s)
            assert resp[0] == 3 and len(fds) == 1, (idx, resp)
            hid = resp[1]
            with os.fdopen(fds[0], "rb") as f:
                assert f.read().decode("utf-8") == expected_txt
            send_req(s, [4, hid])
            assert recv_resp(s)[0] == [4]

        # Stream 320 more unleased items (#280..#599, total 600 > 512) under 3 MiB quota!
        for idx, (fid_hex, cid_hex, sz, expected_txt) in enumerate(items[280:], start=280):
            fid = bytes.fromhex(fid_hex)
            cid = bytes.fromhex(cid_hex)
            send_req(s, [1, [fid], 60])
            lresp, _ = recv_resp(s)
            assert lresp[0] == 1, (idx, lresp)
            lid = lresp[1]
            send_req(s, [3, lid, fid, 0, cid, sz])
            oresp, fds = recv_resp(s)
            assert oresp[0] == 3 and len(fds) == 1, f"eviction failed at item {{idx}}: {{oresp}}"
            hid = oresp[1]
            with os.fdopen(fds[0], "rb") as f:
                assert f.read().decode("utf-8") == expected_txt
            send_req(s, [4, hid])
            assert recv_resp(s)[0] == [4]
            send_req(s, [2, lid])
            assert recv_resp(s)[0] == [2]

        send_req(s, [2, pin_lease])
        assert recv_resp(s)[0] == [2]
    print("EVICT_PAST_512_OK")
    """
        evict_res = subprocess.run(
            ["${pkgs.python3}/bin/python3", "-c", evict_driver],
            user=424,
            group=424,
            extra_groups=[422],
            check=False,
            capture_output=True,
            text=True,
        )
        assert evict_res.returncode == 0 and "EVICT_PAST_512_OK" in evict_res.stdout, (
            evict_res.returncode, evict_res.stdout, evict_res.stderr
        )
        sealed_count = sum(1 for _ in (EVICT_ROOT / "sealed").rglob("*") if _.is_file())
        assert sealed_count < 1100, f"expected eviction to keep sealed file count well below 1400 (700 chunk+file pairs), got {sealed_count}"
    finally:
        stop_proc(evict_cache, "terrane-cached-evict")
        stop_proc(evict_seal, "terrane-seal-evict")

    # 9. Exercise > 256 MiB streaming terrane-checkout on ext4 rootfs (proving old 256 MiB
    #    MAX_SCAN_FILE_BYTES ceiling is gone and checkout peak RSS stays bounded well below 260 MiB).
    HUGE_STORE = pathlib.Path("/var/work/huge-store")
    HUGE_SRC = pathlib.Path("/var/work/huge-src")
    HUGE_OUT = pathlib.Path("/var/work/huge-out")
    HUGE_STORE.mkdir(parents=True, exist_ok=True)
    HUGE_SRC.mkdir(parents=True, exist_ok=True)
    huge_file = HUGE_SRC / "stream-260m.bin"
    huge_hasher = hashlib.sha256()
    with open(huge_file, "wb") as f:
        for _ in range(260):
            blk = os.urandom(1024 * 1024)
            f.write(blk)
            huge_hasher.update(blk)
    huge_sha = huge_hasher.hexdigest()

    huge_store_url = f"file://{HUGE_STORE}"
    run_terrane("init", "--store", huge_store_url, "--json")
    run_terrane("commit", "--store", huge_store_url, "--ref", "heads/huge", "--message", "huge-260m", str(HUGE_SRC), "--json")
    huge_file.unlink()

    pid = os.fork()
    if pid == 0:
        os.execv(
            f"{TERRANE_BIN}/terrane",
            [f"{TERRANE_BIN}/terrane", "checkout", "--store", huge_store_url, "heads/huge", str(HUGE_OUT)],
        )
    _, status, rusage = os.wait4(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"260 MiB streaming checkout failed: status={status}"
    peak_rss_kib = rusage.ru_maxrss
    # Peak RSS must stay strictly below the 260 MiB file size (bounded by the
    # fixed pack-range LRU + streaming chunk buffer rather than buffering the file).
    assert peak_rss_kib < 230 * 1024, f"260 MiB streaming checkout RSS unbounded: {peak_rss_kib} KiB"

    out_huge = HUGE_OUT / "stream-260m.bin"
    check_hasher = hashlib.sha256()
    total_out = 0
    with open(out_huge, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            check_hasher.update(b)
            total_out += len(b)
    assert total_out == 260 * 1024 * 1024 and check_hasher.hexdigest() == huge_sha, (total_out, check_hasher.hexdigest(), huge_sha)
    out_huge.unlink()

    print(f"terrane kernel primitives VM qualification passed (260MiB checkout peak_rss={peak_rss_kib}KiB)")
    PY

    ${pkgs.util-linux}/bin/umount /mnt/terrane-fs
  '';
}
